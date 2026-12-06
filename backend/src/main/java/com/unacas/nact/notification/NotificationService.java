package com.unacas.nact.notification;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.system.SystemSettingsService;
import com.unacas.nact.task.TaskService;
import jakarta.annotation.PreDestroy;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@org.springframework.stereotype.Service
public class NotificationService {
    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);
    private static final int MAX_DELIVERY_ATTEMPTS = 3;
    private final JdbcTemplate jdbc;
    private final SystemSettingsService settings;
    private final TaskNotificationEmailRenderer renderer;
    private final SecurityAlertEmailRenderer securityRenderer;
    private final AccountEmailRenderer accountRenderer;
    private final int renewBeforeDays;
    private final String publicBaseUrl;
    private final long accountMailRetryDelayMillis;
    private final ExecutorService accountMailExecutor;
    private final Object progressMailLock = new Object();
    private final Object securityMailLock = new Object();

    public NotificationService(
            JdbcTemplate jdbc,
            SystemSettingsService settings,
            TaskNotificationEmailRenderer renderer,
            SecurityAlertEmailRenderer securityRenderer,
            AccountEmailRenderer accountRenderer,
            @Value("${nact.pki.renew-before-days}") int renewBeforeDays,
            @Value("${nact.public-base-url:}") String publicBaseUrl,
            @Value("${nact.notification.account-mail-queue-capacity:256}")
                    int accountMailQueueCapacity,
            @Value("${nact.notification.account-mail-retry-delay-ms:1000}")
                    long accountMailRetryDelayMillis) {
        this.jdbc = jdbc;
        this.settings = settings;
        this.renderer = renderer;
        this.securityRenderer = securityRenderer;
        this.accountRenderer = accountRenderer;
        this.renewBeforeDays = renewBeforeDays;
        this.publicBaseUrl = publicBaseUrl == null ? "" : publicBaseUrl.trim();
        this.accountMailRetryDelayMillis = Math.max(0, accountMailRetryDelayMillis);
        this.accountMailExecutor = new ThreadPoolExecutor(
                2,
                2,
                0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(Math.max(1, accountMailQueueCapacity)),
                runnable -> {
                    Thread thread = new Thread(runnable, "nact-account-mail");
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    @PreDestroy
    void shutdownAccountMailExecutor() {
        accountMailExecutor.shutdown();
        try {
            if (!accountMailExecutor.awaitTermination(15, TimeUnit.SECONDS)) {
                accountMailExecutor.shutdownNow();
            }
        } catch (InterruptedException error) {
            accountMailExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    @Transactional
    public boolean queueSecurityInterceptAlert(
            long taskId,
            long issuerId,
            long certId,
            String certFingerprint,
            String sourceIp,
            String eventType,
            SecurityAlertReason reason) {
        if (!shouldQueueSecurityAlert(eventType)) return false;
        Map<String, Object> candidate = jdbc.query("""
        SELECT t.id task_id,t.title,t.status task_status,t.user_id,
            u.email,u.email_verified,u.preferred_locale,
            tc.id cert_id,tc.issuer_id,tc.cert_fingerprint,tc.status cert_status,
            tc.not_before cert_not_before,tc.not_after cert_not_after,
            ci.status issuer_status,ci.trusted issuer_trusted,ci.subject_dn,
            ci.cert_fingerprint issuer_fingerprint
        FROM tasks t
        JOIN users u ON u.id=t.user_id
        JOIN task_certificates tc ON tc.task_id=t.id
        JOIN ca_issuers ci ON ci.id=tc.issuer_id
        WHERE t.id=? AND tc.id=? AND ci.id=?
        """, rs -> rs.next() ? AuthService.row(rs) : null, taskId, certId, issuerId);
        if (candidate == null) return false;
        if (!Objects.equals(certFingerprint, candidate.get("cert_fingerprint"))) return false;
        String certStatus = String.valueOf(candidate.get("cert_status"));
        String issuerStatus = String.valueOf(candidate.get("issuer_status"));
        boolean issuerTrusted = Boolean.TRUE.equals(candidate.get("issuer_trusted"));
        boolean reasonMatches = securityReasonMatches(
                reason, certStatus, issuerStatus, issuerTrusted);
        if (!reasonMatches) return false;
        if (!TaskService.canAcceptAgentRequest(
                String.valueOf(candidate.get("task_status")), eventType)) return false;

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime notBefore = toLocalDateTime(candidate.get("cert_not_before"));
        LocalDateTime notAfter = toLocalDateTime(candidate.get("cert_not_after"));
        if (notBefore == null || notAfter == null || notBefore.isAfter(now) || !notAfter.isAfter(now)) {
            return false;
        }
        if (Duration.between(now, notAfter).toDays() <= renewBeforeDays) {
            return false;
        }
        if (!Boolean.TRUE.equals(candidate.get("email_verified"))) return false;
        String recipient = Objects.toString(candidate.get("email"), "").trim();
        if (recipient.isEmpty()) return false;
        String locale = Objects.toString(candidate.get("preferred_locale"), "en");

        jdbc.update("""
        INSERT INTO task_security_notifications(
            notification_date,reason_code,last_reason_code,user_id,task_id,issuer_id,cert_id,cert_fingerprint,
            recipient,locale,event_type,source_ip,last_source_ip,attempted_at,
            last_attempted_at,attempt_count,status,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,'QUEUED',?)
        ON DUPLICATE KEY UPDATE
            attempt_count=attempt_count+1,
            last_attempted_at=VALUES(last_attempted_at),
            last_source_ip=VALUES(last_source_ip),
            last_reason_code=VALUES(reason_code)
        """,
                LocalDate.now(),
                reason.name(),
                reason.name(),
                candidate.get("user_id"),
                taskId,
                issuerId,
                certId,
                certFingerprint,
                recipient,
                locale,
                eventType,
                sourceIp,
                sourceIp,
                now,
                now,
                now);
        return true;
    }

    static boolean securityReasonMatches(
            SecurityAlertReason reason,
            String certificateStatus,
            String issuerStatus,
            boolean issuerTrusted) {
        return switch (reason) {
            case ISSUER_NOT_TRUSTED -> "ACTIVE".equals(certificateStatus)
                    && "HISTORICAL".equals(issuerStatus)
                    && !issuerTrusted;
            case TASK_CREDENTIAL_REVOKED -> "REVOKED".equals(certificateStatus)
                    && Set.of("ACTIVE", "HISTORICAL").contains(issuerStatus)
                    && issuerTrusted;
        };
    }

    public void onTaskEvent(
            long taskId,
            long eventId,
            String eventType,
            String summary,
            String detail,
            Long certId) {
        if (!shouldQueueProgressEmail(eventType, certId)) return;
        Map<String, Object> task = jdbc.query(
                "SELECT t.*,u.email,u.email_verified,u.username,u.preferred_locale FROM tasks t JOIN users u ON u.id=t.user_id WHERE t.id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                taskId);
        if (task == null) return;
        if (!Boolean.TRUE.equals(task.get("email_notifications_enabled"))) return;
        if (!Boolean.TRUE.equals(task.get("email_verified"))) return;
        long userId = ((Number) task.get("user_id")).longValue();
        ensureSettings(userId, true);
        Map<String, Object> settings =
                jdbc.queryForMap("SELECT * FROM notification_settings WHERE user_id=?", userId);
        if (!Boolean.TRUE.equals(settings.get("email_enabled"))) return;
        String policy = String.valueOf(settings.get("email_policy"));
        if ("DISABLED".equals(policy)) return;
        if ("READY_ONLY".equals(policy) && !"READY_FOR_CONFIRMATION".equals(eventType)) return;
        String deliveryPolicy = "READY_FOR_CONFIRMATION".equals(eventType)
                        && Boolean.TRUE.equals(settings.get("ready_notify_immediately"))
                ? "IMMEDIATE"
                : policy;
        Map<String, Object> thread = ensureThread(task);
        String subject = String.valueOf(thread.get("subject"));
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                "INSERT INTO notification_outbox(user_id,task_id,event_id,channel,policy,recipient,subject,body,thread_root_message_id,in_reply_to,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                userId,
                taskId,
                eventId,
                "EMAIL",
                deliveryPolicy,
                task.get("email"),
                subject,
                "",
                thread.get("root_message_id"),
                thread.get("root_message_id"),
                "QUEUED",
                now);
    }

    public Map<String, Object> settingsForUser(long userId) {
        boolean verified = emailVerified(userId);
        Map<String, Object> stored = jdbc.query(
                "SELECT * FROM notification_settings WHERE user_id=?",
                result -> result.next() ? AuthService.row(result) : null,
                userId);
        Map<String, Object> settings = stored == null
                ? defaultSettings(userId, verified)
                : new LinkedHashMap<>(stored);
        settings.put("email_verified", verified);
        if (!verified) {
            settings.put("email_enabled", false);
            settings.put("ready_notify_immediately", false);
            settings.put("default_task_email_enabled", false);
            settings.put("email_notification_disabled_reason", "Email notifications require a verified email address.");
        }
        return settings;
    }

    public void prepareSettingsForUpdate(long userId) {
        boolean verified = emailVerified(userId);
        ensureSettings(userId, verified);
        if (!verified) disableEmailNotificationsUntilVerified(userId);
    }

    public void enableEmailNotificationsAfterVerification(long userId) {
        ensureSettings(userId, true);
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                """
        UPDATE notification_settings
        SET email_enabled=TRUE,
            email_policy=CASE WHEN email_policy='DISABLED' THEN 'DIGEST' ELSE email_policy END,
            ready_notify_immediately=TRUE,
            default_task_email_enabled=TRUE,
            updated_at=?
        WHERE user_id=?
        """,
                now,
                userId);
        jdbc.update(
                "UPDATE tasks SET email_notifications_enabled=TRUE,updated_at=? WHERE user_id=?",
                now,
                userId);
    }

    public void disableEmailNotificationsUntilVerified(long userId) {
        ensureSettings(userId, false);
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                """
        UPDATE notification_settings
        SET email_enabled=FALSE,
            ready_notify_immediately=FALSE,
            default_task_email_enabled=FALSE,
            updated_at=?
        WHERE user_id=?
            AND (email_enabled=TRUE OR ready_notify_immediately=TRUE OR default_task_email_enabled=TRUE)
        """,
                now,
                userId);
        jdbc.update(
                "UPDATE tasks SET email_notifications_enabled=FALSE,updated_at=? WHERE user_id=? AND email_notifications_enabled=TRUE",
                now,
                userId);
    }

    private boolean emailVerified(long userId) {
        Boolean verified = jdbc.query(
                "SELECT email_verified FROM users WHERE id=?",
                rs -> rs.next() && rs.getBoolean(1),
                userId);
        return Boolean.TRUE.equals(verified);
    }

    private void ensureSettings(long userId, boolean emailVerified) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM notification_settings WHERE user_id=?",
                Integer.class,
                userId);
        if (count == null || count == 0) {
            try {
                jdbc.update(
                        "INSERT INTO notification_settings(user_id,email_enabled,email_policy,digest_interval_minutes,ready_notify_immediately,default_task_email_enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                        userId,
                        emailVerified,
                        "DIGEST",
                        1,
                        emailVerified,
                        emailVerified,
                        LocalDateTime.now(),
                        LocalDateTime.now());
            } catch (DuplicateKeyException ignored) {
            }
        }
    }

    private Map<String, Object> defaultSettings(long userId, boolean emailVerified) {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("user_id", userId);
        settings.put("email_enabled", emailVerified);
        settings.put("email_policy", "DIGEST");
        settings.put("digest_interval_minutes", 1);
        settings.put("ready_notify_immediately", emailVerified);
        settings.put("default_task_email_enabled", emailVerified);
        return settings;
    }

    private Map<String, Object> ensureThread(Map<String, Object> task) {
        long taskId = ((Number) task.get("id")).longValue();
        Map<String, Object> existing = jdbc.query(
                "SELECT * FROM email_threads WHERE task_id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                taskId);
        String subject = renderer.subject(task);
        if (existing != null) {
            if (!Objects.equals(existing.get("subject"), subject)) {
                jdbc.update("UPDATE email_threads SET subject=? WHERE task_id=?", subject, taskId);
                existing.put("subject", subject);
            }
            return existing;
        }
        String rootMessageId = "<nact-task-" + UUID.randomUUID() + "@nact.local>";
        try {
            jdbc.update(
                    "INSERT INTO email_threads(task_id,root_message_id,subject,created_at) VALUES(?,?,?,?)",
                    taskId,
                    rootMessageId,
                    subject,
                    LocalDateTime.now());
        } catch (DuplicateKeyException ignored) {
        }
        return jdbc.queryForMap("SELECT * FROM email_threads WHERE task_id=?", taskId);
    }

    @Scheduled(
            fixedDelayString = "${nact.notification.flush-delay-ms:15000}",
            initialDelayString = "${nact.notification.initial-delay-ms:5000}")
    public void flushDueReports() {
        skipSuppressedProgressNotifications();
        if (!smtpEnabled()) return;
        LocalDateTime now = LocalDateTime.now();

        List<Map<String, Object>> groups = jdbc.queryForList("""
        SELECT n.task_id,n.user_id,u.email recipient,t.subject,t.root_message_id,t.last_sent_at,
            COALESCE(ns.digest_interval_minutes,1) digest_interval_minutes
        FROM notification_outbox n
        JOIN email_threads t ON t.task_id=n.task_id
        JOIN notification_settings ns ON ns.user_id=n.user_id
        JOIN users u ON u.id=n.user_id
        JOIN tasks tk ON tk.id=n.task_id
        JOIN task_events e ON e.id=n.event_id AND e.task_id=n.task_id
        WHERE n.channel='EMAIL' AND n.status IN ('PENDING','QUEUED','FAILED')
            AND n.delivery_attempts<?
            AND ns.email_enabled=TRUE AND ns.email_policy<>'DISABLED'
            AND u.email_verified=TRUE AND u.email IS NOT NULL AND TRIM(u.email)<>''
            AND tk.email_notifications_enabled=TRUE
            AND (ns.email_policy<>'READY_ONLY' OR e.event_type='READY_FOR_CONFIRMATION')
            AND (ns.email_policy<>'DIGEST'
                OR (ns.ready_notify_immediately=TRUE AND e.event_type='READY_FOR_CONFIRMATION')
                OR t.last_sent_at IS NULL
                OR TIMESTAMPADD(MINUTE,GREATEST(COALESCE(ns.digest_interval_minutes,1),1),t.last_sent_at)<=?)
        GROUP BY n.task_id,n.user_id,u.email,t.subject,t.root_message_id,t.last_sent_at,ns.digest_interval_minutes
        ORDER BY MIN(n.created_at) ASC
        LIMIT 50
        """, MAX_DELIVERY_ATTEMPTS, now);
        for (Map<String, Object> group : groups) {
            sendQueuedGroup(group);
        }
    }

    @Scheduled(
            fixedDelayString = "${nact.notification.security-flush-delay-ms:15000}",
            initialDelayString = "${nact.notification.security-initial-delay-ms:7000}")
    public void flushSecurityAlerts() {
        skipSuppressedSecurityNotifications();
        if (!smtpEnabled()) return;
        List<Map<String, Object>> alerts = jdbc.queryForList("""
        SELECT n.*,t.title,t.user_id current_task_user_id,
            u.email current_email,u.email_verified,u.preferred_locale,
            ci.subject_dn,ci.cert_fingerprint issuer_fingerprint
        FROM task_security_notifications n
        JOIN tasks t ON t.id=n.task_id
        JOIN users u ON u.id=t.user_id
        JOIN ca_issuers ci ON ci.id=n.issuer_id
        WHERE n.status IN ('QUEUED','FAILED')
            AND n.delivery_attempts<?
            AND u.email_verified=TRUE
            AND u.email IS NOT NULL AND TRIM(u.email)<>''
            AND t.user_id=n.user_id
        ORDER BY n.created_at ASC
        LIMIT 50
        """, MAX_DELIVERY_ATTEMPTS);
        for (Map<String, Object> alert : alerts) sendSecurityAlert(alert);
    }

    private void sendSecurityAlert(Map<String, Object> alert) {
        synchronized (securityMailLock) {
            sendSecurityAlertLocked(alert);
        }
    }

    private void sendSecurityAlertLocked(Map<String, Object> alert) {
        long id = ((Number) alert.get("id")).longValue();
        if (!smtpEnabled()) return;
        alert = jdbc.query("""
        SELECT n.*,t.title,u.email current_email,u.email_verified,u.preferred_locale,
            ci.subject_dn,ci.cert_fingerprint issuer_fingerprint
        FROM task_security_notifications n
        JOIN tasks t ON t.id=n.task_id AND t.user_id=n.user_id
        JOIN users u ON u.id=t.user_id
        JOIN ca_issuers ci ON ci.id=n.issuer_id
        WHERE n.id=? AND n.status IN ('QUEUED','FAILED') AND n.delivery_attempts<?
        """, result -> result.next() ? AuthService.row(result) : null, id, MAX_DELIVERY_ATTEMPTS);
        if (alert == null) return;
        String recipient = Objects.toString(alert.get("current_email"), "").trim();
        if (recipient.isEmpty() || !Boolean.TRUE.equals(alert.get("email_verified"))) return;
        LocalDateTime attemptedAt = LocalDateTime.now();
        int claimed = jdbc.update(
                "UPDATE task_security_notifications SET delivery_attempts=delivery_attempts+1,last_delivery_attempt_at=? WHERE id=? AND status IN ('QUEUED','FAILED') AND delivery_attempts<?",
                attemptedAt,
                id,
                MAX_DELIVERY_ATTEMPTS);
        if (claimed == 0) return;
        try {
            SecurityAlertEmailRenderer.RenderedEmail rendered = securityRenderer.render(alert);
            JavaMailSender sender = smtpSender();
            var message = sender.createMimeMessage();
            MimeMessageHelper helper =
                    new MimeMessageHelper(message, true, StandardCharsets.UTF_8.name());
            helper.setFrom(mailFrom());
            helper.setTo(recipient);
            helper.setSubject(rendered.subject());
            helper.setText(rendered.plainText(), rendered.htmlText());
            message.setHeader(
                    "Message-ID",
                    "<nact-security-" + id + "-" + UUID.randomUUID() + "@nact.local>");
            sender.send(message);
            jdbc.update(
                    "UPDATE task_security_notifications SET status='SENT',sent_at=?,error=NULL WHERE id=? AND status IN ('QUEUED','FAILED')",
                    LocalDateTime.now(),
                    id);
            log.info(
                    "Task security alert sent notificationId={} taskId={} userId={} recipient={} reason={} attemptCount={}",
                    id,
                    alert.get("task_id"),
                    alert.get("user_id"),
                    maskRecipient(recipient),
                    alert.get("reason_code"),
                    alert.get("attempt_count"));
        } catch (Exception e) {
            String error = limitError(e);
            jdbc.update(
                    "UPDATE task_security_notifications SET status=CASE WHEN delivery_attempts>=? THEN 'FAILED_FINAL' ELSE 'FAILED' END,error=? WHERE id=?",
                    MAX_DELIVERY_ATTEMPTS,
                    error,
                    id);
            log.warn(
                    "Task security alert failed notificationId={} taskId={} userId={} recipient={} reason={} error={}",
                    id,
                    alert.get("task_id"),
                    alert.get("user_id"),
                    maskRecipient(recipient),
                    alert.get("reason_code"),
                    error);
        }
    }

    @Scheduled(
            fixedDelayString = "${nact.notification.metadata-cleanup-delay-ms:3600000}",
            initialDelayString = "${nact.notification.metadata-cleanup-initial-delay-ms:10000}")
    public void redactSentMailBodies() {
        int redacted = jdbc.update(
                "UPDATE notification_outbox SET body='' WHERE status='SENT' AND body<>''");
        if (redacted > 0) {
            log.info("Redacted persisted content from {} sent notification metadata records", redacted);
        }
    }

    private void sendQueuedGroup(Map<String, Object> group) {
        synchronized (progressMailLock) {
            sendQueuedGroupLocked(group);
        }
    }

    private void sendQueuedGroupLocked(Map<String, Object> group) {
        if (!smtpEnabled()) return;
        long taskId = ((Number) group.get("task_id")).longValue();
        long userId = ((Number) group.get("user_id")).longValue();
        Map<String, Object> task = jdbc.query("""
        SELECT tk.id,tk.title,tk.status,u.email recipient,u.email_verified,u.preferred_locale,
            tk.email_notifications_enabled task_mail_enabled,ns.email_enabled user_mail_enabled,
            ns.email_policy,ns.digest_interval_minutes,ns.ready_notify_immediately,
            th.root_message_id,th.subject,th.last_sent_at
        FROM tasks tk
        JOIN users u ON u.id=tk.user_id
        JOIN notification_settings ns ON ns.user_id=u.id
        JOIN email_threads th ON th.task_id=tk.id
        WHERE tk.id=? AND tk.user_id=?
        """, result -> result.next() ? AuthService.row(result) : null, taskId, userId);
        if (task == null || !Boolean.TRUE.equals(task.get("email_verified"))
                || !Boolean.TRUE.equals(task.get("task_mail_enabled"))
                || !Boolean.TRUE.equals(task.get("user_mail_enabled"))
                || "DISABLED".equals(task.get("email_policy"))) return;
        String recipient = Objects.toString(task.get("recipient"), "").trim();
        if (recipient.isEmpty()) return;
        String policy = String.valueOf(task.get("email_policy"));
        LocalDateTime lastSentAt = toLocalDateTime(task.get("last_sent_at"));
        int interval = Math.max(1, ((Number) task.get("digest_interval_minutes")).intValue());
        boolean digestDue = lastSentAt == null
                || !lastSentAt.plusMinutes(interval).isAfter(LocalDateTime.now());
        boolean readyImmediately = Boolean.TRUE.equals(task.get("ready_notify_immediately"));
        List<Map<String, Object>> mails = jdbc.queryForList("""
        SELECT n.* FROM notification_outbox n
        JOIN task_events e ON e.id=n.event_id AND e.task_id=n.task_id
        WHERE n.task_id=? AND n.user_id=? AND n.status IN ('PENDING','QUEUED','FAILED')
            AND n.delivery_attempts<?
            AND (? <> 'READY_ONLY' OR e.event_type='READY_FOR_CONFIRMATION')
            AND (? <> 'DIGEST' OR ? OR (? AND e.event_type='READY_FOR_CONFIRMATION'))
        ORDER BY n.id ASC
        LIMIT 100
        """, taskId, userId, MAX_DELIVERY_ATTEMPTS, policy, policy, digestDue, readyImmediately);
        if (mails.isEmpty()) return;
        String ids = mails.stream()
                .map(m -> String.valueOf(m.get("id")))
                .reduce((a, b) -> a + "," + b)
                .orElse("");
        LocalDateTime attemptedAt = LocalDateTime.now();
        int claimed = jdbc.update(
                "UPDATE notification_outbox SET delivery_attempts=delivery_attempts+1,last_delivery_attempt_at=? WHERE id IN ("
                        + ids
                        + ") AND status IN ('PENDING','QUEUED','FAILED') AND delivery_attempts<?",
                attemptedAt,
                MAX_DELIVERY_ATTEMPTS);
        if (claimed == 0) return;
        int eventCount = 0;
        try {
            List<Map<String, Object>> events = queuedEvents(taskId, mails);
            eventCount = events.size();
            LocalDateTime deliveryTime = LocalDateTime.now();
            boolean olderEventsOmitted = hasEarlierEvents(taskId, events);
            TaskNotificationEmailRenderer.RenderedEmail rendered =
                    renderer.render(task, events, deliveryTime, olderEventsOmitted);
            String root = Objects.toString(task.get("root_message_id"), "").trim();
            boolean firstMessage = task.get("last_sent_at") == null;
            String subject = subjectForDelivery(
                    Objects.toString(task.get("subject"), ""),
                    renderer.subject(task));
            String messageId = firstMessage && !root.isEmpty()
                    ? root
                    : "<nact-mail-" + UUID.randomUUID() + "@nact.local>";
            JavaMailSender sender = smtpSender();
            var message = sender.createMimeMessage();
            MimeMessageHelper helper =
                    new MimeMessageHelper(message, true, StandardCharsets.UTF_8.name());
            helper.setFrom(mailFrom());
            helper.setTo(recipient);
            helper.setSubject(subject);
            helper.setText(rendered.plainText(), rendered.htmlText());
            message.setHeader("Message-ID", messageId);
            if (!firstMessage && !root.isEmpty()) {
                message.setHeader("In-Reply-To", root);
                message.setHeader("References", root);
            }
            sender.send(message);
            jdbc.update(
                    "UPDATE notification_outbox SET status='SENT',sent_at=?,error=NULL,body='',subject=? WHERE id IN ("
                            + ids + ")",
                    deliveryTime,
                    subject);
            jdbc.update(
                    "UPDATE email_threads SET subject=?,last_sent_at=? WHERE task_id=?",
                    subject,
                    deliveryTime,
                    taskId);
            log.info(
                    "Task notification sent taskId={} userId={} recipient={} eventCount={} messageId={}",
                    taskId,
                    userId,
                    maskRecipient(recipient),
                    eventCount,
                    messageId);
        } catch (Exception e) {
            String error = limitError(e);
            jdbc.update(
                    "UPDATE notification_outbox SET status=CASE WHEN delivery_attempts>=? THEN 'FAILED_FINAL' ELSE 'FAILED' END,error=? WHERE id IN ("
                            + ids + ")",
                    MAX_DELIVERY_ATTEMPTS,
                    error);
            log.warn(
                    "Task notification failed taskId={} userId={} recipient={} eventCount={} error={}",
                    taskId,
                    userId,
                    maskRecipient(recipient),
                    eventCount,
                    error);
        }
    }

    private String limitError(Exception error) {
        return error instanceof ApiException apiError ? apiError.code() : error.getClass().getSimpleName();
    }

    private List<Map<String, Object>> queuedEvents(
            long taskId, List<Map<String, Object>> mails) {
        List<Long> eventIds = mails.stream()
                .map(mail -> mail.get("event_id"))
                .filter(Number.class::isInstance)
                .map(Number.class::cast)
                .map(Number::longValue)
                .distinct()
                .toList();
        if (eventIds.isEmpty()) return List.of();
        String ids = eventIds.stream().map(String::valueOf).reduce((a, b) -> a + "," + b).orElse("0");
        return jdbc.queryForList(
                "SELECT id,event_type,summary,detail,created_at FROM task_events WHERE task_id=? AND id IN ("
                        + ids + ") ORDER BY id DESC",
                taskId);
    }

    private boolean hasEarlierEvents(long taskId, List<Map<String, Object>> events) {
        OptionalLong oldestEventId = events.stream()
                .map(event -> event.get("id"))
                .filter(Number.class::isInstance)
                .mapToLong(value -> ((Number) value).longValue())
                .min();
        if (oldestEventId.isEmpty()) return false;
        Long count = jdbc.queryForObject("""
        SELECT COUNT(*)
        FROM notification_outbox n
        JOIN task_events e ON e.id=n.event_id
        WHERE n.task_id=? AND n.status='SENT' AND e.id<?
        """, Long.class, taskId, oldestEventId.getAsLong());
        return count != null && count > 0;
    }

    static boolean shouldQueueProgressEmail(String eventType, Long certId) {
        if ("STATUS_CHECKED".equals(eventType)) return false;
        return !"INIT".equals(eventType) || certId != null;
    }

    static boolean shouldQueueSecurityAlert(String eventType) {
        return !"STATUS_CHECKED".equals(eventType);
    }

    static String subjectForDelivery(String storedSubject, String currentSubject) {
        if (currentSubject != null && !currentSubject.isBlank()) return currentSubject;
        return storedSubject;
    }

    private void skipSuppressedProgressNotifications() {
        int skipped = jdbc.update("""
        UPDATE notification_outbox n
        JOIN task_events e ON e.id=n.event_id
        SET n.status='SKIPPED',n.error=NULL
        WHERE n.status IN ('PENDING','QUEUED','FAILED')
            AND (e.event_type='STATUS_CHECKED'
                OR (e.event_type='INIT' AND e.cert_id IS NULL))
        """);
        if (skipped > 0) {
            log.info("Skipped {} non-notifiable task progress email records", skipped);
        }
        int unavailable = jdbc.update("""
        UPDATE notification_outbox n
        JOIN users u ON u.id=n.user_id
        JOIN tasks t ON t.id=n.task_id
        LEFT JOIN notification_settings ns ON ns.user_id=n.user_id
        SET n.status='SKIPPED',n.error=NULL
        WHERE n.status IN ('PENDING','QUEUED','FAILED')
            AND (ns.user_id IS NULL OR ns.email_enabled=FALSE OR ns.email_policy='DISABLED'
                OR u.email_verified=FALSE OR u.email IS NULL OR TRIM(u.email)=''
                OR t.user_id<>n.user_id OR t.email_notifications_enabled=FALSE
                OR (ns.email_policy='READY_ONLY' AND NOT EXISTS
                    (SELECT 1 FROM task_events e WHERE e.id=n.event_id AND e.event_type='READY_FOR_CONFIRMATION')))
        """);
        if (unavailable > 0) {
            log.info("Skipped {} task progress email records that are no longer deliverable", unavailable);
        }
    }

    private void skipSuppressedSecurityNotifications() {
        int skipped = jdbc.update("""
        UPDATE task_security_notifications
        SET status='SKIPPED',error=NULL
        WHERE status IN ('QUEUED','FAILED') AND event_type='STATUS_CHECKED'
        """);
        if (skipped > 0) {
            log.info("Skipped {} non-notifiable task status security email records", skipped);
        }
        int unavailable = jdbc.update("""
        UPDATE task_security_notifications n
        JOIN tasks t ON t.id=n.task_id
        JOIN users u ON u.id=t.user_id
        SET n.status='SKIPPED',n.error=NULL
        WHERE n.status IN ('QUEUED','FAILED')
            AND (t.user_id<>n.user_id OR u.email_verified=FALSE
                OR u.email IS NULL OR TRIM(u.email)='')
        """);
        if (unavailable > 0) {
            log.info("Skipped {} task security email records that are no longer deliverable", unavailable);
        }
    }

    private LocalDateTime toLocalDateTime(Object value) {
        if (value == null) return null;
        if (value instanceof LocalDateTime dt) return dt;
        if (value instanceof Timestamp ts) return ts.toLocalDateTime();
        return LocalDateTime.parse(String.valueOf(value).replace(' ', 'T'));
    }

    public void sendTest(String recipient, String subject, String body) throws Exception {
        if (!smtpEnabled())
            throw new ApiException(HttpStatus.CONFLICT, "SMTP_DISABLED", "SMTP is disabled.");
        JavaMailSender sender = smtpSender();
        var message = sender.createMimeMessage();
        MimeMessageHelper helper = new MimeMessageHelper(message, StandardCharsets.UTF_8.name());
        helper.setFrom(mailFrom());
        helper.setTo(recipient.trim());
        helper.setSubject(subject);
        helper.setText(body);
        sender.send(message);
        log.info("Test email sent recipient={}", maskRecipient(recipient));
    }

    public void sendRegistrationLink(
            String recipient, String url, String locale, int expiresMinutes) throws Exception {
        AccountEmailRenderer.RenderedEmail rendered =
                accountRenderer.registration(locale, url, expiresMinutes);
        sendRenderedAccountEmail(recipient, rendered);
    }

    public void sendPasswordResetLink(
            String recipient, String url, String locale, int expiresMinutes) throws Exception {
        AccountEmailRenderer.RenderedEmail rendered =
                accountRenderer.passwordReset(locale, url, expiresMinutes);
        sendRenderedAccountEmail(recipient, rendered);
    }

    public void sendRegistrationLinkAsync(
            String recipient, String url, String locale, int expiresMinutes) {
        dispatchAccountEmail("registration", recipient, () ->
                sendRegistrationLink(recipient, url, locale, expiresMinutes));
    }

    public void sendPasswordResetLinkAsync(
            String recipient, String url, String locale, int expiresMinutes) {
        dispatchAccountEmail("password-reset", recipient, () ->
                sendPasswordResetLink(recipient, url, locale, expiresMinutes));
    }

    public void sendAccountExistsNoticeAsync(String recipient, String locale) {
        dispatchAccountEmail("account-exists", recipient, () -> {
            AccountEmailRenderer.RenderedEmail rendered =
                    accountRenderer.accountExists(locale, loginUrl());
            sendRenderedAccountEmail(recipient, rendered);
        });
    }

    public void sendPasskeyAuthorizationAsync(
            String recipient,
            String url,
            String locale,
            String purpose,
            AccountEmailRenderer.PasskeyAuthorizationContext context) {
        dispatchAccountEmail("passkey-authorization", recipient, () -> {
            sendPasskeyAuthorization(recipient, url, locale, purpose, context);
        });
    }

    public void sendPasskeyAuthorization(
            String recipient,
            String url,
            String locale,
            String purpose,
            AccountEmailRenderer.PasskeyAuthorizationContext context) throws Exception {
        AccountEmailRenderer.RenderedEmail rendered =
                accountRenderer.passkeyAuthorization(locale, url, purpose, context);
        sendRenderedAccountEmail(recipient, rendered);
    }

    public void sendPasskeyChangeCompletedAsync(
            String recipient,
            String locale,
            String purpose,
            AccountEmailRenderer.PasskeyChangeContext context) {
        dispatchAccountEmail("passkey-change-completed", recipient, () -> {
            AccountEmailRenderer.RenderedEmail rendered =
                    accountRenderer.passkeyChangeCompleted(locale, purpose, context);
            sendRenderedAccountEmail(recipient, rendered);
        });
    }

    public void sendPasskeyRiskAsync(long userId, String reason) {
        dispatchAccountEmail("passkey-security-risk", null, () -> {
            Map<String, Object> user = jdbc.query(
                    "SELECT email,email_verified,preferred_locale,status FROM users WHERE id=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    userId);
            if (user == null
                    || !Boolean.TRUE.equals(user.get("email_verified"))
                    || !"ACTIVE".equals(user.get("status"))) {
                return;
            }
            String recipient = Objects.toString(user.get("email"), "").trim();
            if (recipient.isBlank()) return;
            AccountEmailRenderer.RenderedEmail rendered = accountRenderer.passkeyRisk(
                    Objects.toString(user.get("preferred_locale"), ""), reason);
            sendRenderedAccountEmail(recipient, rendered);
        });
    }

    public void dispatchAccountSecurityAsync(String kind, Runnable task) {
        dispatchAccountEmail(kind, null, task::run);
    }

    private String loginUrl() {
        String base = publicBaseUrl.isBlank() ? "" : publicBaseUrl;
        if (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        return base + "/login";
    }

    @FunctionalInterface
    interface AccountEmailTask {
        void run() throws Exception;
    }

    private void dispatchAccountEmail(String kind, String recipient, AccountEmailTask task) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    submitAccountEmail(kind, recipient, task);
                }
            });
            return;
        }
        submitAccountEmail(kind, recipient, task);
    }

    private void submitAccountEmail(String kind, String recipient, AccountEmailTask task) {
        try {
            accountMailExecutor.submit(() -> deliverAccountEmailWithRetries(kind, recipient, task));
        } catch (RejectedExecutionException error) {
            log.warn("Async account email queue is full kind={}", kind);
        }
    }

    void deliverAccountEmailWithRetries(
            String kind, String recipient, AccountEmailTask task) {
        for (int attempt = 1; attempt <= MAX_DELIVERY_ATTEMPTS; attempt++) {
            try {
                task.run();
                return;
            } catch (Exception error) {
                String errorCode = error instanceof ApiException apiError
                        ? apiError.code()
                        : error.getClass().getSimpleName();
                String maskedRecipient = maskRecipient(recipient);
                if (attempt == MAX_DELIVERY_ATTEMPTS) {
                    log.warn(
                            "Async account email abandoned after {} attempts kind={} recipient={} error={}",
                            attempt,
                            kind,
                            maskedRecipient,
                            errorCode);
                    return;
                }
                log.warn(
                        "Async account email attempt failed attempt={} kind={} recipient={} error={}",
                        attempt,
                        kind,
                        maskedRecipient,
                        errorCode);
                if (!waitBeforeAccountMailRetry()) return;
            }
        }
    }

    private static String maskRecipient(String recipient) {
        String value = Objects.toString(recipient, "").trim();
        int at = value.indexOf('@');
        if (at <= 0 || at == value.length() - 1) return value.isEmpty() ? "unavailable" : "***";
        return value.substring(0, 1) + "***" + value.substring(at);
    }

    private boolean waitBeforeAccountMailRetry() {
        if (accountMailRetryDelayMillis == 0) return true;
        try {
            Thread.sleep(accountMailRetryDelayMillis);
            return true;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public void sendEmailUpdateLink(
            String recipient, String url, String locale, int expiresMinutes) throws Exception {
        AccountEmailRenderer.RenderedEmail rendered =
                accountRenderer.emailUpdate(locale, url, expiresMinutes);
        sendRenderedAccountEmail(recipient, rendered);
    }

    public void sendEmailUpdateLinkAsync(
            String recipient, String url, String locale, int expiresMinutes) {
        dispatchAccountEmail("email-update", recipient, () ->
                sendEmailUpdateLink(recipient, url, locale, expiresMinutes));
    }

    private void sendRenderedAccountEmail(
            String recipient, AccountEmailRenderer.RenderedEmail rendered) throws Exception {
        if (!smtpEnabled())
            throw new ApiException(HttpStatus.CONFLICT, "SMTP_DISABLED", "SMTP is disabled.");
        JavaMailSender sender = smtpSender();
        var message = sender.createMimeMessage();
        MimeMessageHelper helper =
                new MimeMessageHelper(message, true, StandardCharsets.UTF_8.name());
        helper.setFrom(mailFrom());
        helper.setTo(recipient.trim());
        helper.setSubject(rendered.subject());
        helper.setText(rendered.plainText(), rendered.htmlText());
        sender.send(message);
        log.info("Account email sent recipient={}", maskRecipient(recipient));
    }

    private boolean smtpEnabled() {
        return settings.bool("smtp.enabled", false);
    }

    private String mailFrom() {
        return settings.get("smtp.from", "").trim();
    }

    private JavaMailSender smtpSender() {
        String host = settings.get("smtp.host", "").trim();
        String from = mailFrom();
        if (host.isBlank() || from.isBlank())
            throw new ApiException(HttpStatus.CONFLICT, "SMTP_NOT_CONFIGURED", "SMTP configuration is incomplete.");
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(host);
        sender.setPort(settings.integer("smtp.port", 465));
        sender.setUsername(settings.get("smtp.username", ""));
        sender.setPassword(settings.get("smtp.password", ""));
        Properties props = sender.getJavaMailProperties();
        props.put("mail.smtp.auth", String.valueOf(settings.bool("smtp.auth", true)));
        props.put(
                "mail.smtp.starttls.enable",
                String.valueOf(settings.bool("smtp.starttls", false)));
        props.put(
                "mail.smtp.starttls.required",
                String.valueOf(settings.bool("smtp.starttls", false)));
        props.put("mail.smtp.ssl.enable", String.valueOf(settings.bool("smtp.ssl", true)));
        props.put("mail.smtp.ssl.checkserveridentity", "true");
        props.put(
                "mail.smtp.connectiontimeout", settings.get("smtp.connection_timeout_ms", "15000"));
        props.put("mail.smtp.timeout", settings.get("smtp.timeout_ms", "15000"));
        props.put("mail.smtp.writetimeout", settings.get("smtp.write_timeout_ms", "15000"));
        return sender;
    }
}
