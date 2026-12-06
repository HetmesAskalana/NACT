package com.unacas.nact.task;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.notification.NotificationService;
import com.unacas.nact.packagegen.BundleService;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.realtime.SseHub;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.*;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.annotation.Transactional;

@org.springframework.stereotype.Service
public class TaskService {
    @FunctionalInterface
    public interface AgentCredentialPolicy {
        void enforce(String lockedTaskStatus);
    }

    private static final Set<String> OPEN_TASK_STATUSES = Set.of(
            "CREATED",
            "RUNNING",
            "NEED_USER_ACTION",
            "BLOCKED",
            "PENDING_CONFIRMATION",
            "FAILED");
    private static final Set<String> CLOSED_TASK_STATUSES = Set.of(
            "CONFIRMED_DONE", "CANCELLED", "EXPIRED");
    private static final Set<String> AGENT_REPORT_EVENTS = Set.of(
            "MILESTONE",
            "PLAN_CREATED",
            "FILES_ANALYZED",
            "CODE_CHANGED",
            "TEST_STARTED",
            "TEST_FAILED",
            "TEST_PASSED",
            "RESUMED",
            "HEARTBEAT");
    private static final int AGENT_REPORT_SUMMARY_MAX = 160;
    private static final int AGENT_REPORT_DETAIL_MAX = 500;
    private static final String PACKAGE_CACHE_VERSION = "licensed-v3";

    private final SecureRandom random = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final PkiService pki;
    private final BundleService bundles;
    private final SseHub sse;
    private final NotificationService notifications;
    private final String packageCachePath;
    private final int packageLinkExpiresSeconds;
    private final int packageLinkMaxUses;
    private final int packageLinkHourlyCreateLimit;

    public TaskService(
            JdbcTemplate jdbc,
            PkiService pki,
            BundleService bundles,
            SseHub sse,
            NotificationService notifications,
            @Value("${nact.package.cache-path:./backend/package-cache}") String packageCachePath,
            @Value("${nact.package.link-expires-seconds:300}") int packageLinkExpiresSeconds,
            @Value("${nact.package.link-max-uses:3}") int packageLinkMaxUses,
            @Value("${nact.package.link-hourly-create-limit:30}")
                    int packageLinkHourlyCreateLimit) {
        this.jdbc = jdbc;
        this.pki = pki;
        this.bundles = bundles;
        this.sse = sse;
        this.notifications = notifications;
        this.packageCachePath = packageCachePath;
        this.packageLinkExpiresSeconds = Math.max(60, packageLinkExpiresSeconds);
        this.packageLinkMaxUses = Math.max(1, packageLinkMaxUses);
        this.packageLinkHourlyCreateLimit = Math.max(1, packageLinkHourlyCreateLimit);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> create(
            long userId, String title, String summary, Boolean emailNotificationsEnabled)
            throws Exception {
        title = validatedTaskText(title, 255, "title");
        summary = validatedTaskText(summary, 10_000, "summary");
        String key = "task_" + UUID.randomUUID().toString().replace("-", "");
        LocalDateTime now = LocalDateTime.now();
        boolean taskMail = emailNotificationsEnabled == null
                ? defaultTaskEmailEnabled(userId)
                : emailNotificationsEnabled;
        jdbc.update(
                "INSERT INTO tasks(task_key,user_id,title,summary,email_notifications_enabled,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                key,
                userId,
                emptyToNull(title),
                emptyToNull(summary),
                taskMail,
                "CREATED",
                now,
                now);
        long id = jdbc.queryForObject("SELECT id FROM tasks WHERE task_key=?", Long.class, key);
        pki.issue(id);
        event(id, "INIT", "Task created", "Waiting for Agent initialization.", null, null, null);
        sse.publishAfterCommit(userId, "task-updated", detail(id));
        return detail(id);
    }

    public Map<String, Object> detail(long id) {
        Map<String, Object> task = jdbc.query(
                "SELECT t.*,u.username owner_username FROM tasks t JOIN users u ON u.id=t.user_id WHERE t.id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                id);
        if (task == null) throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        task.put(
                "events",
                jdbc.queryForList("SELECT * FROM task_events WHERE task_id=? ORDER BY id DESC", id));
        return task;
    }

    public void event(
            long taskId,
            String type,
            String summary,
            String detail,
            Long certId,
            String ip,
            String bodyHash) {
        String safeType = limit(type, 64);
        String safeSummary = limit(summary, 512);
        String safeDetail = limit(detail, 10_000);
        jdbc.update(
                "INSERT INTO task_events(task_id,event_type,summary,detail,cert_id,source_ip,body_hash,created_at) VALUES(?,?,?,?,?,?,?,?)",
                taskId,
                safeType,
                safeSummary,
                safeDetail,
                certId,
                limit(ip, 64),
                limit(bodyHash, 128),
                LocalDateTime.now());
        Long eventId = jdbc.queryForObject("SELECT LAST_INSERT_ID()", Long.class);
        notifications.onTaskEvent(
                taskId,
                eventId == null ? 0 : eventId,
                safeType,
                safeSummary,
                safeDetail,
                certId);
    }

    @Transactional
    public Map<String, Object> recordAgentStatus(
            long taskId,
            AgentCredentialPolicy credentialPolicy) {
        String currentStatus = jdbc.query(
                "SELECT status FROM tasks WHERE id=? FOR UPDATE",
                result -> result.next() ? result.getString(1) : null,
                taskId);
        if (currentStatus == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        }
        if (!OPEN_TASK_STATUSES.contains(currentStatus)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CLOSED",
                    "Task status " + currentStatus + " is closed and cannot accept Agent status reports.");
        }
        credentialPolicy.enforce(currentStatus);

        LocalDateTime now = LocalDateTime.now();
        int updated = jdbc.update(
                "UPDATE tasks SET last_status_checked_at=? WHERE id=? AND status=?",
                now,
                taskId,
                currentStatus);
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CLOSED",
                    "The task state changed concurrently. Check status and retry the status request.");
        }
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("id", taskId);
        status.put("status", currentStatus);
        status.put("last_status_checked_at", now);
        return status;
    }

    @Transactional
    public Map<String, Object> updateMetadata(
            long taskId, long userId, String title, String summary) {
        String safeTitle = validatedTaskText(title, 255, "title");
        String safeSummary = validatedTaskText(summary, 10_000, "summary");
        int updated = jdbc.update(
                "UPDATE tasks SET title=?,summary=?,updated_at=? WHERE id=? AND user_id=? AND status NOT IN ('CONFIRMED_DONE','CANCELLED','EXPIRED')",
                safeTitle,
                safeSummary,
                LocalDateTime.now(),
                taskId,
                userId);
        if (updated != 1) {
            Map<String, Object> current = jdbc.query(
                    "SELECT user_id,status FROM tasks WHERE id=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    taskId);
            if (current == null)
                throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
            if (((Number) current.get("user_id")).longValue() != userId)
                throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can update only your own tasks.");
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed; its title and summary cannot be changed.");
        }
        return detail(taskId);
    }

    @Transactional
    public Map<String, Object> confirm(
            long taskId, long userId, String sourceIp) {
        LocalDateTime now = LocalDateTime.now();
        int updated = jdbc.update(
                "UPDATE tasks SET status='CONFIRMED_DONE',confirmed_done_at=?,updated_at=? WHERE id=? AND user_id=? AND status='PENDING_CONFIRMATION'",
                now,
                now,
                taskId,
                userId);
        if (updated != 1) {
            Map<String, Object> current = jdbc.query(
                    "SELECT user_id,status FROM tasks WHERE id=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    taskId);
            if (current == null)
                throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
            if (((Number) current.get("user_id")).longValue() != userId)
                throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can confirm only your own tasks.");
            throw new ApiException(HttpStatus.CONFLICT, "INVALID_STATE", "The task is not waiting for confirmation.");
        }
        pki.revokeTask(taskId);
        deleteTaskCertificates(taskId);
        int invalidatedLinks = invalidateTaskPackageLinks(taskId);
        event(
                taskId,
                "CONFIRMED_DONE",
                "Completion confirmed by user",
                "Task credentials, package links, and cached packages were revoked immediately. Invalidated links: "
                        + invalidatedLinks
                        + ".",
                null,
                sourceIp,
                null);
        return detail(taskId);
    }

    private void deleteTaskCertificates(long taskId) {
        jdbc.update("DELETE FROM task_certificates WHERE task_id=?", taskId);
    }

    @Transactional
    public Map<String, Object> rejectAcceptance(
            long taskId, long userId, String reason, String sourceIp) {
        String safeReason = validatedTaskText(reason, 2_000, "reason");
        if (safeReason != null
                && safeReason.chars().anyMatch(
                        character -> Character.isISOControl(character)
                                && character != '\n'
                                && character != '\r'
                                && character != '\t')) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_TASK_FIELD",
                    "reason must not contain control characters.");
        }
        LocalDateTime now = LocalDateTime.now();
        int updated = jdbc.update(
                "UPDATE tasks SET status='RUNNING',ready_at=NULL,updated_at=? WHERE id=? AND user_id=? AND status='PENDING_CONFIRMATION'",
                now,
                taskId,
                userId);
        if (updated != 1) {
            Map<String, Object> current = jdbc.query(
                    "SELECT user_id,status FROM tasks WHERE id=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    taskId);
            if (current == null)
                throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
            if (((Number) current.get("user_id")).longValue() != userId)
                throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can review only your own tasks.");
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "INVALID_STATE",
                    "The task is not waiting for confirmation.");
        }

        event(
                taskId,
                "ACCEPTANCE_REJECTED",
                "Acceptance rejected by user",
                safeReason == null ? "" : safeReason,
                null,
                sourceIp,
                null);
        return detail(taskId);
    }

    public Map<String, Object> pendingAcceptanceFeedback(long taskId) {
        return jdbc.query(
                "SELECT detail FROM task_events WHERE task_id=? AND event_type='ACCEPTANCE_REJECTED'"
                        + " AND id > COALESCE((SELECT MAX(id) FROM task_events WHERE task_id=?"
                        + " AND cert_id IS NOT NULL AND event_type NOT IN"
                        + " ('STATUS_CHECKED','CREDENTIAL_ROTATED','CREDENTIAL_CONVERGED','CREDENTIALS_REISSUED_BY_OWNER')), 0)"
                        + " ORDER BY id DESC LIMIT 1",
                result -> {
                    if (!result.next()) return null;
                    Map<String, Object> feedback = new LinkedHashMap<>();
                    feedback.put("rejected", true);
                    feedback.put("reason", Objects.toString(result.getString("detail"), ""));
                    return feedback;
                },
                taskId,
                taskId);
    }

    @Transactional
    public Map<String, Object> cancel(long taskId, String sourceIp) {
        LocalDateTime now = LocalDateTime.now();
        int updated = jdbc.update(
                "UPDATE tasks SET status='CANCELLED',cancelled_at=?,updated_at=? WHERE id=? AND status IN ('CREATED','RUNNING','NEED_USER_ACTION','BLOCKED','PENDING_CONFIRMATION','FAILED')",
                now,
                now,
                taskId);
        if (updated != 1) {
            Map<String, Object> current = jdbc.query(
                    "SELECT status FROM tasks WHERE id=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    taskId);
            if (current == null)
                throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is already closed and cannot be cancelled again.");
        }
        pki.revokeTask(taskId);
        deleteTaskCertificates(taskId);
        int invalidatedLinks = invalidateTaskPackageLinks(taskId);
        event(
                taskId,
                "CANCELLED",
                "Task cancelled",
                "Task credentials, package links, and cached packages were revoked. Invalidated links: "
                        + invalidatedLinks
                        + ".",
                null,
                sourceIp,
                null);
        return detail(taskId);
    }

    @Transactional(rollbackFor = Exception.class)
    public synchronized Map<String, Object> revokeAllCredentialsAndReissue(
            long taskId, long userId, String sourceIp) throws Exception {
        Map<String, Object> task = jdbc.query(
                "SELECT id,user_id,status FROM tasks WHERE id=? FOR UPDATE",
                result -> result.next() ? AuthService.row(result) : null,
                taskId);
        if (task == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        }
        if (((Number) task.get("user_id")).longValue() != userId) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "FORBIDDEN",
                    "You can reset credentials only for your own tasks.");
        }
        if (CLOSED_TASK_STATUSES.contains(String.valueOf(task.get("status")))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CLOSED",
                    "The task is closed; its credentials cannot be reissued.");
        }

        PkiService.CredentialReset reset = pki.revokeAndReissueTask(taskId);
        int invalidatedLinks = invalidateTaskPackageLinks(taskId);
        event(
                taskId,
                "CREDENTIALS_REISSUED_BY_OWNER",
                "Task credentials revoked and reissued",
                "The task owner revoked every previous credential. A new credential is ready for future task-package downloads.",
                reset.certId(),
                sourceIp,
                null);
        Map<String, Object> current = detail(taskId);
        sse.publishAfterCommit(userId, "task-updated", current);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("task", current);
        response.put("revoked_credentials", reset.revokedCount());
        response.put("invalidated_package_links", invalidatedLinks);
        response.put("new_credential_ready", true);
        return response;
    }

    @Transactional
    public Map<String, Object> reportAgentEvent(
            long taskId,
            String eventType,
            Map<String, Object> data,
            Long certId,
            String sourceIp,
            String bodyHash,
            AgentCredentialPolicy credentialPolicy) {
        validateAgentEventPayload(eventType, data);
        String summary = agentText(data, "summary", eventType);
        String detail = agentText(data, "detail", "");
        if (detail.isBlank()) detail = agentText(data, "reason", "");
        String currentStatus = jdbc.query(
                "SELECT status FROM tasks WHERE id=? FOR UPDATE",
                result -> result.next() ? result.getString(1) : null,
                taskId);
        if (currentStatus == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        }
        AgentTransition transition = agentTransition(currentStatus, eventType);
        if (transition == null) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "INVALID_TASK_TRANSITION",
                    invalidTransitionMessage(currentStatus, eventType));
        }
        credentialPolicy.enforce(currentStatus);
        if ("INIT".equals(eventType)) {
            applyInitMetadata(taskId, data);
        }

        LocalDateTime now = LocalDateTime.now();
        int updated;
        if ("READY_FOR_CONFIRMATION".equals(eventType)) {
            updated = jdbc.update(
                    "UPDATE tasks SET status=?,ready_at=?,updated_at=?,last_reported_at=? WHERE id=? AND status=?",
                    transition.nextStatus(),
                    now,
                    now,
                    now,
                    taskId,
                    currentStatus);
        } else {
            updated = jdbc.update(
                    "UPDATE tasks SET status=?,ready_at=NULL,updated_at=?,last_reported_at=? WHERE id=? AND status=?",
                    transition.nextStatus(),
                    now,
                    now,
                    taskId,
                    currentStatus);
        }
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "INVALID_TASK_TRANSITION",
                    "The task state changed concurrently. Check status and retry the report.");
        }
        event(
                taskId,
                eventType,
                summary,
                detail,
                certId,
                sourceIp,
                bodyHash);
        return detail(taskId);
    }

    public boolean isAllowedAgentReportEvent(String eventType) {
        return AGENT_REPORT_EVENTS.contains(eventType);
    }

    public static void validateAgentEventPayload(
            String eventType, Map<String, Object> data) {
        if (!Set.of(
                            "INIT",
                            "NEED_USER_ACTION",
                            "BLOCKED",
                            "READY_FOR_CONFIRMATION",
                            "FAILED")
                        .contains(eventType)
                && !AGENT_REPORT_EVENTS.contains(eventType)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_TYPE",
                    "Unsupported Agent event type.");
        }
        String summary = optionalAgentText(data, "summary");
        String detail = optionalAgentText(data, "detail");
        String reason = agentText(data, "reason", "");
        boolean detailedReport = AGENT_REPORT_EVENTS.contains(eventType)
                || Set.of("NEED_USER_ACTION", "BLOCKED", "READY_FOR_CONFIRMATION", "FAILED")
                        .contains(eventType);
        if (detailedReport) {
            requireAgentField(summary, "summary", eventType);
            requireAgentField(detail, "detail", eventType);
        }
        validateLength(
                summary,
                detailedReport ? AGENT_REPORT_SUMMARY_MAX : 512,
                "summary");
        validateLength(
                detail,
                detailedReport ? AGENT_REPORT_DETAIL_MAX : 10_000,
                "detail");
        validateLength(reason, 10_000, "reason");
        if ("INIT".equals(eventType)) {
            String title = optionalAgentText(data, "title");
            String initSummary = optionalAgentText(data, "summary");
            validateLength(title, 255, "title");
            validateLength(initSummary, 10_000, "summary");
            if (title != null && title.chars().anyMatch(Character::isISOControl)) {
                throw new ApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_EVENT_PAYLOAD",
                        "Agent field title must not contain control characters.");
            }
        }
    }

    public static boolean canAcceptAgentRequest(
            String currentStatus, String eventType) {
        if ("STATUS_CHECKED".equals(eventType)) {
            return OPEN_TASK_STATUSES.contains(currentStatus);
        }
        return agentTransition(currentStatus, eventType) != null;
    }

    public static String agentStatusMessage(String status) {
        return switch (status) {
            case "CREATED" -> "The task is open and has not been initialized. Run `nactcli init` before reporting progress.";
            case "RUNNING" -> "The task is open and running. Continue reporting progress.";
            case "NEED_USER_ACTION" -> "The task is waiting for an interactive permission, confirmation, or answer on the Agent-running device. After the user completes that action and work can continue, run `nactcli resume` before reporting more progress.";
            case "BLOCKED" -> "The task is open but blocked. Run `nactcli resume` when work can continue.";
            case "FAILED" -> "The task remains open after a failed run. If work on it continues, run `nactcli resume` to return it to RUNNING before reporting; do not run `nactcli init`.";
            case "PENDING_CONFIRMATION" -> "You previously ran `nactcli ready`, so the task is awaiting the owner's confirmation in the web UI. It is not finished or closed. If work on the task continues for any reason (for example this session received further instructions), run `nactcli resume` to return it to RUNNING, keep working, and run `nactcli ready` again when it is ready for review; do not run `nactcli init`. Do not infer the owner's decision from this state.";
            case "CONFIRMED_DONE" -> "The task was confirmed complete by the user and is closed.";
            case "CANCELLED" -> "The task was cancelled and is closed.";
            case "EXPIRED" -> "The task expired and is closed.";
            default -> "The task has an unknown state. Contact the task owner before continuing.";
        };
    }

    static AgentTransition agentTransition(String currentStatus, String eventType) {
        if (!OPEN_TASK_STATUSES.contains(currentStatus)) return null;
        return switch (eventType) {

            case "INIT" -> Set.of("CREATED", "RUNNING").contains(currentStatus)
                    ? new AgentTransition("RUNNING")
                    : null;
            case "BLOCKED" -> Set.of("RUNNING", "BLOCKED").contains(currentStatus)
                    ? new AgentTransition("BLOCKED")
                    : null;
            case "NEED_USER_ACTION" -> Set.of("RUNNING", "NEED_USER_ACTION")
                            .contains(currentStatus)
                    ? new AgentTransition("NEED_USER_ACTION")
                    : null;

            case "RESUMED" -> Set.of(
                                    "RUNNING",
                                    "NEED_USER_ACTION",
                                    "BLOCKED",
                                    "FAILED",
                                    "PENDING_CONFIRMATION")
                            .contains(currentStatus)
                    ? new AgentTransition("RUNNING")
                    : null;
            case "READY_FOR_CONFIRMATION" -> Set.of("RUNNING", "PENDING_CONFIRMATION")
                            .contains(currentStatus)
                    ? new AgentTransition("PENDING_CONFIRMATION")
                    : null;
            case "FAILED" -> new AgentTransition("FAILED");
            default -> AGENT_REPORT_EVENTS.contains(eventType) && "RUNNING".equals(currentStatus)
                    ? new AgentTransition("RUNNING")
                    : null;
        };
    }

    static String invalidTransitionMessage(String currentStatus, String eventType) {
        if (CLOSED_TASK_STATUSES.contains(currentStatus)) {
            return "Task status " + currentStatus + " is closed and cannot accept Agent event "
                    + eventType + ".";
        }
        if (Set.of("NEED_USER_ACTION", "FAILED", "PENDING_CONFIRMATION")
                .contains(currentStatus)) {
            return "Task status " + currentStatus + " cannot accept Agent event " + eventType
                    + ". Run `nactcli resume` to continue the task before reporting more progress; do not run `nactcli init`.";
        }
        if ("CREATED".equals(currentStatus)) {
            return "Task status CREATED cannot accept Agent event " + eventType
                    + ". Run `nactcli init` before reporting progress.";
        }
        if ("BLOCKED".equals(currentStatus)) {
            return "Task status BLOCKED cannot accept Agent event " + eventType
                    + ". Run `nactcli resume` to return the task to RUNNING first.";
        }
        return "Task status " + currentStatus + " cannot accept Agent event " + eventType + ".";
    }

    record AgentTransition(String nextStatus) {}

    private void applyInitMetadata(long taskId, Map<String, Object> data) {
        String title = optionalAgentText(data, "title");
        String summary = optionalAgentText(data, "summary");
        validateLength(title, 255, "title");
        validateLength(summary, 10_000, "summary");
        if (title != null && title.chars().anyMatch(Character::isISOControl)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_PAYLOAD",
                    "Agent field title must not contain control characters.");
        }
        if (title == null && summary == null) return;
        jdbc.update("""
        UPDATE tasks
        SET title = CASE WHEN (title IS NULL OR TRIM(title) = '') AND ? IS NOT NULL THEN ? ELSE title END,
            summary = CASE WHEN (summary IS NULL OR TRIM(summary) = '') AND ? IS NOT NULL THEN ? ELSE summary END,
            updated_at = ?
        WHERE id = ?
        """, title, title, summary, summary, LocalDateTime.now(), taskId);
    }

    private static String agentText(
            Map<String, Object> data, String key, String defaultValue) {
        Object value = data.get(key);
        if (value == null) return defaultValue;
        if (!(value instanceof String text)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_PAYLOAD",
                    "Agent field " + key + " must be a string.");
        }
        return text.trim().isEmpty() ? defaultValue : text.trim();
    }

    private static String optionalAgentText(Map<String, Object> data, String key) {
        Object value = data.get(key);
        if (value == null) return null;
        if (!(value instanceof String text)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_PAYLOAD",
                    "Agent field " + key + " must be a string.");
        }
        return emptyToNull(text.trim());
    }

    private static void requireAgentField(String value, String field, String eventType) {
        if (value == null) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_PAYLOAD",
                    "Agent field " + field + " is required for event " + eventType + ".");
        }
    }

    private static void validateLength(String value, int max, String field) {
        if (value != null && value.codePointCount(0, value.length()) > max) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "FIELD_TOO_LONG",
                    field + " must not exceed " + max + " characters.");
        }
    }

    private boolean defaultTaskEmailEnabled(long userId) {
        notifications.prepareSettingsForUpdate(userId);
        Map<String, Object> row = notifications.settingsForUser(userId);
        return Boolean.TRUE.equals(row.get("email_verified"))
                && Boolean.TRUE.equals(row.get("default_task_email_enabled"));
    }

    private TaskPackage buildPackage(long taskId, String resourcePath, String platform)
            throws Exception {
        String target = normalizePlatform(platform);
        Map<String, Object> fresh = pki.packageCredential(taskId).credential();
        Map<String, Object> task = jdbc.queryForMap("SELECT * FROM tasks WHERE id=?", taskId);
        Map<String, String> bundle = bundles.bundle(taskId, (String) task.get("task_key"), fresh);
        return "linux".equals(target)
                ? linuxPackage(task, fresh, bundle, resourcePath)
                : windowsPackage(task, fresh, bundle, resourcePath);
    }

    @Transactional(rollbackFor = Exception.class)
    public synchronized Map<String, Object> createPackageLink(
            long taskId, long userId, String platform)
            throws Exception {
        String target = normalizePlatform(platform);
        Map<String, Object> task = jdbc.query(
                "SELECT user_id,status FROM tasks WHERE id=?",
                result -> result.next() ? AuthService.row(result) : null,
                taskId);
        if (task == null)
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        if (((Number) task.get("user_id")).longValue() != userId)
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can download packages only for your own tasks.");
        if (Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED").contains(task.get("status")))
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed; a task package cannot be generated.");
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime expires = now.plusSeconds(packageLinkExpiresSeconds);
        Map<String, Object> existing = activePackageLink(taskId, userId, target, now);
        if (existing != null) {
            jdbc.update(
                    "UPDATE task_package_links SET expires_at=? WHERE id=?",
                    expires,
                    existing.get("id"));
            existing.put("expires_at", expires);
            return packageLinkPayload(existing, true);
        }
        Long recent = jdbc.queryForObject(
                "SELECT COUNT(*) FROM task_package_links WHERE user_id=? AND created_at>=?",
                Long.class,
                userId,
                now.minusHours(1));
        if (recent != null && recent >= packageLinkHourlyCreateLimit) {
            throw new ApiException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "PACKAGE_LINK_RATE_LIMIT",
                    "Too many new task-package links were requested within one hour. Try again later.");
        }
        String token = randomToken();
        jdbc.update(
                "INSERT INTO task_package_links(token_hash,token_value,task_id,user_id,platform,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                tokenHash(token),
                token,
                taskId,
                userId,
                target,
                expires,
                now);
        Map<String, Object> created = jdbc.query(
                "SELECT * FROM task_package_links WHERE token_hash=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                tokenHash(token));
        return packageLinkPayload(created, false);
    }

    @Transactional(rollbackFor = Exception.class)
    public synchronized PackageDownload packageForToken(String token, String resourcePath)
            throws Exception {
        if (token == null || token.isBlank() || token.length() > 256) {
            throw new ApiException(HttpStatus.NOT_FOUND, "PACKAGE_LINK_NOT_FOUND", "The download link does not exist or has expired.");
        }
        LocalDateTime now = LocalDateTime.now();
        Map<String, Object> link = packageLinkByToken(token);
        if (link == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "PACKAGE_LINK_NOT_FOUND", "The download link does not exist or has expired.");
        }
        if (!asLocalDateTime(link.get("expires_at")).isAfter(now)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "PACKAGE_LINK_EXPIRED", "The download link does not exist or has expired.");
        }
        long used = ((Number) link.get("used_count")).longValue();
        if (used >= packageLinkMaxUses) {
            throw new ApiException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "PACKAGE_LINK_USED_UP",
                    "This task-package link has reached its maximum download count.");
        }
        String taskStatus = jdbc.queryForObject(
                "SELECT status FROM tasks WHERE id=?",
                String.class,
                link.get("task_id"));
        if (Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED").contains(taskStatus)) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed, so this download link is no longer valid.");
        }
        TaskPackage taskPackage = cachedOrBuildPackage(link, resourcePath);
        int updated = jdbc.update(
                """
        UPDATE task_package_links
        SET used_count=used_count+1,last_used_at=?
        WHERE id=? AND used_count<? AND expires_at>?
        """,
                now,
                link.get("id"),
                packageLinkMaxUses,
                now);
        if (updated == 0) {
            throw new ApiException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "PACKAGE_LINK_USED_UP",
                    "This task-package link has reached its maximum download count.");
        }
        return new PackageDownload(
                taskPackage,
                ((Number) link.get("task_id")).longValue(),
                ((Number) link.get("user_id")).longValue(),
                ((Number) link.get("id")).longValue(),
                packageLinkMaxUses - ((int) used + 1));
    }

    private Map<String, Object> activePackageLink(
            long taskId, long userId, String platform, LocalDateTime now) {
        return jdbc.query(
                """
        SELECT * FROM task_package_links
        WHERE task_id=? AND user_id=? AND platform=? AND expires_at>? AND used_count<?
        ORDER BY id DESC LIMIT 1
        """,
                rs -> rs.next() ? AuthService.row(rs) : null,
                taskId,
                userId,
                platform,
                now,
                packageLinkMaxUses);
    }

    private Map<String, Object> packageLinkByToken(String token) throws Exception {
        return jdbc.query(
                "SELECT * FROM task_package_links WHERE token_hash=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                tokenHash(token));
    }

    private Map<String, Object> packageLinkPayload(Map<String, Object> link, boolean reused) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", link.get("token_value"));
        body.put("platform", link.get("platform"));
        body.put("expires_at", link.get("expires_at"));
        body.put("expires_seconds", packageLinkExpiresSeconds);
        body.put("max_uses", packageLinkMaxUses);
        body.put(
                "uses_remaining",
                packageLinkMaxUses - ((Number) link.get("used_count")).intValue());
        body.put("reused", reused);
        return body;
    }

    private TaskPackage cachedOrBuildPackage(Map<String, Object> link, String resourcePath)
            throws Exception {
        String path = Objects.toString(link.get("package_path"), "");
        String filename = Objects.toString(link.get("package_filename"), "");
        String contentType = Objects.toString(link.get("package_content_type"), "");
        long taskId = ((Number) link.get("task_id")).longValue();
        long linkId = ((Number) link.get("id")).longValue();
        String platform = String.valueOf(link.get("platform"));
        if (!path.isBlank() && !filename.isBlank() && !contentType.isBlank()) {
            Path cached = Path.of(path).toAbsolutePath().normalize();
            Path expected = packageCacheFile(linkId, taskId, platform, filename);
            if (cached.equals(expected) && Files.isRegularFile(expected)) {
                return new TaskPackage(
                        Files.readAllBytes(expected),
                        filename,
                        contentType,
                        platform);
            }
        }
        TaskPackage taskPackage = buildPackage(taskId, resourcePath, platform);
        Path cacheFile = packageCacheFile(
                linkId,
                taskId,
                taskPackage.platform(),
                taskPackage.filename());
        writePrivateCacheFile(cacheFile, taskPackage.bytes());
        jdbc.update(
                """
        UPDATE task_package_links
        SET package_path=?,package_filename=?,package_content_type=?,package_created_at=?
        WHERE id=?
        """,
                cacheFile.toString(),
                taskPackage.filename(),
                taskPackage.contentType(),
                LocalDateTime.now(),
                link.get("id"));
        return taskPackage;
    }

    private Path packageCacheFile(long linkId, long taskId, String platform, String filename)
            throws IOException {
        Path dir = Path.of(packageCachePath).toAbsolutePath().normalize();
        Files.createDirectories(dir);
        setPrivateDirectoryPermissions(dir);
        String ext = filename.endsWith(".zip") ? ".zip" : ".tar.gz";
        return dir.resolve("task-" + taskId + "-link-" + linkId + "-" + platform
                + "-" + PACKAGE_CACHE_VERSION + ext);
    }

    private void writePrivateCacheFile(Path target, byte[] data) throws IOException {
        Path temporary = Files.createTempFile(target.getParent(), ".nact-package-", ".tmp");
        try {
            setPrivateFilePermissions(temporary);
            Files.write(
                    temporary,
                    data,
                    StandardOpenOption.TRUNCATE_EXISTING);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            try {
                Files.move(
                        temporary,
                        target,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
            }
            setPrivateFilePermissions(target);
            forceDirectory(target.getParent());
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void setPrivateDirectoryPermissions(Path path) throws IOException {
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class) != null) {
            Files.setPosixFilePermissions(
                    path,
                    EnumSet.of(
                            PosixFilePermission.OWNER_READ,
                            PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.OWNER_EXECUTE));
        }
    }

    private static void setPrivateFilePermissions(Path path) throws IOException {
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class) != null) {
            Files.setPosixFilePermissions(
                    path,
                    EnumSet.of(
                            PosixFilePermission.OWNER_READ,
                            PosixFilePermission.OWNER_WRITE));
        }
    }

    @Scheduled(
            fixedDelayString = "${nact.package.cache-cleanup-delay-ms:60000}",
            initialDelayString = "${nact.package.cache-cleanup-initial-delay-ms:60000}")
    public synchronized void cleanupExpiredPackageLinks() {
        try {
            LocalDateTime cutoff = LocalDateTime.now().minusMinutes(10);
            LocalDateTime recordCutoff = LocalDateTime.now().minusHours(1);
            List<Map<String, Object>> cached = jdbc.queryForList(
                    "SELECT id,package_path FROM task_package_links WHERE expires_at<? AND package_path IS NOT NULL",
                    cutoff);
            for (Map<String, Object> row : cached) {
                deleteCacheFile(Objects.toString(row.get("package_path"), ""));
                jdbc.update(
                        """
                UPDATE task_package_links
                SET package_path=NULL,package_filename=NULL,package_content_type=NULL,package_created_at=NULL
                WHERE id=?
                """,
                        row.get("id"));
            }
            jdbc.update(
                    "DELETE FROM task_package_links WHERE expires_at<? AND created_at<?",
                    cutoff,
                    recordCutoff);
            deleteOrphanCacheFiles(Instant.now().minus(Duration.ofMinutes(10)));
        } catch (Exception e) {
            System.err.println("NACT package cache cleanup failed: " + e.getMessage());
        }
    }

    private void deleteCacheFile(String path) throws IOException {
        if (path == null || path.isBlank()) return;
        Path base = Path.of(packageCachePath).toAbsolutePath().normalize();
        Path target = Path.of(path).toAbsolutePath().normalize();
        if (target.startsWith(base)) Files.deleteIfExists(target);
    }

    private int invalidateTaskPackageLinks(long taskId) {
        List<String> paths = jdbc.queryForList(
                "SELECT package_path FROM task_package_links WHERE task_id=? AND package_path IS NOT NULL",
                String.class,
                taskId);
        try {
            for (String path : paths) deleteCacheFile(path);
        } catch (IOException error) {
            throw new IllegalStateException(
                    "Failed to invalidate a cached task package; the task transaction was rolled back.",
                    error);
        }
        return jdbc.update("DELETE FROM task_package_links WHERE task_id=?", taskId);
    }

    private void deleteOrphanCacheFiles(Instant olderThan) throws IOException {
        Path base = Path.of(packageCachePath).toAbsolutePath().normalize();
        if (!Files.isDirectory(base)) return;
        Set<Path> referenced = new HashSet<>();
        for (String path : jdbc.queryForList(
                "SELECT package_path FROM task_package_links WHERE package_path IS NOT NULL",
                String.class)) {
            if (path != null && !path.isBlank()) {
                referenced.add(Path.of(path).toAbsolutePath().normalize());
            }
        }
        try (var stream = Files.list(base)) {
            stream.filter(Files::isRegularFile)
                    .filter(path -> !referenced.contains(path.toAbsolutePath().normalize()))
                    .forEach(path -> {
                try {
                    if (Files.getLastModifiedTime(path).toInstant().isBefore(olderThan)) {
                        Files.deleteIfExists(path);
                    }
                } catch (IOException e) {
                    System.err.println("NACT package cache file cleanup failed: " + path);
                }
            });
        }
    }

    private LocalDateTime asLocalDateTime(Object value) {
        if (value instanceof LocalDateTime time) return time;
        if (value instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        return LocalDateTime.parse(String.valueOf(value).replace(" ", "T"));
    }

    private TaskPackage linuxPackage(
            Map<String, Object> task,
            Map<String, Object> fresh,
            Map<String, String> bundle,
            String resourcePath)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GzipCompressorOutputStream gzip = new GzipCompressorOutputStream(baos);
                TarArchiveOutputStream tar = new TarArchiveOutputStream(gzip)) {
            String target = "linux";
            tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
            put(tar, "NACT_TASK.md", taskGuide(task, target), 0644);
            put(tar, ".nact/.gitignore", "*\n", 0644);
            put(tar, ".nact/LICENSE", packageLicense("LICENSE"), 0644);
            put(tar, ".nact/bundle.nact", bundle.get("bundle"), 0600);
            put(tar, ".nact/bundle.sig", bundle.get("signature"), 0600);
            put(tar, ".nact/ca-chain.crt", Objects.toString(fresh.get("ca_chain"), ""), 0644);
            copyRequired(tar, Path.of(resourcePath, "nactcli"), ".nact/bin/nactcli", 0755);
        }
        String filename = "nact-task-" + task.get("task_key") + "-linux.tar.gz";
        return new TaskPackage(baos.toByteArray(), filename, "application/gzip", "linux");
    }

    private TaskPackage windowsPackage(
            Map<String, Object> task,
            Map<String, Object> fresh,
            Map<String, String> bundle,
            String resourcePath)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipArchiveOutputStream zip = new ZipArchiveOutputStream(baos)) {
            String target = "windows";
            put(zip, "NACT_TASK.md", taskGuide(task, target), 0644);
            put(zip, ".nact/.gitignore", "*\n", 0644);
            put(zip, ".nact/LICENSE", packageLicense("LICENSE"), 0644);
            put(zip, ".nact/bundle.nact", bundle.get("bundle"), 0600);
            put(zip, ".nact/bundle.sig", bundle.get("signature"), 0600);
            put(zip, ".nact/ca-chain.crt", Objects.toString(fresh.get("ca_chain"), ""), 0644);
            put(zip, ".nact/nact.ps1", "& \"$PSScriptRoot\\bin\\nactcli.exe\" @args\n", 0644);
            copyRequired(zip, Path.of(resourcePath, "nactcli.exe"), ".nact/bin/nactcli.exe", 0644);
        }
        String filename = "nact-task-" + task.get("task_key") + "-windows.zip";
        return new TaskPackage(baos.toByteArray(), filename, "application/zip", "windows");
    }

    public String normalizePlatform(String platform) {
        String value = platform == null || platform.isBlank()
                ? "linux"
                : platform.toLowerCase(Locale.ROOT);
        if (!Set.of("linux", "windows").contains(value))
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PACKAGE_PLATFORM",
                    "Task-package platform must be linux or windows.");
        return value;
    }

    private String taskGuide(Map<String, Object> task, String platform) {
        return TaskGuideRenderer.render(task, platform);
    }

    private static byte[] packageLicense(String name) throws IOException {
        try (InputStream input = TaskService.class.getResourceAsStream("/licensing/" + name)) {
            if (input == null) {
                throw new IOException("Task-package licensing resource is unavailable: " + name);
            }
            return input.readAllBytes();
        }
    }

    private void copyRequired(ZipArchiveOutputStream zip, Path path, String name, int mode)
            throws IOException {
        requireClientResource(path);
        ZipArchiveEntry entry = new ZipArchiveEntry(name);
        entry.setUnixMode(mode);
        zip.putArchiveEntry(entry);
        Files.copy(path, zip);
        zip.closeArchiveEntry();
    }

    private void put(ZipArchiveOutputStream zip, String name, String value, int mode)
            throws IOException {
        put(zip, name, value.getBytes(StandardCharsets.UTF_8), mode);
    }

    private void put(ZipArchiveOutputStream zip, String name, byte[] value, int mode)
            throws IOException {
        ZipArchiveEntry entry = new ZipArchiveEntry(name);
        entry.setUnixMode(mode);
        zip.putArchiveEntry(entry);
        zip.write(value);
        zip.closeArchiveEntry();
    }

    private void copyRequired(TarArchiveOutputStream tar, Path path, String name, int mode)
            throws IOException {
        requireClientResource(path);
        TarArchiveEntry entry = new TarArchiveEntry(name);
        entry.setMode(mode);
        entry.setSize(Files.size(path));
        tar.putArchiveEntry(entry);
        Files.copy(path, tar);
        tar.closeArchiveEntry();
    }

    private void put(TarArchiveOutputStream tar, String name, String value, int mode)
            throws IOException {
        put(tar, name, value.getBytes(StandardCharsets.UTF_8), mode);
    }

    private void put(TarArchiveOutputStream tar, String name, byte[] data, int mode)
            throws IOException {
        TarArchiveEntry entry = new TarArchiveEntry(name);
        entry.setMode(mode);
        entry.setSize(data.length);
        tar.putArchiveEntry(entry);
        tar.write(data);
        tar.closeArchiveEntry();
    }

    private String randomToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String tokenHash(String token) throws Exception {
        byte[] hash =
                MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(hash.length * 2);
        for (byte b : hash) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    public record TaskPackage(byte[] bytes, String filename, String contentType, String platform) {}

    public record PackageDownload(
            TaskPackage taskPackage, long taskId, long userId, long linkId, int usesRemaining) {}

    public static String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static String validatedTaskText(String value, int max, String field) {
        String normalized = emptyToNull(value == null ? null : value.trim());
        if (normalized != null && normalized.length() > max) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "FIELD_TOO_LONG",
                    field + " must not exceed " + max + " characters.");
        }
        if ("title".equals(field)
                && normalized != null
                && normalized.chars().anyMatch(Character::isISOControl)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_TASK_FIELD",
                    "title must not contain control characters.");
        }
        return normalized;
    }

    private static void requireClientResource(Path path) throws IOException {
        if (!Files.isRegularFile(path) || Files.size(path) == 0) {
            throw new IOException("Required NACT Client resource is missing or empty: " + path);
        }
    }

    private static void forceDirectory(Path directory) throws IOException {
        if (directory == null || System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            return;
        }
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    public static String limit(String value, int max) {
        return value == null ? null : value.substring(0, Math.min(max, value.length()));
    }
}
