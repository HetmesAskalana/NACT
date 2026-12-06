package com.unacas.nact.common;

import java.time.LocalDateTime;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;

@org.springframework.stereotype.Service
public class DatabaseMaintenance {
    private static final int DELETE_BATCH_SIZE = 5_000;
    private static final int MAX_DELETE_BATCHES = 20;
    private final JdbcTemplate jdbc;
    private final int auditSecurityRetentionDays;
    private final int auditActivityRetentionDays;
    private final int progressNotificationRetentionDays;
    private final int securityNotificationRetentionDays;
    private final int closedTaskEventRetentionDays;

    public DatabaseMaintenance(
            JdbcTemplate jdbc,
            @Value("${nact.audit.security-retention-days:365}") int auditSecurityRetentionDays,
            @Value("${nact.audit.activity-retention-days:90}") int auditActivityRetentionDays,
            @Value("${nact.notification.progress-retention-days:90}")
                    int progressNotificationRetentionDays,
            @Value("${nact.notification.security-retention-days:365}")
                    int securityNotificationRetentionDays,
            @Value("${nact.task.closed-event-retention-days:365}")
                    int closedTaskEventRetentionDays) {
        this.jdbc = jdbc;
        this.auditSecurityRetentionDays = Math.max(1, auditSecurityRetentionDays);
        this.auditActivityRetentionDays = Math.max(1, auditActivityRetentionDays);
        this.progressNotificationRetentionDays = Math.max(1, progressNotificationRetentionDays);
        this.securityNotificationRetentionDays = Math.max(1, securityNotificationRetentionDays);
        this.closedTaskEventRetentionDays = Math.max(1, closedTaskEventRetentionDays);
    }

    @Scheduled(fixedDelay = 600_000, initialDelay = 120_000)
    public void removeExpiredSecurityRecords() {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime verificationCutoff = now.minusDays(7);
        deleteBatches(
                "DELETE FROM request_nonces WHERE expires_at<? LIMIT " + DELETE_BATCH_SIZE,
                now);
        deleteBatches(
                "DELETE FROM sessions WHERE expires_at<? LIMIT " + DELETE_BATCH_SIZE,
                now);
        deleteBatches(
                "DELETE FROM email_verifications WHERE expires_at<? OR (consumed=TRUE AND consumed_at<?) LIMIT "
                        + DELETE_BATCH_SIZE,
                verificationCutoff,
                verificationCutoff);
        deleteBatches(
                "DELETE FROM webauthn_challenges WHERE expires_at<? OR consumed_at<? LIMIT "
                        + DELETE_BATCH_SIZE,
                verificationCutoff,
                verificationCutoff);
        deleteBatches(
                "DELETE FROM webauthn_authorizations WHERE COALESCE(authorization_expires_at,email_expires_at)<? OR consumed_at<? LIMIT "
                        + DELETE_BATCH_SIZE,
                verificationCutoff,
                verificationCutoff);
        deleteBatches(
                "DELETE FROM webauthn_authorization_targets WHERE NOT EXISTS (SELECT 1 FROM webauthn_authorizations WHERE webauthn_authorizations.id=webauthn_authorization_targets.authorization_id) LIMIT "
                        + DELETE_BATCH_SIZE);
        deleteBatches(
                "DELETE FROM audit_logs WHERE category IN ('SECURITY','ADMIN') AND created_at<? LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(auditSecurityRetentionDays));
        deleteBatches(
                "DELETE FROM audit_logs WHERE category NOT IN ('SECURITY','ADMIN') AND created_at<? LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(auditActivityRetentionDays));
        updateBatches(
                "UPDATE notification_outbox SET status='FAILED_FINAL' WHERE status='FAILED' AND delivery_attempts>=3 LIMIT "
                        + DELETE_BATCH_SIZE);
        updateBatches(
                "UPDATE task_security_notifications SET status='FAILED_FINAL' WHERE status='FAILED' AND delivery_attempts>=3 LIMIT "
                        + DELETE_BATCH_SIZE);
        deleteBatches(
                "DELETE FROM notification_outbox WHERE status IN ('SENT','SKIPPED','FAILED_FINAL') AND COALESCE(sent_at,last_delivery_attempt_at,created_at)<? LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(progressNotificationRetentionDays));
        deleteBatches(
                "DELETE FROM task_security_notifications WHERE status IN ('SENT','SKIPPED','FAILED_FINAL') AND COALESCE(sent_at,last_delivery_attempt_at,created_at)<? LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(securityNotificationRetentionDays));
        deleteBatches(
                "DELETE FROM task_events WHERE created_at<? AND task_id IN (SELECT id FROM tasks WHERE status IN ('CONFIRMED_DONE','CANCELLED','EXPIRED')) AND NOT EXISTS (SELECT 1 FROM notification_outbox WHERE notification_outbox.event_id=task_events.id AND notification_outbox.status IN ('PENDING','QUEUED','FAILED') AND notification_outbox.delivery_attempts<3) LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(closedTaskEventRetentionDays));
        deleteBatches(
                "DELETE FROM task_certificates WHERE task_id IN (SELECT id FROM tasks WHERE status IN ('CONFIRMED_DONE','CANCELLED','EXPIRED')) LIMIT "
                        + DELETE_BATCH_SIZE);
        deleteBatches(
                "DELETE FROM task_agent_messages WHERE created_at<? AND (received_at IS NOT NULL OR cancelled_at IS NOT NULL OR task_id IN (SELECT id FROM tasks WHERE status IN ('CONFIRMED_DONE','CANCELLED','EXPIRED'))) LIMIT "
                        + DELETE_BATCH_SIZE,
                now.minusDays(closedTaskEventRetentionDays));
        updateBatches(
                "UPDATE task_certificates SET private_key_pem=NULL,cert_pem='' WHERE status<>'ACTIVE' AND (private_key_pem IS NOT NULL OR cert_pem<>'') LIMIT "
                        + DELETE_BATCH_SIZE);
    }

    private void updateBatches(String sql, Object... arguments) {
        for (int batch = 0; batch < MAX_DELETE_BATCHES; batch++) {
            if (jdbc.update(sql, arguments) < DELETE_BATCH_SIZE) return;
        }
    }

    private void deleteBatches(String sql, Object... arguments) {
        updateBatches(sql, arguments);
    }
}
