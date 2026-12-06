package com.unacas.nact.audit;

import jakarta.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@org.springframework.stereotype.Service
public class AuditService {

    private static final Set<String> SECURITY_ACTIONS = Set.of(
            "AUTH_LOGIN",
            "AUTH_PASSWORD_RESET",
            "PROFILE_EMAIL_UPDATE",
            "PROFILE_EMAIL_UPDATE_REQUEST",
            "AUTH_PASSKEY_LOGIN",
            "AUTH_PASSKEY_LOGIN_FAILURE",
            "AUTH_PASSKEY_REAUTHENTICATE",
            "AUTH_PASSKEY_REAUTHENTICATION_FAILURE",
            "PASSKEY_AUTHORIZATION_REQUEST",
            "PASSKEY_NOTE_UPDATE",
            "PASSKEY_REGISTRATION_FAILURE",
            "PASSKEY_CHALLENGE_REJECTED",
            "PASSKEY_ADD",
            "PASSKEY_DELETE",
            "PASSKEY_COUNTER_ANOMALY",
            "PASSKEY_BACKUP_ELIGIBILITY_ANOMALY",
            "PASSKEY_CREDENTIAL_CORRUPT",
            "CERT_REVOKE",
            "CERT_REVOKE_ALL_AND_REISSUE",
            "TASK_CREDENTIALS_REISSUE",
            "CA_ACTIVATE",
            "CA_RELOAD",
            "CA_SELF_MANAGED_RESET",
            "CA_MARK_UNTRUSTED",
            "CA_RESTORE_TRUST");
    private static final Set<String> ADMIN_ACTIONS = Set.of(
            "ADMIN_USER_CREATE",
            "ADMIN_USER_UPDATE",
            "ADMIN_USER_PASSWORD_RESET",
            "ADMIN_USER_ROLES_SET",
            "ADMIN_USER_PERMISSIONS_SET",
            "ADMIN_GRANT",
            "ADMIN_REVOKE",
            "ROLE_CREATE",
            "ROLE_UPDATE",
            "ROLE_DELETE",
            "SYSTEM_CONFIG_UPDATE",
            "SMTP_TEST");

    private final JdbcTemplate jdbc;
    private final com.unacas.nact.common.RequestRateLimiter rateLimiter;

    public static String categoryFor(String action) {
        if (action != null && action.startsWith("AGENT_")) return "SECURITY";
        if (SECURITY_ACTIONS.contains(action)) return "SECURITY";
        if (ADMIN_ACTIONS.contains(action)) return "ADMIN";
        return "ACTIVITY";
    }

    public AuditService(
            JdbcTemplate jdbc,
            com.unacas.nact.common.RequestRateLimiter rateLimiter) {
        this.jdbc = jdbc;
        this.rateLimiter = rateLimiter;
    }

    public void log(
            Long actor,
            String action,
            String targetType,
            String targetId,
            boolean success,
            HttpServletRequest req,
            Object detail) {
        insert(
                actor,
                action,
                targetType,
                targetId,
                success,
                req == null ? null : rateLimiter.clientAddress(req),
                detail);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logSecurityFailure(
            String action,
            String targetType,
            String targetId,
            HttpServletRequest req,
            Object detail) {
        insert(
                null,
                action,
                targetType,
                targetId,
                false,
                req == null ? null : rateLimiter.clientAddress(req),
                detail);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logSecurityFailure(
            Long actor,
            String action,
            String targetType,
            String targetId,
            HttpServletRequest req,
            Object detail) {
        insert(
                actor,
                action,
                targetType,
                targetId,
                false,
                req == null ? null : rateLimiter.clientAddress(req),
                detail);
    }

    private void insert(
            Long actor,
            String action,
            String targetType,
            String targetId,
            boolean success,
            String ip,
            Object detail) {
        boolean passkeyAction = action != null
                && (action.contains("PASSKEY") || action.contains("WEBAUTHN"));
        jdbc.update(
                "INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,success,ip,detail,category,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                actor,
                limit(action, 128),
                limit(targetType, 64),
                passkeyAction ? numericTarget(targetId) : limit(targetId, 128),
                success,
                limit(ip, 64),
                passkeyAction ? passkeyDetail(detail) : limit(String.valueOf(detail), 10_000),
                categoryFor(action),
                LocalDateTime.now());
    }

    private static String limit(String value, int max) {
        return value == null ? null : value.substring(0, Math.min(value.length(), max));
    }

    private static String numericTarget(String value) {
        return value != null && value.matches("[0-9]{1,19}") ? value : null;
    }

    private static String passkeyDetail(Object detail) {
        if (detail instanceof java.util.Map<?, ?> values) {
            Object reason = values.get("reason");
            return safeEnum(reason);
        }
        return safeEnum(detail);
    }

    private static String safeEnum(Object value) {
        String text = String.valueOf(value);
        return text.matches("[A-Z][A-Z0-9_]{0,63}") ? text : "REDACTED";
    }
}
