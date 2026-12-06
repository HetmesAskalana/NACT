package com.unacas.nact.notification;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.auth.UserSession;
import com.unacas.nact.common.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/notifications")
public class NotificationController {
    private final JdbcTemplate jdbc;
    private final AuthService auth;
    private final NotificationService notifications;

    public NotificationController(JdbcTemplate jdbc, AuthService auth, NotificationService notifications) {
        this.jdbc = jdbc;
        this.auth = auth;
        this.notifications = notifications;
    }

    @GetMapping("/settings")
    public Map<String, Object> settings(HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_NOTIFICATION_CONFIG_OWN);
        return notifications.settingsForUser(user.id());
    }

    @PutMapping("/settings")
    public Map<String, Object> update(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_NOTIFICATION_CONFIG_OWN);
        notifications.prepareSettingsForUpdate(user.id());
        Map<String, Object> current = notifications.settingsForUser(user.id());
        boolean emailEnabled = booleanValue(body, current, "email_enabled");
        boolean readyNotify = booleanValue(body, current, "ready_notify_immediately");
        boolean defaultTaskMail = booleanValue(body, current, "default_task_email_enabled");
        String emailPolicy = Objects.toString(
                        body.getOrDefault("email_policy", current.get("email_policy")), "")
                .trim()
                .toUpperCase(Locale.ROOT);
        if (!Set.of("DIGEST", "READY_ONLY", "IMMEDIATE", "DISABLED").contains(emailPolicy)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EMAIL_POLICY",
                    "Invalid email notification policy.");
        }
        int digestInterval = intValue(body, current, "digest_interval_minutes");
        if (digestInterval < 1 || digestInterval > 1440) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_DIGEST_INTERVAL",
                    "Email digest interval must be between 1 and 1440 minutes.");
        }
        if (!Boolean.TRUE.equals(current.get("email_verified"))
                && (emailEnabled || readyNotify || defaultTaskMail)) {
            throw new ApiException(
                    HttpStatus.CONFLICT, "EMAIL_NOT_VERIFIED", "Email notifications require a verified email address.");
        }
        jdbc.update(
                "UPDATE notification_settings SET email_enabled=?,email_policy=?,digest_interval_minutes=?,ready_notify_immediately=?,default_task_email_enabled=?,updated_at=? WHERE user_id=?",
                emailEnabled,
                emailPolicy,
                digestInterval,
                readyNotify,
                defaultTaskMail,
                LocalDateTime.now(),
                user.id());
        return settings(req);
    }

    private boolean booleanValue(
            Map<String, Object> body, Map<String, Object> current, String key) {
        Object value = body.containsKey(key) ? body.get(key) : current.get(key);
        if (!(value instanceof Boolean)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_NOTIFICATION_SETTING",
                    key + " must be a boolean.");
        }
        return Boolean.TRUE.equals(value);
    }

    private int intValue(Map<String, Object> body, Map<String, Object> current, String key) {
        Object value = body.containsKey(key) ? body.get(key) : current.get(key);
        if (!(value instanceof Number number)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_NOTIFICATION_SETTING",
                    key + " must be an integer.");
        }
        try {
            return new java.math.BigDecimal(number.toString()).intValueExact();
        } catch (ArithmeticException | NumberFormatException error) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_NOTIFICATION_SETTING", key + " must be an integer.");
        }
    }
}
