package com.unacas.nact.task;

import com.unacas.nact.audit.AuditService;
import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.auth.UserSession;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.realtime.SseHub;
import jakarta.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;
import java.time.Duration;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/tasks")
public class TaskController {
    private static final String CREDENTIAL_RESET_CONFIRMATION =
            "REVOKE_ALL_TASK_CREDENTIALS";
    private final JdbcTemplate jdbc;
    private final AuthService auth;
    private final TaskService tasks;
    private final AuditService audit;
    private final SseHub sse;
    private final RequestRateLimiter rateLimiter;
    private final String nactcliPath;
    private final String publicBaseUrl;

    public TaskController(
            JdbcTemplate jdbc,
            AuthService auth,
            TaskService tasks,
            AuditService audit,
            SseHub sse,
            RequestRateLimiter rateLimiter,
            @Value("${nact.package.nactcli-resource-path}") String nactcliPath,
            @Value("${nact.public-base-url}") String publicBaseUrl) {
        this.jdbc = jdbc;
        this.auth = auth;
        this.tasks = tasks;
        this.audit = audit;
        this.sse = sse;
        this.rateLimiter = rateLimiter;
        this.nactcliPath = nactcliPath;
        this.publicBaseUrl = publicBaseUrl;
    }

    @GetMapping
    public List<Map<String, Object>> list(HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_TASK_VIEW_OWN);
        return jdbc.queryForList(
                "SELECT * FROM tasks WHERE user_id=? ORDER BY updated_at DESC", user.id());
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest req)
            throws Exception {
        UserSession user = auth.require(req, Permissions.PERM_TASK_CREATE);
        rateLimiter.check(
                "task-create-user", String.valueOf(user.id()), 60, Duration.ofHours(1));
        rateLimiter.check(
                "task-create-ip", rateLimiter.clientAddress(req), 120, Duration.ofHours(1));
        if (body.containsKey("email_notifications_enabled")
                && !(body.get("email_notifications_enabled") instanceof Boolean)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_NOTIFICATION_SETTING",
                    "email_notifications_enabled must be a boolean.");
        }
        if (body.containsKey("email_notifications_enabled")
                && Boolean.TRUE.equals(body.get("email_notifications_enabled"))
                && !user.emailVerified()) {
            throw new ApiException(
                    HttpStatus.CONFLICT, "EMAIL_NOT_VERIFIED", "Email notifications require a verified email address.");
        }
        return tasks.create(
                user.id(),
                optionalString(body, "title"),
                optionalString(body, "summary"),
                body.containsKey("email_notifications_enabled")
                        ? Boolean.TRUE.equals(body.get("email_notifications_enabled"))
                        : null);
    }

    @GetMapping("/{id}")
    public Map<String, Object> detail(@PathVariable long id, HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_TASK_VIEW_OWN);
        Map<String, Object> task = tasks.detail(id);
        if (((Number) task.get("user_id")).longValue() != user.id()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You do not have permission to access this task.");
        }
        return task;
    }

    @PostMapping("/{id}/package")
    public ResponseEntity<byte[]> pkg(
            @PathVariable long id,
            @RequestParam(defaultValue = "linux") String platform,
            HttpServletRequest req)
            throws Exception {
        UserSession user = auth.require(req, Permissions.PERM_TASK_PACKAGE_DOWNLOAD);
        checkPackageRequestRate(user.id(), req);
        requirePackageAccess(id, user);
        Map<String, Object> link = tasks.createPackageLink(id, user.id(), platform);
        TaskService.PackageDownload download =
                tasks.packageForToken(String.valueOf(link.get("token")), nactcliPath);
        TaskService.TaskPackage taskPackage = download.taskPackage();
        return packageResponse(taskPackage);
    }

    @PostMapping("/{id}/package-link")
    public Map<String, Object> packageLink(
            @PathVariable long id,
            @RequestParam(defaultValue = "linux") String platform,
            HttpServletRequest req)
            throws Exception {
        UserSession user = auth.require(req, Permissions.PERM_TASK_PACKAGE_DOWNLOAD);
        checkPackageRequestRate(user.id(), req);
        requirePackageAccess(id, user);
        Map<String, Object> link = tasks.createPackageLink(id, user.id(), platform);
        String target = String.valueOf(link.get("platform"));
        String url = trimSlash(publicBaseUrl) + "/api/tasks/package-download/" + link.get("token");
        return Map.of(
                "platform", target,
                "url", url,
                "command", extractCommand(target, url),
                "expires_at", link.get("expires_at"),
                "expires_seconds", link.get("expires_seconds"),
                "max_uses", link.get("max_uses"),
                "uses_remaining", link.get("uses_remaining"),
                "reused", link.get("reused"));
    }

    @GetMapping("/package-download/{token}")
    public ResponseEntity<byte[]> packageLinkDownload(
            @PathVariable String token, HttpServletRequest req) throws Exception {
        rateLimiter.check(
                "package-download-ip",
                rateLimiter.clientAddress(req),
                120,
                Duration.ofMinutes(1));
        TaskService.PackageDownload download = tasks.packageForToken(token, nactcliPath);
        TaskService.TaskPackage taskPackage = download.taskPackage();
        return packageResponse(taskPackage);
    }

    private ResponseEntity<byte[]> packageResponse(TaskService.TaskPackage taskPackage) {
        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + taskPackage.filename() + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store, private")
                .header(HttpHeaders.PRAGMA, "no-cache")
                .header("X-Content-Type-Options", "nosniff")
                .contentType(MediaType.parseMediaType(taskPackage.contentType()))
                .body(taskPackage.bytes());
    }

    private Map<String, Object> requirePackageAccess(long id, UserSession user) {
        Map<String, Object> task = tasks.detail(id);
        if (((Number) task.get("user_id")).longValue() != user.id()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You do not have permission to download this task package.");
        }
        return task;
    }

    private String extractCommand(String platform, String url) {
        if ("windows".equals(platform)) {
            String escaped = url.replace("'", "''");
            return "powershell -NoProfile -ExecutionPolicy Bypass -Command \"$u='" + escaped
                    + "'; $z=Join-Path $env:TEMP 'nact-task-windows.zip'; Invoke-WebRequest -Uri $u -OutFile $z; Expand-Archive -Path $z -DestinationPath . -Force; Remove-Item $z\"";
        }
        return "curl -fsSL " + shellQuote(url) + " | tar -xz";
    }

    private String shellQuote(String value) {
        return "'" + value.replace("'", "'\"'\"'") + "'";
    }

    private String trimSlash(String value) {
        String text = value == null || value.isBlank() ? "" : value.trim();
        while (text.endsWith("/")) text = text.substring(0, text.length() - 1);
        return text;
    }

    @PutMapping("/{id}")
    public Map<String, Object> update(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_TASK_UPDATE_OWN);
        Map<String, Object> task = tasks.detail(id);
        if (((Number) task.get("user_id")).longValue() != user.id())
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can update only your own tasks.");
        if (Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED")
                .contains(String.valueOf(task.get("status")))) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed; its title and summary cannot be changed.");
        }
        String title = optionalString(body, "title");
        String summary = optionalString(body, "summary");
        Map<String, Object> updated = tasks.updateMetadata(id, user.id(), title, summary);
        sse.publish(user.id(), "task-updated", updated);
        return updated;
    }

    @PutMapping("/{id}/notification")
    @Transactional
    public Map<String, Object> updateTaskNotification(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_NOTIFICATION_CONFIG_OWN);
        Map<String, Object> task = tasks.detail(id);
        if (((Number) task.get("user_id")).longValue() != user.id())
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You can update notification settings only for your own tasks.");
        if (Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED")
                .contains(String.valueOf(task.get("status")))) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed; its notification settings cannot be changed.");
        }
        if (!(body.get("email_notifications_enabled") instanceof Boolean)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_NOTIFICATION_SETTING",
                    "email_notifications_enabled must be a boolean.");
        }
        boolean enabled = Boolean.TRUE.equals(body.get("email_notifications_enabled"));
        if (enabled && !user.emailVerified()) {
            throw new ApiException(
                    HttpStatus.CONFLICT, "EMAIL_NOT_VERIFIED", "Email notifications require a verified email address.");
        }
        int changed = jdbc.update(
                "UPDATE tasks SET email_notifications_enabled=?,updated_at=? WHERE id=? AND user_id=? AND status NOT IN ('CONFIRMED_DONE','CANCELLED','EXPIRED')",
                enabled,
                LocalDateTime.now(),
                id,
                user.id());
        if (changed == 0) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed; its notification settings cannot be changed.");
        }
        Map<String, Object> updated = tasks.detail(id);
        sse.publishAfterCommit(user.id(), "task-updated", updated);
        return updated;
    }

    @PostMapping("/{id}/confirm")
    public Map<String, Object> confirm(@PathVariable long id, HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_TASK_CONFIRM_OWN);
        Map<String, Object> completed = tasks.confirm(
                id, user.id(), rateLimiter.clientAddress(req));
        sse.publish(user.id(), "task-updated", completed);
        return completed;
    }

    @PostMapping("/{id}/reject-acceptance")
    public Map<String, Object> rejectAcceptance(
            @PathVariable long id,
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest req) {
        UserSession user = auth.require(req, Permissions.PERM_TASK_CONFIRM_OWN);
        String reason = body == null ? null : Objects.toString(body.get("reason"), null);
        Map<String, Object> updated = tasks.rejectAcceptance(
                id, user.id(), reason, rateLimiter.clientAddress(req));
        sse.publish(user.id(), "task-updated", updated);
        return updated;
    }

    @PostMapping("/{id}/credentials/revoke-all")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> revokeAllCredentials(
            @PathVariable long id,
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest req)
            throws Exception {
        UserSession user = auth.require(req, Permissions.PERM_TASK_UPDATE_OWN);
        Map<String, Object> task = tasks.detail(id);
        if (((Number) task.get("user_id")).longValue() != user.id()) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "FORBIDDEN",
                    "You can reset credentials only for your own tasks.");
        }
        if (body == null
                || !CREDENTIAL_RESET_CONFIRMATION.equals(body.get("confirmation"))) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "CREDENTIAL_RESET_CONFIRMATION_REQUIRED",
                    "Explicit confirmation is required before all task credentials can be revoked.");
        }
        rateLimiter.check(
                "task-credential-reset-task", String.valueOf(id), 5, Duration.ofHours(1));
        rateLimiter.check(
                "task-credential-reset-user", String.valueOf(user.id()), 20, Duration.ofHours(1));
        rateLimiter.check(
                "task-credential-reset-ip",
                rateLimiter.clientAddress(req),
                40,
                Duration.ofHours(1));

        Map<String, Object> result = tasks.revokeAllCredentialsAndReissue(
                id, user.id(), rateLimiter.clientAddress(req));
        audit.log(
                user.id(),
                "TASK_CREDENTIALS_REISSUE",
                "TASK",
                String.valueOf(id),
                true,
                req,
                "revoked_credentials=" + result.get("revoked_credentials")
                        + ",invalidated_package_links="
                        + result.get("invalidated_package_links"));
        return result;
    }

    @PostMapping("/{id}/cancel")
    public Map<String, Object> cancel(@PathVariable long id, HttpServletRequest req) {
        UserSession user = auth.require(req);
        Map<String, Object> task = tasks.detail(id);
        boolean owner = ((Number) task.get("user_id")).longValue() == user.id();
        if (!(owner && user.has(Permissions.PERM_TASK_CANCEL_OWN))
                && !user.has(Permissions.PERM_TASK_ADMIN_CANCEL)) {
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You do not have permission to cancel this task.");
        }
        Map<String, Object> cancelled = tasks.cancel(id, rateLimiter.clientAddress(req));
        sse.publish(((Number) task.get("user_id")).longValue(), "task-updated", cancelled);
        return cancelled;
    }

    @GetMapping("/stream")
    public SseEmitter stream(HttpServletRequest req) {
        UserSession user = auth.require(req);
        return sse.connect(user.id(), AuthService.sessionHash(req));
    }

    private static String optionalString(Map<String, Object> body, String key) {
        Object value = body.get(key);
        if (value == null) return null;
        if (!(value instanceof String text)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_TASK_FIELD",
                    key + " must be a string.");
        }
        return text;
    }

    private void checkPackageRequestRate(long userId, HttpServletRequest request) {
        rateLimiter.check(
                "package-request-user", String.valueOf(userId), 120, Duration.ofHours(1));
        rateLimiter.check(
                "package-request-ip",
                rateLimiter.clientAddress(request),
                240,
                Duration.ofHours(1));
    }
}
