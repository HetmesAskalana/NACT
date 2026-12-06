package com.unacas.nact.admin;

import com.unacas.nact.audit.AuditService;
import com.unacas.nact.auth.AccountValidation;
import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.EmailVerificationService;
import com.unacas.nact.auth.PasswordPolicy;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.auth.UserHandleService;
import com.unacas.nact.auth.UserSession;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.notification.NotificationService;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.system.SystemSettingsService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.mail.internet.InternetAddress;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.util.*;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin")
public class AdminController {
    private final JdbcTemplate jdbc;
    private final AuthService auth;
    private final BCryptPasswordEncoder encoder;
    private final PkiService pki;
    private final SystemSettingsService settings;
    private final NotificationService notifications;
    private final AuditService audit;
    private final UserHandleService userHandles;
    private final EmailVerificationService verifications;

    AdminController(
            JdbcTemplate jdbc,
            AuthService auth,
            BCryptPasswordEncoder encoder,
            PkiService pki,
            SystemSettingsService settings,
            NotificationService notifications,
            AuditService audit,
            UserHandleService userHandles,
            EmailVerificationService verifications) {
        this.jdbc = jdbc;
        this.auth = auth;
        this.encoder = encoder;
        this.pki = pki;
        this.settings = settings;
        this.notifications = notifications;
        this.audit = audit;
        this.userHandles = userHandles;
        this.verifications = verifications;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> users(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_USER_VIEW);
        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT u.id,u.username,u.email,u.email_verified,u.self_permission_mask,u.status,u.display_name,u.created_at,u.updated_at,u.last_login_at,COALESCE(GROUP_CONCAT(r.code),'') roles FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id LEFT JOIN roles r ON r.id=ur.role_id GROUP BY u.id ORDER BY u.id");
        users.forEach(this::attachSelfPermissionCodes);
        return users;
    }

    @GetMapping("/users/{id}")
    public Map<String, Object> user(@PathVariable long id, HttpServletRequest req) {
        auth.require(req, Permissions.PERM_USER_VIEW);
        Map<String, Object> user = jdbc.query(
                "SELECT id,username,email,email_verified,self_permission_mask,status,display_name,created_at,updated_at,last_login_at FROM users WHERE id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                id);
        if (user == null) throw new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found.");
        attachSelfPermissionCodes(user);
        List<Map<String, Object>> roles = jdbc.queryForList(
                        "SELECT r.id,r.code,r.name,r.permission_mask,r.system_role,r.enabled,ur.granted_at FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=? ORDER BY r.id",
                        id);
        roles.forEach(this::attachRolePermissionCodes);
        user.put("roles", roles);
        user.put(
                "tasks",
                jdbc.queryForList(
                        "SELECT id,task_key,title,summary,status,created_at,updated_at,last_reported_at,ready_at,confirmed_done_at,cancelled_at FROM tasks WHERE user_id=? ORDER BY updated_at DESC LIMIT 100",
                        id));
        return user;
    }

    @PostMapping("/users")
    @Transactional
    public Map<String, Object> createUser(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_USER_UPDATE_BASIC);
        LocalDateTime now = LocalDateTime.now();
        String password = Objects.toString(body.getOrDefault("password", ""));
        PasswordPolicy.validate(password);
        String username = AccountValidation.username(body.get("username"));
        String email = AccountValidation.email(body.get("email"));
        String displayName = AccountValidation.displayName(body.get("display_name"), username);
        try {
            jdbc.update(
                    "INSERT INTO users(username,email,password_hash,self_permission_mask,status,display_name,webauthn_user_handle,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    username,
                    email,
                    encoder.encode(password),
                    0,
                    "ACTIVE",
                    displayName,
                    userHandles.newHandle(),
                    now,
                    now);
        } catch (DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "USER_EXISTS", "The username or email address is already in use.");
        }
        long id = jdbc.queryForObject(
                "SELECT id FROM users WHERE username=?", Long.class, username);
        Long role = jdbc.queryForObject("SELECT id FROM roles WHERE code='USER'", Long.class);
        jdbc.update(
                "INSERT IGNORE INTO user_roles(user_id,role_id,granted_by,granted_at) VALUES(?,?,?,?)",
                id,
                role,
                actor.id(),
                now);
        notifications.disableEmailNotificationsUntilVerified(id);
        audit.log(actor.id(), "ADMIN_USER_CREATE", "USER", String.valueOf(id), true, req, "");
        return Map.of("id", id);
    }

    @PutMapping("/users/{id}")
    @Transactional
    public Map<String, Object> updateUser(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_USER_UPDATE_BASIC);
        Map<String, Object> current = requireManageableTarget(actor, id);
        if (body.containsKey("status")) {
            auth.require(req, Permissions.PERM_USER_DISABLE);
        }
        Boolean previousVerified = Boolean.TRUE.equals(current.get("email_verified"));
        Object displayName = body.containsKey("display_name")
                ? AccountValidation.displayName(
                        body.get("display_name"), Objects.toString(current.get("username"), ""))
                : null;
        String email = body.containsKey("email")
                ? AccountValidation.email(body.get("email"))
                : null;
        if (body.containsKey("email_verified") && !(body.get("email_verified") instanceof Boolean)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EMAIL_VERIFIED",
                    "email_verified must be a boolean.");
        }
        String status = body.containsKey("status")
                ? Objects.toString(body.get("status"), "").trim().toUpperCase(Locale.ROOT)
                : null;
        if (status != null && !Set.of("ACTIVE", "DISABLED", "LOCKED", "PENDING").contains(status)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_USER_STATUS", "Invalid user status.");
        }
        if (actor.id() == id && status != null && !"ACTIVE".equals(status)) {
            throw new ApiException(HttpStatus.CONFLICT, "CANNOT_DISABLE_SELF", "You cannot disable the account used for this session.");
        }
        if (((Number) current.get("self_permission_mask")).longValue() == -1L
                && status != null
                && !"ACTIVE".equals(status)) {
            throw new ApiException(HttpStatus.CONFLICT, "SUPER_ADMIN_PROTECTED", "A super administrator account cannot be disabled.");
        }
        boolean emailChanged = email != null
                && !email.equalsIgnoreCase(Objects.toString(current.get("email"), ""));
        Object verifiedUpdate = body.containsKey("email_verified")
                ? body.get("email_verified")
                : emailChanged ? Boolean.FALSE : null;
        LocalDateTime now = LocalDateTime.now();
        try {
            jdbc.update(
                    "UPDATE users SET email=COALESCE(?,email),email_verified=COALESCE(?,email_verified),display_name=COALESCE(?,display_name),status=COALESCE(?,status),updated_at=? WHERE id=?",
                    email,
                    verifiedUpdate,
                    displayName,
                    status,
                    now,
                    id);
        } catch (DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "This email address is already in use.");
        }
        if (emailChanged || verifiedUpdate != null || status != null) {
            verifications.invalidateOutstandingForUser(id, now);
            jdbc.update(
                    "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                    now,
                    id);
        }
        if (status != null && !"ACTIVE".equals(status)) {
            jdbc.update("DELETE FROM sessions WHERE user_id=?", id);
        }
        if (verifiedUpdate != null) {
            boolean verified = Boolean.TRUE.equals(verifiedUpdate);
            if (verified && !Boolean.TRUE.equals(previousVerified)) {
                notifications.enableEmailNotificationsAfterVerification(id);
            } else if (!verified) {
                notifications.disableEmailNotificationsUntilVerified(id);
            }
        }
        audit.log(actor.id(), "ADMIN_USER_UPDATE", "USER", String.valueOf(id), true, req, "basic fields");
        return Map.of("ok", true);
    }

    @PostMapping("/users/{id}/password")
    @Transactional
    public Map<String, Object> resetPassword(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_USER_UPDATE_BASIC);
        requireManageableTarget(actor, id);
        String password = Objects.toString(body.getOrDefault("password", ""));
        PasswordPolicy.validate(password);
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                "UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
                encoder.encode(password),
                now,
                id);
        jdbc.update("DELETE FROM sessions WHERE user_id=?", id);
        verifications.invalidateOutstandingForUser(id, now);
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                id);
        audit.log(actor.id(), "ADMIN_USER_PASSWORD_RESET", "USER", String.valueOf(id), true, req, "sessions revoked");
        return Map.of("ok", true);
    }

    @PutMapping("/users/{id}/roles")
    @Transactional
    public Map<String, Object> setRoles(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ADMIN_GRANT);
        requireSuperAdmin(actor);
        requireManageableTarget(actor, id);
        Object roleValue = body.getOrDefault("role_ids", List.of());
        if (!(roleValue instanceof List<?> roleIds) || roleIds.size() > 100) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE_IDS", "Invalid role list format.");
        }
        List<Long> validatedRoleIds = new ArrayList<>();
        for (Object roleId : roleIds) {
            if (!(roleId instanceof Number)) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE_IDS", "Invalid role ID.");
            }
            long value;
            try { value = parseLong(roleId); }
            catch (RuntimeException error) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE_IDS", "Invalid role ID.");
            }
            if (value <= 0) throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE_IDS", "Invalid role ID.");
            Integer exists = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM roles WHERE id=?", Integer.class, value);
            if (exists == null || exists != 1) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE_IDS", "Role not found.");
            }
            validatedRoleIds.add(value);
        }
        jdbc.update("DELETE FROM user_roles WHERE user_id=?", id);
        for (Long roleId : validatedRoleIds) {
            jdbc.update(
                    "INSERT IGNORE INTO user_roles(user_id,role_id,granted_by,granted_at) VALUES(?,?,?,?)",
                    id,
                    roleId,
                    actor.id(),
                    LocalDateTime.now());
        }
        audit.log(actor.id(), "ADMIN_USER_ROLES_SET", "USER", String.valueOf(id), true, req, validatedRoleIds);
        return Map.of("ok", true);
    }

    @PutMapping("/users/{id}/permissions")
    @Transactional
    public Map<String, Object> setSelfPermissions(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ADMIN_GRANT);
        requireSuperAdmin(actor);
        Map<String, Object> target = requireManageableTarget(actor, id);
        if (((Number) target.get("self_permission_mask")).longValue() == -1L) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "SUPER_ADMIN_PROTECTED",
                    "Super administrator permissions cannot be modified through the HTTP API.");
        }
        long mask = parseAssignableMask(body.getOrDefault("self_permission_mask", 0));
        jdbc.update(
                "UPDATE users SET self_permission_mask=?,updated_at=? WHERE id=?",
                mask,
                LocalDateTime.now(),
                id);
        audit.log(actor.id(), "ADMIN_USER_PERMISSIONS_SET", "USER", String.valueOf(id), true, req, "mask=" + mask);
        return Map.of("ok", true);
    }

    @PostMapping("/users/{id}/admin")
    @Transactional
    public Map<String, Object> grantAdmin(@PathVariable long id, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ADMIN_GRANT);
        requireSuperAdmin(actor);
        requireManageableTarget(actor, id);
        Long role = jdbc.queryForObject("SELECT id FROM roles WHERE code='ADMIN'", Long.class);
        jdbc.update(
                "INSERT IGNORE INTO user_roles(user_id,role_id,granted_by,granted_at) VALUES(?,?,?,?)",
                id,
                role,
                actor.id(),
                LocalDateTime.now());
        audit.log(actor.id(), "ADMIN_GRANT", "USER", String.valueOf(id), true, req, "ADMIN");
        return Map.of("ok", true);
    }

    @DeleteMapping("/users/{id}/admin")
    @Transactional
    public Map<String, Object> revokeAdmin(@PathVariable long id, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ADMIN_GRANT);
        requireSuperAdmin(actor);
        requireManageableTarget(actor, id);
        jdbc.update(
                "DELETE ur FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=? AND r.code='ADMIN'",
                id);
        audit.log(actor.id(), "ADMIN_REVOKE", "USER", String.valueOf(id), true, req, "ADMIN");
        return Map.of("ok", true);
    }

    @GetMapping("/roles")
    public List<Map<String, Object>> roles(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_ROLE_VIEW);
        List<Map<String, Object>> roles = jdbc.queryForList("SELECT * FROM roles ORDER BY id");
        roles.forEach(this::attachRolePermissionCodes);
        return roles;
    }

    @GetMapping("/permissions")
    public List<Map<String, Object>> permissions(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_ROLE_VIEW);
        return Permissions.PERMISSIONS.entrySet().stream()
                .map(e -> Map.<String, Object>of(
                        "code",
                        e.getKey(),
                        "mask",
                        String.valueOf(e.getValue()),
                        "assignable",
                        Permissions.isAssignablePermission(e.getValue())))
                .sorted(Comparator.comparing(m -> String.valueOf(m.get("code"))))
                .toList();
    }

    @PostMapping("/roles")
    @Transactional
    public Map<String, Object> role(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ROLE_MANAGE);
        LocalDateTime now = LocalDateTime.now();
        String code = Objects.toString(body.get("code"), "").trim().toUpperCase(Locale.ROOT);
        String name = Objects.toString(body.get("name"), "").trim();
        String description = Objects.toString(body.get("description"), "").trim();
        validateRole(code, name, description);
        try {
            jdbc.update(
                    "INSERT INTO roles(code,name,description,permission_mask,system_role,enabled,created_at,updated_at) VALUES(?,?,?,?,FALSE,TRUE,?,?)",
                    code,
                    name,
                    description.isBlank() ? null : description,
                    parseAssignableMask(body.getOrDefault("permission_mask", 0)),
                    now,
                    now);
        } catch (DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "ROLE_EXISTS", "The role code already exists.");
        }
        audit.log(actor.id(), "ROLE_CREATE", "ROLE", code, true, req, "");
        return Map.of("ok", true);
    }

    @PutMapping("/roles/{id}")
    @Transactional
    public Map<String, Object> updateRole(
            @PathVariable long id, @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ROLE_MANAGE);
        Map<String, Object> current = jdbc.query(
                "SELECT id,code,name,description,system_role FROM roles WHERE id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                id);
        if (current == null) throw new ApiException(HttpStatus.NOT_FOUND, "ROLE_NOT_FOUND", "Role not found.");
        if (Boolean.TRUE.equals(current.get("system_role"))
                && (body.containsKey("permission_mask") || body.containsKey("enabled"))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "SYSTEM_ROLE",
                    "Permissions and enabled state cannot be changed for a system role.");
        }
        String name = body.containsKey("name")
                ? Objects.toString(body.get("name"), "").trim()
                : Objects.toString(current.get("name"), "");
        String description = body.containsKey("description")
                ? Objects.toString(body.get("description"), "").trim()
                : Objects.toString(current.get("description"), "");
        validateRole(Objects.toString(current.get("code"), ""), name, description);
        if (body.containsKey("enabled") && !(body.get("enabled") instanceof Boolean)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE", "enabled must be a boolean.");
        }
        jdbc.update(
                "UPDATE roles SET name=COALESCE(?,name),description=CASE WHEN ? THEN ? ELSE description END,permission_mask=COALESCE(?,permission_mask),enabled=COALESCE(?,enabled),updated_at=? WHERE id=?",
                body.containsKey("name") ? name : null,
                body.containsKey("description"),
                body.containsKey("description") ? (description.isBlank() ? null : description) : null,
                body.containsKey("permission_mask")
                        ? parseAssignableMask(body.get("permission_mask"))
                        : null,
                body.get("enabled"),
                LocalDateTime.now(),
                id);
        audit.log(actor.id(), "ROLE_UPDATE", "ROLE", String.valueOf(id), true, req, "");
        return Map.of("ok", true);
    }

    @DeleteMapping("/roles/{id}")
    @Transactional
    public Map<String, Object> deleteRole(@PathVariable long id, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_ROLE_MANAGE);
        Map<String, Object> role = jdbc.query(
                "SELECT id,code,system_role FROM roles WHERE id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                id);
        if (role == null) throw new ApiException(HttpStatus.NOT_FOUND, "ROLE_NOT_FOUND", "Role not found.");
        if (Boolean.TRUE.equals(role.get("system_role")))
            throw new ApiException(HttpStatus.CONFLICT, "SYSTEM_ROLE", "System roles cannot be deleted.");
        Long users = jdbc.queryForObject(
                "SELECT COUNT(*) FROM user_roles WHERE role_id=?", Long.class, id);
        if (users != null && users > 0) {
            throw new ApiException(HttpStatus.CONFLICT, "ROLE_IN_USE", "The role is still assigned to users. Remove it from those users before deleting it.");
        }
        jdbc.update("DELETE FROM roles WHERE id=?", id);
        audit.log(actor.id(), "ROLE_DELETE", "ROLE", String.valueOf(id), true, req, role.get("code"));
        return Map.of("ok", true);
    }

    @GetMapping("/tasks")
    public List<Map<String, Object>> tasks(
            HttpServletRequest req, @RequestParam(defaultValue = "true") boolean active) {
        auth.require(
                req,
                active ? Permissions.PERM_TASK_VIEW_ALL_ACTIVE : Permissions.PERM_TASK_VIEW_ALL);
        if (active) {
            return jdbc.queryForList(
                    "SELECT t.*,u.username owner_username FROM tasks t JOIN users u ON u.id=t.user_id WHERE t.status NOT IN ('CONFIRMED_DONE','CANCELLED','EXPIRED') ORDER BY t.updated_at DESC LIMIT 500");
        }
        return jdbc.queryForList(
                "SELECT t.*,u.username owner_username FROM tasks t JOIN users u ON u.id=t.user_id ORDER BY t.updated_at DESC LIMIT 500");
    }

    @GetMapping("/tasks/{id}")
    public Map<String, Object> task(@PathVariable long id, HttpServletRequest req) {
        UserSession actor = auth.require(req);
        Map<String, Object> task = jdbc.query(
                "SELECT t.*,u.username owner_username,u.email owner_email FROM tasks t JOIN users u ON u.id=t.user_id WHERE t.id=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                id);
        if (task == null) throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        boolean active = !Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED")
                .contains(String.valueOf(task.get("status")));
        if (!actor.has(Permissions.PERM_TASK_VIEW_ALL)
                && !(active && actor.has(Permissions.PERM_TASK_VIEW_ALL_ACTIVE))) {
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You do not have permission to access this task.");
        }
        task.put(
                "events",
                jdbc.queryForList("SELECT * FROM task_events WHERE task_id=? ORDER BY id DESC", id));
        task.put(
                "certificates",
                jdbc.queryForList(
                        "SELECT id,issuer_id,cert_fingerprint,not_before,not_after,status,revoked_at,superseded_by,bundle_version,created_at FROM task_certificates WHERE task_id=? ORDER BY id DESC",
                        id));
        return task;
    }

    @GetMapping("/certificates")
    public List<Map<String, Object>> certificates(
            HttpServletRequest req, @RequestParam(defaultValue = "true") boolean active) {
        auth.require(req, Permissions.PERM_CERT_VIEW_STATUS);
        if (active) {
            return jdbc.queryForList(
                    "SELECT tc.id,tc.task_id,t.task_key,t.title,u.username owner_username,tc.issuer_id,tc.cert_fingerprint,tc.not_before,tc.not_after,tc.status,tc.revoked_at,tc.superseded_by,tc.created_at FROM task_certificates tc JOIN tasks t ON t.id=tc.task_id JOIN users u ON u.id=t.user_id WHERE tc.status='ACTIVE' ORDER BY tc.id DESC LIMIT 500");
        }
        return jdbc.queryForList(
                "SELECT tc.id,tc.task_id,t.task_key,t.title,u.username owner_username,tc.issuer_id,tc.cert_fingerprint,tc.not_before,tc.not_after,tc.status,tc.revoked_at,tc.superseded_by,tc.created_at FROM task_certificates tc JOIN tasks t ON t.id=tc.task_id JOIN users u ON u.id=t.user_id ORDER BY tc.id DESC LIMIT 500");
    }

    @GetMapping("/audit")
    public List<Map<String, Object>> audit(
            HttpServletRequest req,
            @RequestParam(name = "category", required = false) String category,
            @RequestParam(name = "before", required = false) Long before,
            @RequestParam(name = "limit", required = false) Integer limit) {
        auth.require(req, Permissions.PERM_AUDIT_VIEW);
        int size = limit == null ? 50 : Math.min(Math.max(limit, 1), 200);
        List<Object> args = new ArrayList<>();
        StringBuilder sql = new StringBuilder(
                "SELECT a.*,u.username actor_username FROM audit_logs a"
                        + " LEFT JOIN users u ON u.id=a.actor_user_id WHERE 1=1");
        String normalizedCategory =
                category == null ? "" : category.trim().toUpperCase(Locale.ROOT);
        if (Set.of("SECURITY", "ADMIN", "ACTIVITY").contains(normalizedCategory)) {
            sql.append(" AND a.category=?");
            args.add(normalizedCategory);
        }
        if (before != null && before > 0) {
            sql.append(" AND a.id<?");
            args.add(before);
        }
        sql.append(" ORDER BY a.id DESC LIMIT ").append(size);
        return jdbc.queryForList(sql.toString(), args.toArray());
    }

    @PostMapping("/pki")
    public Map<String, Object> pki(HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_CA_CONFIG_VIEW);
        return Map.of(
                "status",
                pki.status(),
                "issuers",
                pki.issuerRecords(),
                "certificates",
                jdbc.queryForList(
                        "SELECT id,task_id,issuer_id,cert_fingerprint,not_before,not_after,status,revoked_at,superseded_by,created_at FROM task_certificates ORDER BY id DESC LIMIT 500"),
                "can_manage_issuer_trust",
                actor.has(Permissions.PERM_CA_CONFIG_RELOAD));
    }

    @PutMapping("/pki/issuers/{id}/trust")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> updateIssuerTrust(
            @PathVariable long id,
            @RequestBody Map<String, Object> body,
            HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_CA_CONFIG_RELOAD);
        Object trustedValue = body.get("trusted");
        if (!(trustedValue instanceof Boolean trusted)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_ISSUER_TRUST",
                    "trusted must be a boolean.");
        }
        Map<String, Object> result = pki.updateIssuerTrust(id, trusted, actor.id());
        audit.log(
                actor.id(),
                trusted ? "CA_RESTORE_TRUST" : "CA_MARK_UNTRUSTED",
                "CA_ISSUER",
                String.valueOf(id),
                true,
                req,
                "trusted=" + trusted + ",invalidated_package_links="
                        + result.get("invalidated_package_links"));
        return Map.of("ok", true, "result", result, "status", pki.status());
    }

    @PostMapping("/pki/status")
    public Map<String, Object> pkiStatus(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_CA_CONFIG_VIEW);
        return pki.status();
    }

    @PostMapping("/pki/reload")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> reload(HttpServletRequest req) throws Exception {
        UserSession actor = auth.require(req, Permissions.PERM_CA_CONFIG_RELOAD);
        Map<String, Object> reload = pki.reloadCustomIssuer();
        audit.log(actor.id(), "CA_RELOAD", "PKI", "CUSTOM_CA", true, req, "rotated=" + reload.get("rotated"));
        return Map.of("ok", true, "reload", reload, "status", pki.status());
    }

    @PostMapping("/pki/self-managed/reset")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> resetSelfManagedCa(HttpServletRequest req) throws Exception {
        UserSession actor = auth.require(req, Permissions.PERM_CA_CONFIG_RELOAD);
        pki.resetSelfManagedIssuer();
        audit.log(actor.id(), "CA_SELF_MANAGED_RESET", "PKI", "SELF_MANAGED_CA", true, req, "");
        return Map.of("ok", true, "status", pki.status());
    }

    @GetMapping("/system")
    public Map<String, Object> system(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_CA_CONFIG_VIEW);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("users", jdbc.queryForObject("SELECT COUNT(*) FROM users", Long.class));
        counts.put(
                "active_tasks",
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tasks WHERE status NOT IN ('CONFIRMED_DONE','CANCELLED','EXPIRED')",
                        Long.class));
        counts.put(
                "active_certificates",
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM task_certificates WHERE status='ACTIVE'",
                        Long.class));
        counts.put(
                "pending_mail",
                jdbc.queryForObject(
                        "SELECT (SELECT COUNT(*) FROM notification_outbox WHERE status IN ('PENDING','QUEUED','FAILED')) + (SELECT COUNT(*) FROM task_security_notifications WHERE status IN ('QUEUED','FAILED'))",
                        Long.class));
        return Map.of(
                "time",
                OffsetDateTime.now().toString(),
                "api",
                "/api",
                "status",
                "OK",
                "counts",
                counts);
    }

    @GetMapping("/system/config")
    public Map<String, Object> systemConfig(HttpServletRequest req) {
        auth.require(req, Permissions.PERM_SYSTEM_CONFIG_MANAGE);
        Map<String, String> smtp = settings.allByPrefix("smtp.");
        Map<String, Object> visible = new LinkedHashMap<>();
        visible.put(
                "smtp.enabled", Boolean.parseBoolean(smtp.getOrDefault("smtp.enabled", "false")));
        visible.put("smtp.host", smtp.getOrDefault("smtp.host", ""));
        visible.put("smtp.port", parseLong(smtp.getOrDefault("smtp.port", "465")));
        visible.put("smtp.username", smtp.getOrDefault("smtp.username", ""));
        visible.put(
                "smtp.password_set",
                smtp.containsKey("smtp.password")
                        && !smtp.getOrDefault("smtp.password", "").isBlank());
        visible.put("smtp.from", smtp.getOrDefault("smtp.from", ""));
        visible.put("smtp.auth", Boolean.parseBoolean(smtp.getOrDefault("smtp.auth", "true")));
        visible.put("smtp.ssl", Boolean.parseBoolean(smtp.getOrDefault("smtp.ssl", "true")));
        visible.put(
                "smtp.starttls", Boolean.parseBoolean(smtp.getOrDefault("smtp.starttls", "false")));
        return visible;
    }

    @PutMapping("/system/config")
    @Transactional
    public Map<String, Object> updateSystemConfig(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession actor = auth.require(req, Permissions.PERM_SYSTEM_CONFIG_MANAGE);
        Map<String, Object> validated = new LinkedHashMap<>();
        for (String key : List.of(
                "smtp.enabled",
                "smtp.host",
                "smtp.port",
                "smtp.username",
                "smtp.from",
                "smtp.auth",
                "smtp.ssl",
                "smtp.starttls")) {
            if (body.containsKey(key)) {
                Object value = body.get(key);
                if (Set.of("smtp.enabled", "smtp.auth", "smtp.ssl", "smtp.starttls").contains(key)
                        && !(value instanceof Boolean)) {
                    throw new ApiException(
                            HttpStatus.BAD_REQUEST, "INVALID_SMTP_CONFIG", key + " must be a boolean.");
                }
                if (Set.of("smtp.host", "smtp.username", "smtp.from").contains(key)) {
                    value = Objects.toString(value, "").trim();
                    if (String.valueOf(value).length() > 255
                            || containsControl(String.valueOf(value))) {
                        throw new ApiException(
                                HttpStatus.BAD_REQUEST, "INVALID_SMTP_CONFIG", "Invalid format for " + key + ".");
                    }
                }
                if ("smtp.host".equals(key) && Objects.toString(value, "").isBlank()) {
                    throw new ApiException(
                            HttpStatus.BAD_REQUEST, "INVALID_SMTP_CONFIG", "SMTP host must not be empty.");
                }
                if ("smtp.from".equals(key) && !validMailbox(Objects.toString(value, "")))
                    throw new ApiException(
                            HttpStatus.BAD_REQUEST, "INVALID_SMTP_FROM", "SMTP sender must be an email address.");
                if ("smtp.port".equals(key)) {
                    long port;
                    try {
                        port = parseLong(value);
                    } catch (RuntimeException e) {
                        throw new ApiException(
                                HttpStatus.BAD_REQUEST, "INVALID_SMTP_PORT", "Invalid SMTP port.");
                    }
                    if (port < 1 || port > 65535)
                        throw new ApiException(
                                HttpStatus.BAD_REQUEST, "INVALID_SMTP_PORT", "Invalid SMTP port.");
                    value = port;
                }
                validated.put(key, value);
            }
        }
        if (body.containsKey("smtp.password")
                && !Objects.toString(body.get("smtp.password"), "").isBlank()) {
            String password = Objects.toString(body.get("smtp.password"), "");
            if (password.length() > 1024) {
                throw new ApiException(
                        HttpStatus.BAD_REQUEST, "INVALID_SMTP_CONFIG", "SMTP password is too long.");
            }
            validated.put("smtp.password", password);
        }
        for (Map.Entry<String, Object> entry : validated.entrySet()) {
            settings.put(entry.getKey(), entry.getValue(), actor.id());
        }
        audit.log(
                actor.id(),
                "SYSTEM_CONFIG_UPDATE",
                "SYSTEM",
                "SMTP",
                true,
                req,
                "keys=" + validated.keySet());
        return systemConfig(req);
    }

    @PostMapping("/system/smtp/test")
    public Map<String, Object> testSmtp(
            @RequestBody Map<String, Object> body, HttpServletRequest req) throws Exception {
        UserSession actor = auth.require(req, Permissions.PERM_SYSTEM_CONFIG_MANAGE);
        String recipient = Objects.toString(
                        body.getOrDefault("recipient", settings.get("smtp.from", "")))
                .trim();
        String subject = Objects.toString(body.getOrDefault("subject", "NACT SMTP test"));
        String text = Objects.toString(body.getOrDefault("body", "NACT SMTP configuration test message."));
        if (!validMailbox(recipient))
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_EMAIL", "Invalid recipient email address format.");

        String configuredFrom = settings.get("smtp.from", "").trim();
        boolean allowedRecipient = recipient.equalsIgnoreCase(actor.email())
                || (!configuredFrom.isBlank() && recipient.equalsIgnoreCase(configuredFrom));
        if (!allowedRecipient)
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "RECIPIENT_NOT_ALLOWED",
                    "The test email can be sent only to your own account email or the configured sender address.");
        if (subject.isBlank() || subject.length() > 255 || containsControl(subject))
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_SUBJECT", "Invalid email subject format.");
        if (text.length() > 10_000)
            throw new ApiException(HttpStatus.BAD_REQUEST, "MESSAGE_TOO_LONG", "The test email body is too long.");
        notifications.sendTest(recipient, subject, text + "\n\nSent at " + OffsetDateTime.now());
        audit.log(actor.id(), "SMTP_TEST", "SYSTEM", "SMTP", true, req, "recipient=" + recipient);
        return Map.of("ok", true, "recipient", recipient);
    }

    private void attachSelfPermissionCodes(Map<String, Object> user) {
        Object maskValue = user.get("self_permission_mask");
        long mask = maskValue instanceof Number n ? n.longValue() : parseLong(maskValue);
        user.put("self_permission_mask", String.valueOf(mask));
        user.put("self_permission_codes", Permissions.codesFor(mask));
    }

    private void attachRolePermissionCodes(Map<String, Object> role) {
        Object maskValue = role.get("permission_mask");
        long mask = maskValue instanceof Number n ? n.longValue() : parseLong(maskValue);
        role.put("permission_mask", String.valueOf(mask));
        role.put("permission_codes", Permissions.codesFor(mask));
    }

    private static long parseLong(Object value) {
        if (value instanceof Number n) return new java.math.BigDecimal(n.toString()).longValueExact();
        return Long.parseLong(String.valueOf(value));
    }

    private static long parseAssignableMask(Object value) {
        long mask;
        try {
            mask = parseLong(value);
        } catch (RuntimeException e) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_PERMISSION_MASK", "Invalid permission mask format.");
        }
        if (!Permissions.isAssignableMask(mask)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PERMISSION_MASK",
                    "The permission mask contains undefined permissions or attempts to set the super administrator mask.");
        }
        return mask;
    }

    private Map<String, Object> requireManageableTarget(UserSession actor, long userId) {
        jdbc.queryForList("SELECT id FROM users WHERE id=? FOR UPDATE", userId);
        Map<String, Object> target = jdbc.query(
                """
        SELECT u.id,u.username,u.email,u.email_verified,u.self_permission_mask,
            COALESCE(BIT_OR(CASE WHEN r.enabled=TRUE THEN r.permission_mask ELSE 0 END),0) role_permission_mask
        FROM users u
        LEFT JOIN user_roles ur ON ur.user_id=u.id
        LEFT JOIN roles r ON r.id=ur.role_id
        WHERE u.id=?
        GROUP BY u.id,u.username,u.email,u.email_verified,u.self_permission_mask
        FOR UPDATE
        """,
                result -> result.next() ? AuthService.row(result) : null,
                userId);
        if (target == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found.");
        }
        long selfMask = ((Number) target.get("self_permission_mask")).longValue();
        long roleMask = ((Number) target.get("role_permission_mask")).longValue();
        long effectiveMask = selfMask == -1L ? -1L : selfMask | roleMask;
        boolean privileged = effectiveMask == -1L
                || (effectiveMask & ~Permissions.USER_MASK) != 0;
        if (privileged && !actor.isSuperAdmin()) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "PRIVILEGED_USER_PROTECTED",
                    "Only a super administrator can modify a privileged account.");
        }
        return target;
    }

    private static void requireSuperAdmin(UserSession actor) {
        if (!actor.isSuperAdmin()) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "SUPER_ADMIN_REQUIRED",
                    "Only a super administrator can perform this action.");
        }
    }


    private static void validateRole(String code, String name, String description) {
        if (!code.matches("[A-Z][A-Z0-9_]{2,63}")) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_ROLE",
                    "Role code must be 3-64 uppercase letters, numbers, or underscores and must start with a letter.");
        }
        if (name.isBlank()
                || name.length() > 128
                || description.length() > 512
                || containsControl(name)
                || containsControl(description)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_ROLE",
                    "Role name is required and must not exceed 128 characters; description must not exceed 512 characters.");
        }
    }

    private static boolean validMailbox(String value) {
        if (value == null || value.isBlank() || value.length() > 255 || containsControl(value)) {
            return false;
        }
        try {
            InternetAddress[] addresses = InternetAddress.parse(value, true);
            if (addresses.length != 1) return false;
            addresses[0].validate();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean containsControl(String value) {
        return value.chars().anyMatch(Character::isISOControl);
    }

}
