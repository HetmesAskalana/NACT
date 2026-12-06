package com.unacas.nact.auth;

import java.time.LocalDateTime;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;

public final class Permissions {
    public static final long PERM_TASK_CREATE = 1L << 0;
    public static final long PERM_TASK_VIEW_OWN = 1L << 1;
    public static final long PERM_TASK_UPDATE_OWN = 1L << 2;
    public static final long PERM_TASK_CONFIRM_OWN = 1L << 3;
    public static final long PERM_TASK_CANCEL_OWN = 1L << 4;
    public static final long PERM_TASK_PACKAGE_DOWNLOAD = 1L << 5;
    public static final long PERM_NOTIFICATION_CONFIG_OWN = 1L << 6;
    public static final long PERM_USER_VIEW = 1L << 32;
    public static final long PERM_USER_UPDATE_BASIC = 1L << 33;
    public static final long PERM_USER_DISABLE = 1L << 34;
    public static final long PERM_TASK_VIEW_ALL_ACTIVE = 1L << 35;
    public static final long PERM_TASK_VIEW_ALL = 1L << 36;
    public static final long PERM_TASK_ADMIN_CANCEL = 1L << 37;
    public static final long PERM_CERT_VIEW_STATUS = 1L << 38;
    public static final long PERM_AUDIT_VIEW = 1L << 39;
    public static final long PERM_ROLE_VIEW = 1L << 48;
    public static final long PERM_ROLE_MANAGE = 1L << 49;
    public static final long PERM_ADMIN_GRANT = 1L << 56;
    public static final long PERM_SYSTEM_CONFIG_MANAGE = 1L << 57;
    public static final long PERM_CA_CONFIG_VIEW = 1L << 58;
    public static final long PERM_CA_CONFIG_RELOAD = 1L << 59;
    public static final long USER_MASK = PERM_TASK_CREATE
            | PERM_TASK_VIEW_OWN
            | PERM_TASK_UPDATE_OWN
            | PERM_TASK_CONFIRM_OWN
            | PERM_TASK_CANCEL_OWN
            | PERM_TASK_PACKAGE_DOWNLOAD
            | PERM_NOTIFICATION_CONFIG_OWN;
    public static final long ADMIN_MASK = PERM_USER_VIEW
            | PERM_USER_UPDATE_BASIC
            | PERM_USER_DISABLE
            | PERM_TASK_VIEW_ALL_ACTIVE
            | PERM_TASK_VIEW_ALL
            | PERM_TASK_ADMIN_CANCEL
            | PERM_CERT_VIEW_STATUS
            | PERM_AUDIT_VIEW;
    public static final long ALL_MASK = USER_MASK
            | ADMIN_MASK
            | PERM_ROLE_VIEW
            | PERM_ROLE_MANAGE
            | PERM_ADMIN_GRANT
            | PERM_SYSTEM_CONFIG_MANAGE
            | PERM_CA_CONFIG_VIEW
            | PERM_CA_CONFIG_RELOAD;

    public static final long SUPERADMIN_ONLY_MASK = PERM_ROLE_MANAGE
            | PERM_ADMIN_GRANT
            | PERM_SYSTEM_CONFIG_MANAGE
            | PERM_CA_CONFIG_RELOAD;
    public static final Map<String, Long> PERMISSIONS = Map.ofEntries(
            Map.entry("PERM_TASK_CREATE", PERM_TASK_CREATE),
            Map.entry("PERM_TASK_VIEW_OWN", PERM_TASK_VIEW_OWN),
            Map.entry("PERM_TASK_UPDATE_OWN", PERM_TASK_UPDATE_OWN),
            Map.entry("PERM_TASK_CONFIRM_OWN", PERM_TASK_CONFIRM_OWN),
            Map.entry("PERM_TASK_CANCEL_OWN", PERM_TASK_CANCEL_OWN),
            Map.entry("PERM_TASK_PACKAGE_DOWNLOAD", PERM_TASK_PACKAGE_DOWNLOAD),
            Map.entry("PERM_NOTIFICATION_CONFIG_OWN", PERM_NOTIFICATION_CONFIG_OWN),
            Map.entry("PERM_USER_VIEW", PERM_USER_VIEW),
            Map.entry("PERM_USER_UPDATE_BASIC", PERM_USER_UPDATE_BASIC),
            Map.entry("PERM_USER_DISABLE", PERM_USER_DISABLE),
            Map.entry("PERM_TASK_VIEW_ALL_ACTIVE", PERM_TASK_VIEW_ALL_ACTIVE),
            Map.entry("PERM_TASK_VIEW_ALL", PERM_TASK_VIEW_ALL),
            Map.entry("PERM_TASK_ADMIN_CANCEL", PERM_TASK_ADMIN_CANCEL),
            Map.entry("PERM_CERT_VIEW_STATUS", PERM_CERT_VIEW_STATUS),
            Map.entry("PERM_AUDIT_VIEW", PERM_AUDIT_VIEW),
            Map.entry("PERM_ROLE_VIEW", PERM_ROLE_VIEW),
            Map.entry("PERM_ROLE_MANAGE", PERM_ROLE_MANAGE),
            Map.entry("PERM_ADMIN_GRANT", PERM_ADMIN_GRANT),
            Map.entry("PERM_SYSTEM_CONFIG_MANAGE", PERM_SYSTEM_CONFIG_MANAGE),
            Map.entry("PERM_CA_CONFIG_VIEW", PERM_CA_CONFIG_VIEW),
            Map.entry("PERM_CA_CONFIG_RELOAD", PERM_CA_CONFIG_RELOAD));

    public static void ensureRoles(JdbcTemplate jdbc) {
        LocalDateTime now = LocalDateTime.now();
        ensureRole(jdbc, "USER", "User", USER_MASK, true, now);
        ensureRole(jdbc, "ADMIN", "Administrator", ADMIN_MASK, true, now);
    }

    public static void ensureRole(
            JdbcTemplate jdbc,
            String code,
            String name,
            long mask,
            boolean system,
            LocalDateTime now) {
        Integer count =
                jdbc.queryForObject("SELECT COUNT(*) FROM roles WHERE code=?", Integer.class, code);
        if (count == null || count == 0) {
            jdbc.update(
                    "INSERT INTO roles(code,name,description,permission_mask,system_role,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    code,
                    name,
                    code + " system role",
                    mask,
                    system,
                    true,
                    now,
                    now);
        }
    }

    public static List<String> codesFor(long mask) {
        return PERMISSIONS.entrySet().stream()
                .filter(e -> mask == -1L || (mask & e.getValue()) == e.getValue())
                .map(Map.Entry::getKey)
                .sorted()
                .toList();
    }

    public static boolean isAssignableMask(long mask) {
        return mask >= 0
                && (mask & ~ALL_MASK) == 0
                && (mask & SUPERADMIN_ONLY_MASK) == 0;
    }

    public static boolean isAssignablePermission(long bit) {
        return (bit & SUPERADMIN_ONLY_MASK) == 0;
    }
}
