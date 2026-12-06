package com.unacas.nact.auth;

import java.util.List;

public record UserSession(
        long id,
        String username,
        String email,
        boolean emailVerified,
        String displayName,
        String preferredLocale,
        long selfPermissionMask,
        long effectiveMask,
        List<String> permissionCodes) {
    public UserSession(
            long id,
            String username,
            String email,
            boolean emailVerified,
            String displayName,
            String preferredLocale,
            long selfPermissionMask,
            long effectiveMask) {
        this(
                id,
                username,
                email,
                emailVerified,
                displayName,
                preferredLocale,
                selfPermissionMask,
                effectiveMask,
                Permissions.codesFor(effectiveMask));
    }

    public boolean has(long required) {
        return (effectiveMask & required) == required;
    }

    public boolean isSuperAdmin() {
        return selfPermissionMask == -1L;
    }
}
