package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import com.unacas.nact.realtime.SseHub;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

@org.springframework.stereotype.Service
public class AuthService {
    private final JdbcTemplate jdbc;
    private final SessionService sessions;
    private final SseHub sse;

    public AuthService(JdbcTemplate jdbc, SessionService sessions, SseHub sse) {
        this.jdbc = jdbc;
        this.sessions = sessions;
        this.sse = sse;
    }

    public UserSession require(HttpServletRequest request) {
        UserSession session = current(request);
        if (session == null)
            throw new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication is required.");
        return session;
    }

    public UserSession require(HttpServletRequest request, long permission) {
        UserSession session = require(request);
        if (!session.has(permission))
            throw new ApiException(HttpStatus.FORBIDDEN, "FORBIDDEN", "You do not have permission to perform this action.");
        return session;
    }

    public UserSession current(HttpServletRequest request) {
        String token = cookie(request, SessionService.SESSION_COOKIE);
        if (token == null || token.isBlank()) return null;

        Map<String, Object> user = jdbc.query(
                "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>? AND u.status='ACTIVE'",
                rs -> rs.next() ? row(rs) : null,
                hashSessionToken(token),
                java.time.LocalDateTime.now());
        if (user == null) return null;
        long id = ((Number) user.get("id")).longValue();
        long mask = ((Number) user.get("self_permission_mask")).longValue();
        Long roleMask = jdbc.query(
                "SELECT COALESCE(BIT_OR(r.permission_mask),0) FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=? AND r.enabled=TRUE",
                rs -> rs.next() ? rs.getLong(1) : 0L,
                id);
        return new UserSession(
                id,
                (String) user.get("username"),
                (String) user.get("email"),
                Boolean.TRUE.equals(user.get("email_verified")),
                Objects.toString(user.get("display_name"), ""),
                UserLocale.normalize(user.get("preferred_locale")),
                mask,
                mask | (roleMask == null ? 0 : roleMask));
    }

    @Transactional
    public String createPasswordSession(
            long userId,
            String verifiedPasswordHash,
            LocalDateTime authenticatedAt,
            String preferredLocale,
            HttpServletResponse response) {
        String currentHash = jdbc.query(
                "SELECT password_hash FROM users WHERE id=? AND status='ACTIVE' FOR UPDATE",
                result -> result.next() ? result.getString(1) : null,
                userId);
        if (currentHash == null || !currentHash.equals(verifiedPasswordHash)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS",
                    "Invalid username, email address, or password.");
        }
        return createAuthenticatedSession(userId, SessionService.AuthenticationMethod.PASSWORD,
                false, null, authenticatedAt, preferredLocale, response);
    }

    @Transactional
    public String createAuthenticatedSession(
            long userId,
            SessionService.AuthenticationMethod authenticationMethod,
            boolean userVerified,
            Long credentialRowId,
            LocalDateTime authenticatedAt,
            String preferredLocale,
            HttpServletResponse response) {
        if (authenticationMethod == SessionService.AuthenticationMethod.PASSKEY
                && (!userVerified || credentialRowId == null)) {
            throw new IllegalArgumentException(
                    "Passkey sessions require a user-verified credential binding.");
        }
        if (authenticationMethod == SessionService.AuthenticationMethod.PASSWORD
                && credentialRowId != null) {
            throw new IllegalArgumentException(
                    "Password sessions cannot be bound to a passkey credential.");
        }
        int updated;
        if (preferredLocale == null) {
            updated = jdbc.update(
                    "UPDATE users SET last_login_at=?,updated_at=? WHERE id=? AND status='ACTIVE'",
                    authenticatedAt,
                    authenticatedAt,
                    userId);
        } else {
            updated = jdbc.update(
                    "UPDATE users SET last_login_at=?,preferred_locale=?,updated_at=? WHERE id=? AND status='ACTIVE'",
                    authenticatedAt,
                    UserLocale.orDefault(preferredLocale),
                    authenticatedAt,
                    userId);
        }
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication is required.");
        }
        if (authenticationMethod == SessionService.AuthenticationMethod.PASSKEY) {
            Long activeCredential = jdbc.query(
                    "SELECT id FROM webauthn_credentials WHERE id=? AND user_id=? AND status='ACTIVE' FOR UPDATE",
                    result -> result.next() ? result.getLong(1) : null,
                    credentialRowId,
                    userId);
            if (activeCredential == null) {
                throw new ApiException(
                        HttpStatus.UNAUTHORIZED,
                        "PASSKEY_VERIFICATION_FAILED",
                        "Passkey verification failed.");
            }
        }
        return sessions.create(
                userId,
                authenticationMethod,
                userVerified,
                credentialRowId,
                authenticatedAt,
                response);
    }

    public void invalidateUserSessions(long userId) {
        jdbc.update("DELETE FROM sessions WHERE user_id=?", userId);
        sse.disconnectUserAfterCommit(userId);
    }

    @Transactional
    public PasskeySessionInvalidation invalidatePasskeySessions(
            Collection<Long> credentialRowIds, String currentSessionHash) {
        Objects.requireNonNull(credentialRowIds, "credentialRowIds");
        List<Long> normalizedIds = credentialRowIds.stream()
                .map(id -> Objects.requireNonNull(id, "credentialRowId"))
                .distinct()
                .sorted()
                .toList();
        if (normalizedIds.isEmpty() || normalizedIds.stream().anyMatch(id -> id <= 0)) {
            throw new IllegalArgumentException("Passkey session invalidation requires credential IDs.");
        }

        Set<String> invalidatedSessionHashes = new LinkedHashSet<>();
        int invalidatedSessionCount = 0;
        for (Long credentialRowId : normalizedIds) {
            List<String> sessionHashes = jdbc.queryForList(
                    "SELECT token FROM sessions WHERE auth_method='PASSKEY' AND webauthn_credential_row_id=? ORDER BY token FOR UPDATE",
                    String.class,
                    credentialRowId);
            int deleted = jdbc.update(
                    "DELETE FROM sessions WHERE auth_method='PASSKEY' AND webauthn_credential_row_id=?",
                    credentialRowId);
            if (deleted != sessionHashes.size()) {
                throw new IllegalStateException(
                        "Passkey session invalidation changed concurrently.");
            }
            invalidatedSessionCount += deleted;
            invalidatedSessionHashes.addAll(sessionHashes);
        }
        invalidatedSessionHashes.forEach(sse::disconnectSessionAfterCommit);
        return new PasskeySessionInvalidation(
                invalidatedSessionCount,
                currentSessionHash != null && invalidatedSessionHashes.contains(currentSessionHash));
    }

    @Transactional
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        String token = cookie(request, SessionService.SESSION_COOKIE);
        if (token != null) {
            String sessionHash = hashSessionToken(token);
            jdbc.update("DELETE FROM sessions WHERE token=?", sessionHash);
            sse.disconnectSessionAfterCommit(sessionHash);
        }
        sessions.clear(response);
    }

    public void clearAuthenticationCookies(HttpServletResponse response) {
        sessions.clear(response);
    }

    public void clearPasskeyMutationCookies(HttpServletResponse response) {
        sessions.clearAfterPasskeyMutation(response);
    }

    public void setPasskeyAuthorizationCookie(
            String token, int maxAgeSeconds, HttpServletResponse response) {
        sessions.setPasskeyAuthorizationCookie(token, maxAgeSeconds, response);
    }

    public void clearPasskeyAuthorizationCookie(HttpServletResponse response) {
        sessions.clearPasskeyAuthorizationCookie(response);
    }

    public void setPasskeyBrowserCookie(
            String token, int maxAgeSeconds, HttpServletResponse response) {
        sessions.setPasskeyBrowserCookie(token, maxAgeSeconds, response);
    }

    public void clearPasskeyBrowserCookie(HttpServletResponse response) {
        sessions.clearPasskeyBrowserCookie(response);
    }

    public void clearSessionCookie(HttpServletResponse response) {
        sessions.clearSessionCookie(response);
    }

    public record PasskeySessionInvalidation(
            int invalidatedSessionCount, boolean currentSessionInvalidated) {
        public PasskeySessionInvalidation {
            if (invalidatedSessionCount < 0
                    || currentSessionInvalidated && invalidatedSessionCount == 0) {
                throw new IllegalArgumentException("Invalid passkey session invalidation result.");
            }
        }

        public boolean sessionsInvalidated() {
            return invalidatedSessionCount > 0;
        }
    }

    public static String hashSessionToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) hex.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required but unavailable", e);
        }
    }

    public static String sessionHash(HttpServletRequest request) {
        String token = cookie(request, SessionService.SESSION_COOKIE);
        return token == null ? null : hashSessionToken(token);
    }

    public static String cookie(HttpServletRequest request, String name) {
        if (request.getCookies() == null) return null;
        for (Cookie cookie : request.getCookies())
            if (name.equals(cookie.getName())) return cookie.getValue();
        return null;
    }

    public static Map<String, Object> row(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, Object> map = new LinkedHashMap<>();
        var md = rs.getMetaData();
        for (int i = 1; i <= md.getColumnCount(); i++)
            map.put(md.getColumnLabel(i), rs.getObject(i));
        return map;
    }
}
