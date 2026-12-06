package com.unacas.nact.auth;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public final class SessionService {
    public static final String SESSION_COOKIE = "NACT_SESSION";
    public static final String PASSKEY_AUTHORIZATION_COOKIE = "NACT_PASSKEY_AUTH";
    public static final String PASSKEY_BROWSER_COOKIE = "NACT_PASSKEY_BROWSER";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int SESSION_DAYS = 7;
    private final JdbcTemplate jdbc;
    private final boolean secureCookies;

    public SessionService(
            JdbcTemplate jdbc,
            @Value("${nact.security.secure-cookies:true}") boolean secureCookies) {
        this.jdbc = jdbc;
        this.secureCookies = secureCookies;
    }

    public String create(
            long userId,
            AuthenticationMethod authenticationMethod,
            boolean userVerified,
            Long credentialRowId,
            LocalDateTime now,
            HttpServletResponse response) {
        String token = randomToken();
        jdbc.update(
                "INSERT INTO sessions(token,user_id,auth_method,auth_time,security_verified_at,webauthn_user_verified,webauthn_credential_row_id,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                AuthService.hashSessionToken(token),
                userId,
                authenticationMethod.name(),
                now,
                now,
                userVerified,
                credentialRowId,
                now.plusDays(SESSION_DAYS),
                now);
        response.addCookie(sessionCookie(token, SESSION_DAYS * 86400));
        response.setHeader("Cache-Control", "no-store");
        return token;
    }

    public void clear(HttpServletResponse response) {
        clearSessionCookie(response);
        response.addCookie(passkeyAuthorizationCookie("", 0));
        response.addCookie(passkeyBrowserCookie("", 0));
        response.setHeader("Cache-Control", "no-store");
    }

    public void clearAfterPasskeyMutation(HttpServletResponse response) {
        clearSessionCookie(response);
        response.addCookie(passkeyAuthorizationCookie("", 0));
        response.setHeader("Cache-Control", "no-store");
    }

    public void clearSessionCookie(HttpServletResponse response) {
        response.addCookie(sessionCookie("", 0));
        response.setHeader("Cache-Control", "no-store");
    }

    public void setPasskeyAuthorizationCookie(
            String value, int maxAgeSeconds, HttpServletResponse response) {
        response.addCookie(passkeyAuthorizationCookie(value, maxAgeSeconds));
        response.setHeader("Cache-Control", "no-store");
    }

    public void clearPasskeyAuthorizationCookie(HttpServletResponse response) {
        response.addCookie(passkeyAuthorizationCookie("", 0));
        response.setHeader("Cache-Control", "no-store");
    }

    public void setPasskeyBrowserCookie(
            String value, int maxAgeSeconds, HttpServletResponse response) {
        response.addCookie(passkeyBrowserCookie(value, maxAgeSeconds));
        response.setHeader("Cache-Control", "no-store");
    }

    public void clearPasskeyBrowserCookie(HttpServletResponse response) {
        response.addCookie(passkeyBrowserCookie("", 0));
        response.setHeader("Cache-Control", "no-store");
    }

    private Cookie sessionCookie(String value, int maxAge) {
        Cookie cookie = new Cookie(SESSION_COOKIE, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(secureCookies);
        cookie.setPath("/");
        cookie.setMaxAge(maxAge);
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }

    private Cookie passkeyAuthorizationCookie(String value, int maxAge) {
        Cookie cookie = new Cookie(PASSKEY_AUTHORIZATION_COOKIE, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setPath("/api/auth/passkeys");
        cookie.setMaxAge(maxAge);
        cookie.setAttribute("SameSite", "Strict");
        return cookie;
    }

    private Cookie passkeyBrowserCookie(String value, int maxAge) {
        Cookie cookie = new Cookie(PASSKEY_BROWSER_COOKIE, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setPath("/api/auth/passkeys/authorization");
        cookie.setMaxAge(maxAge);
        cookie.setAttribute("SameSite", "Strict");
        return cookie;
    }

    private static String randomToken() {
        byte[] token = new byte[32];
        RANDOM.nextBytes(token);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(token);
    }

    public enum AuthenticationMethod {
        PASSWORD,
        PASSKEY
    }
}
