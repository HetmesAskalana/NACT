package com.unacas.nact.auth;

import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;
    private final AuthService auth;
    private final AuditService audit;
    private final RequestRateLimiter rateLimiter;
    private final String dummyPasswordHash;

    public AuthController(
            JdbcTemplate jdbc,
            BCryptPasswordEncoder encoder,
            AuthService auth,
            AuditService audit,
            RequestRateLimiter rateLimiter) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.auth = auth;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
        this.dummyPasswordHash = encoder.encode("NACT timing equalization value");
    }

    @PostMapping("/login")
    public Map<String, Object> login(
            @RequestBody Map<String, String> body,
            HttpServletRequest req,
            HttpServletResponse res) {
        String principal = Objects.toString(body.getOrDefault("principal", body.get("username")), "").trim();
        String password = Objects.toString(body.get("password"), "");
        String preferredLocale = UserLocale.normalize(body.get("locale"));
        if (principal.isBlank() || principal.length() > 255 || !PasswordPolicy.supportedLength(password)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS", "Invalid username, email address, or password.");
        }
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("auth-login-ip", clientAddress, 50, Duration.ofMinutes(10));
        rateLimiter.check("auth-login-account", principal, 20, Duration.ofMinutes(10));
        rateLimiter.check(
                "auth-login-ip-account",
                clientAddress + "|" + principal,
                10,
                Duration.ofMinutes(10));
        Map<String, Object> user = jdbc.query(
                "SELECT * FROM users WHERE (username=? OR email=?) AND status='ACTIVE'",
                rs -> rs.next() ? AuthService.row(rs) : null,
                principal,
                principal);
        String passwordHash = user == null
                ? dummyPasswordHash
                : String.valueOf(user.get("password_hash"));
        boolean passwordMatches = encoder.matches(password, passwordHash);
        if (user == null || !passwordMatches) {
            audit.log(null, "AUTH_LOGIN", "USER", principal, false, req, "bad credentials");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS", "Invalid username, email address, or password.");
        }
        LocalDateTime now = LocalDateTime.now();
        String token = auth.createPasswordSession(
                ((Number) user.get("id")).longValue(),
                passwordHash,
                now,
                preferredLocale,
                res);
        return Map.of("ok", true, "user", auth.current(reqWithCookie(req, token)));
    }

    private HttpServletRequest reqWithCookie(HttpServletRequest req, String token) {
        return new jakarta.servlet.http.HttpServletRequestWrapper(req) {
            @Override
            public Cookie[] getCookies() {
                return new Cookie[] {new Cookie("NACT_SESSION", token)};
            }
        };
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest req, HttpServletResponse res) {
        auth.logout(req, res);
        return Map.of("ok", true);
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest req) {
        UserSession user = auth.current(req);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("authenticated", user != null);
        body.put("user", user);
        return body;
    }

}
