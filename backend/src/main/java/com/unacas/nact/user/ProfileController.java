package com.unacas.nact.user;

import com.unacas.nact.auth.AccountValidation;
import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.EmailVerificationService;
import com.unacas.nact.auth.PasswordPolicy;
import com.unacas.nact.auth.UserLocale;
import com.unacas.nact.auth.UserSession;
import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.notification.NotificationService;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/profile")
public class ProfileController {
    private final JdbcTemplate jdbc;
    private final AuthService auth;
    private final BCryptPasswordEncoder encoder;
    private final NotificationService notifications;
    private final EmailVerificationService verifications;
    private final AuditService audit;
    private final RequestRateLimiter rateLimiter;

    public ProfileController(
            JdbcTemplate jdbc,
            AuthService auth,
            BCryptPasswordEncoder encoder,
            NotificationService notifications,
            EmailVerificationService verifications,
            AuditService audit,
            RequestRateLimiter rateLimiter) {
        this.jdbc = jdbc;
        this.auth = auth;
        this.encoder = encoder;
        this.notifications = notifications;
        this.verifications = verifications;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
    }

    @GetMapping
    public Map<String, Object> profile(HttpServletRequest req) {
        UserSession user = auth.require(req);
        Map<String, Object> profile =
                jdbc.query("""
        SELECT id,username,email,email_verified,display_name,preferred_locale,status,created_at,updated_at,last_login_at
        FROM users WHERE id=?
        """, rs -> rs.next() ? AuthService.row(rs) : null, user.id());
        if (profile == null)
            throw new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found.");
        return profile;
    }

    @PutMapping("/locale")
    public Map<String, Object> updateLocale(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req);
        String locale = UserLocale.normalize(body.get("locale"));
        if (locale == null) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_LOCALE",
                    "The locale must be one of zh, en, or ja.");
        }
        jdbc.update(
                "UPDATE users SET preferred_locale=?,updated_at=? WHERE id=?",
                locale,
                LocalDateTime.now(),
                user.id());
        return Map.of("ok", true, "preferred_locale", locale);
    }

    @PutMapping("/basic")
    public Map<String, Object> updateBasic(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req);
        String displayName = AccountValidation.displayName(body.get("display_name"), user.username());
        jdbc.update(
                "UPDATE users SET display_name=?,updated_at=? WHERE id=?",
                displayName,
                LocalDateTime.now(),
                user.id());
        return profile(req);
    }

    @PutMapping("/password")
    @Transactional
    public Map<String, Object> updatePassword(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        UserSession user = auth.require(req);
        String current = Objects.toString(body.getOrDefault("current_password", ""));
        String next = Objects.toString(body.getOrDefault("new_password", ""));
        rateLimiter.check(
                "profile-password-user", String.valueOf(user.id()), 10, Duration.ofHours(1));
        PasswordPolicy.validate(next);
        requireCurrentPassword(user.id(), current);
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                "UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
                encoder.encode(next),
                now,
                user.id());
        verifications.invalidateOutstandingForUser(user.id(), now);
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                user.id());
        String currentToken = AuthService.cookie(req, "NACT_SESSION");
        if (currentToken == null) {
            jdbc.update("DELETE FROM sessions WHERE user_id=?", user.id());
        } else {
            jdbc.update(
                    "DELETE FROM sessions WHERE user_id=? AND token<>?",
                    user.id(),
                    AuthService.hashSessionToken(currentToken));
        }
        return Map.of("ok", true);
    }

    @PostMapping("/email-link")
    @Transactional
    public Map<String, Object> sendEmailLink(
            @RequestBody Map<String, Object> body, HttpServletRequest req) throws Exception {
        UserSession user = auth.require(req);
        String email = AccountValidation.email(body.get("email"));
        String currentPassword =
                Objects.toString(body.getOrDefault("current_password", ""));
        String requestedLocale = UserLocale.normalize(body.get("locale"));
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check(
                "profile-email-link-ip", clientAddress, 20, Duration.ofHours(1));
        rateLimiter.check(
                "profile-email-link-user", String.valueOf(user.id()), 5, Duration.ofHours(1));
        rateLimiter.check("profile-email-link-email", email, 5, Duration.ofHours(1));
        requireCurrentPassword(user.id(), currentPassword);
        if (email.equalsIgnoreCase(Objects.toString(user.email(), "").trim())) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "EMAIL_UNCHANGED",
                    "The new email address must be different from the current email address.");
        }
        Integer exists = jdbc.queryForObject(
                "SELECT COUNT(*) FROM users WHERE email=? AND id<>?",
                Integer.class,
                email,
                user.id());
        if (exists != null && exists > 0)
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "This email address is already in use.");
        String mailLocale = requestedLocale == null ? user.preferredLocale() : requestedLocale;
        EmailVerificationService.IssuedLink issued = verifications.issue(
                user.id(),
                email,
                EmailVerificationService.Purpose.EMAIL_UPDATE,
                mailLocale);
        notifications.sendEmailUpdateLinkAsync(
                email, issued.url(), mailLocale, issued.expiresMinutes());
        audit.log(
                user.id(),
                "PROFILE_EMAIL_UPDATE_REQUEST",
                "USER",
                String.valueOf(user.id()),
                true,
                req,
                "current password verified; link queued");
        return Map.of("ok", true, "expires_minutes", issued.expiresMinutes());
    }

    private void requireCurrentPassword(long userId, String currentPassword) {
        if (!PasswordPolicy.supportedLength(currentPassword))
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "BAD_CURRENT_PASSWORD",
                    "The current password is incorrect.");
        String hash = jdbc.query(
                "SELECT password_hash FROM users WHERE id=? AND status='ACTIVE' FOR UPDATE",
                rs -> rs.next() ? rs.getString(1) : null,
                userId);
        if (hash == null || !encoder.matches(currentPassword, hash))
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "BAD_CURRENT_PASSWORD",
                    "The current password is incorrect.");
    }

}
