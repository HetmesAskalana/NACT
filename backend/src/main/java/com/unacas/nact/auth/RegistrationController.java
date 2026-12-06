package com.unacas.nact.auth;

import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.notification.NotificationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class RegistrationController {
    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;
    private final NotificationService notifications;
    private final EmailVerificationService verifications;
    private final AuditService audit;
    private final RequestRateLimiter rateLimiter;
    private final UserHandleService userHandles;
    private final AuthService auth;

    public RegistrationController(
            JdbcTemplate jdbc,
            BCryptPasswordEncoder encoder,
            NotificationService notifications,
            EmailVerificationService verifications,
            AuditService audit,
            RequestRateLimiter rateLimiter,
            UserHandleService userHandles,
            AuthService auth) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.notifications = notifications;
        this.verifications = verifications;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
        this.userHandles = userHandles;
        this.auth = auth;
    }

    @PostMapping("/register-link")
    public Map<String, Object> registerLink(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        String email = AccountValidation.email(body.get("email"));
        String locale = UserLocale.orDefault(body.get("locale"));
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("register-link-ip", clientAddress, 10, Duration.ofHours(1));
        rateLimiter.check("register-link-email", email, 5, Duration.ofHours(1));

        Integer exists =
                jdbc.queryForObject(
                    "SELECT COUNT(*) FROM users WHERE email=?", Integer.class, email
                );
        if (exists != null && exists > 0) {
            notifications.sendAccountExistsNoticeAsync(email, locale);
        } else {
            EmailVerificationService.IssuedLink issued = verifications.issue(
                    null, email, EmailVerificationService.Purpose.REGISTER, locale);
            notifications.sendRegistrationLinkAsync(
                    email, issued.url(), locale, issued.expiresMinutes());
        }
        return Map.of("ok", true, "expires_minutes", verifications.expiresMinutes());
    }

    @PostMapping("/verification/inspect")
    public Map<String, Object> inspectVerification(
            @RequestBody Map<String, Object> body,
            HttpServletRequest req,
            HttpServletResponse res) {
        res.setHeader("Cache-Control", "no-store");
        String token = token(body);
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("verification-inspect-ip", clientAddress, 60, Duration.ofMinutes(10));
        rateLimiter.check(
                "verification-inspect-token",
                verifications.rateLimitKey(token),
                20,
                Duration.ofMinutes(10));
        EmailVerificationService.Verification verification = verifications.inspect(token);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("valid", true);
        result.put("purpose", verification.purpose().name());
        result.put("email_hint", EmailVerificationService.maskEmail(verification.email()));
        result.put("expires_at", verification.expiresAt());
        return result;
    }

    @PostMapping("/register")
    @Transactional
    public Map<String, Object> register(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        String username = AccountValidation.username(body.get("username"));
        String password = Objects.toString(body.getOrDefault("password", ""));
        String token = token(body);
        String displayName = AccountValidation.displayName(body.get("display_name"), username);
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("register-ip", clientAddress, 20, Duration.ofHours(1));
        rateLimiter.check(
                "register-token",
                verifications.rateLimitKey(token),
                10,
                Duration.ofHours(1));
        PasswordPolicy.validate(password);

        EmailVerificationService.Verification verification = verifications.lockValid(
                token, EmailVerificationService.Purpose.REGISTER);
        if (verification.userId() != null) throw EmailVerificationService.invalidLink();
        LocalDateTime now = LocalDateTime.now();
        verifications.consume(verification.id(), now);
        try {
            jdbc.update(
                    "INSERT INTO users(username,email,email_verified,password_hash,self_permission_mask,status,display_name,preferred_locale,webauthn_user_handle,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    username,
                    verification.email(),
                    true,
                    encoder.encode(password),
                    0,
                    "ACTIVE",
                    displayName,
                    verification.locale(),
                    userHandles.newHandle(),
                    now,
                    now);
        } catch (DuplicateKeyException error) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "USER_EXISTS",
                    "The username or email address is already in use.");
        }
        long userId = jdbc.queryForObject(
                "SELECT id FROM users WHERE username=?", Long.class, username);
        Long userRole = jdbc.queryForObject("SELECT id FROM roles WHERE code='USER'", Long.class);
        jdbc.update(
                "INSERT IGNORE INTO user_roles(user_id,role_id,granted_by,granted_at) VALUES(?,?,?,?)",
                userId,
                userRole,
                null,
                now);
        jdbc.update(
                "INSERT INTO notification_settings(user_id,created_at,updated_at) VALUES(?,?,?)",
                userId,
                now,
                now);
        jdbc.update(
                "UPDATE email_verifications SET user_id=? WHERE id=?",
                userId,
                verification.id());
        return Map.of("ok", true, "id", userId);
    }

    @PostMapping("/password-reset-link")
    public Map<String, Object> passwordResetLink(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        String principal = Objects.toString(
                        body.getOrDefault("principal", body.getOrDefault("email", "")))
                .trim();
        String requestedLocale = UserLocale.normalize(body.get("locale"));
        if (principal.isBlank() || principal.length() > 255)
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PRINCIPAL",
                    "Enter a username or email address.");
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("password-reset-link-ip", clientAddress, 10, Duration.ofHours(1));
        rateLimiter.check(
                "password-reset-link-account", principal, 5, Duration.ofHours(1));
        Map<String, Object> user = jdbc.query(
                """
                    SELECT id,email,email_verified,preferred_locale FROM users
                    WHERE (username=? OR email=?) AND status='ACTIVE'
                """,
                rs -> rs.next() ? AuthService.row(rs) : null,
                principal,
                principal);
        if (user != null
                && Boolean.TRUE.equals(user.get("email_verified"))
                && Objects.toString(user.get("email"), "").contains("@")) {
            String mailLocale = requestedLocale == null
                    ? UserLocale.orDefault(user.get("preferred_locale"))
                    : requestedLocale;
            EmailVerificationService.IssuedLink issued = verifications.issue(
                    ((Number) user.get("id")).longValue(),
                    Objects.toString(user.get("email")),
                    EmailVerificationService.Purpose.PASSWORD_RESET,
                    mailLocale);

            notifications.sendPasswordResetLinkAsync(
                    Objects.toString(user.get("email")),
                    issued.url(),
                    mailLocale,
                    issued.expiresMinutes());
        }
        return Map.of("ok", true, "expires_minutes", verifications.expiresMinutes());
    }

    @PostMapping("/password-reset")
    @Transactional
    public Map<String, Object> passwordReset(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        String token = token(body);
        String password = Objects.toString(
                body.getOrDefault("password", body.getOrDefault("new_password", "")));
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("password-reset-ip", clientAddress, 20, Duration.ofHours(1));
        rateLimiter.check(
                "password-reset-token",
                verifications.rateLimitKey(token),
                10,
                Duration.ofHours(1));
        PasswordPolicy.validate(password);
        EmailVerificationService.Verification verification = verifications.lockValid(
                token, EmailVerificationService.Purpose.PASSWORD_RESET);
        if (verification.userId() == null) throw EmailVerificationService.invalidLink();
        Map<String, Object> user = jdbc.query(
                "SELECT id,email FROM users WHERE id=? AND email=? AND status='ACTIVE' FOR UPDATE",
                rs -> rs.next() ? AuthService.row(rs) : null,
                verification.userId(),
                verification.email());
        if (user == null) throw EmailVerificationService.invalidLink();
        LocalDateTime now = LocalDateTime.now();
        long userId = verification.userId();
        verifications.consume(verification.id(), now);
        jdbc.update(
                "UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
                encoder.encode(password),
                now,
                userId);
        verifications.invalidateOutstandingForUser(userId, now);
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                userId);
        auth.invalidateUserSessions(userId);
        audit.log(
                userId,
                "AUTH_PASSWORD_RESET",
                "USER",
                String.valueOf(userId),
                true,
                req,
                "email link verified");
        return Map.of("ok", true);
    }

    @PostMapping("/email-update")
    @Transactional
    public Map<String, Object> confirmEmailUpdate(
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        String token = token(body);
        String clientAddress = rateLimiter.clientAddress(req);
        rateLimiter.check("email-update-confirm-ip", clientAddress, 20, Duration.ofHours(1));
        rateLimiter.check(
                "email-update-confirm-token",
                verifications.rateLimitKey(token),
                10,
                Duration.ofHours(1));
        EmailVerificationService.Verification verification = verifications.lockValid(
                token, EmailVerificationService.Purpose.EMAIL_UPDATE);
        if (verification.userId() == null) throw EmailVerificationService.invalidLink();
        Map<String, Object> user = jdbc.query(
                "SELECT id,email,email_verified FROM users WHERE id=? AND status='ACTIVE' FOR UPDATE",
                rs -> rs.next() ? AuthService.row(rs) : null,
                verification.userId());
        if (user == null) throw EmailVerificationService.invalidLink();
        Integer exists = jdbc.queryForObject(
                "SELECT COUNT(*) FROM users WHERE email=? AND id<>?",
                Integer.class,
                verification.email(),
                verification.userId());
        if (exists != null && exists > 0)
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "EMAIL_EXISTS",
                    "This email address is already in use.");

        LocalDateTime now = LocalDateTime.now();
        verifications.consume(verification.id(), now);
        try {
            jdbc.update(
                    "UPDATE users SET email=?,email_verified=TRUE,updated_at=? WHERE id=?",
                    verification.email(),
                    now,
                    verification.userId());
        } catch (DuplicateKeyException error) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "EMAIL_EXISTS",
                    "This email address is already in use.");
        }
        verifications.invalidateOutstandingForUser(verification.userId(), now);
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                verification.userId());
        auth.invalidateUserSessions(verification.userId());
        if (!Boolean.TRUE.equals(user.get("email_verified"))) {
            notifications.enableEmailNotificationsAfterVerification(verification.userId());
        }
        audit.log(
                verification.userId(),
                "PROFILE_EMAIL_UPDATE",
                "USER",
                String.valueOf(verification.userId()),
                true,
                req,
                "new email link verified; sessions revoked");
        return Map.of(
                "ok", true,
                "email", verification.email(),
                "email_verified", true,
                "sessions_revoked", true);
    }

    private static String token(Map<String, Object> body) {
        return Objects.toString(body.getOrDefault("token", "")).trim();
    }

}
