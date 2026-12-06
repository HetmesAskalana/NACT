package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EmailVerificationService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int TOKEN_BYTES = 32;
    private final JdbcTemplate jdbc;
    private final String publicBaseUrl;
    private final int expiresMinutes;

    public EmailVerificationService(
            JdbcTemplate jdbc,
            @Value("${nact.public-base-url:http://127.0.0.1:1471}") String publicBaseUrl,
            @Value("${nact.verification.link-expires-minutes:60}") int expiresMinutes) {
        this.jdbc = jdbc;
        this.publicBaseUrl = trimSlash(publicBaseUrl);
        this.expiresMinutes = Math.max(1, Math.min(expiresMinutes, 1440));
    }

    @Transactional
    public IssuedLink issue(Long userId, String email, Purpose purpose, String locale) {
        LocalDateTime now = LocalDateTime.now();
        if (userId == null) {
            jdbc.update(
                    "UPDATE email_verifications SET consumed=TRUE,consumed_at=? WHERE user_id IS NULL AND email=? AND purpose=? AND consumed=FALSE",
                    now,
                    email,
                    purpose.name());
        } else {
            jdbc.queryForList("SELECT id FROM users WHERE id=? FOR UPDATE", userId);
            jdbc.update(
                    "UPDATE email_verifications SET consumed=TRUE,consumed_at=? WHERE user_id=? AND purpose=? AND consumed=FALSE",
                    now,
                    userId,
                    purpose.name());
        }
        String token = newToken();
        jdbc.update(
                "INSERT INTO email_verifications(user_id,email,token_hash,purpose,requested_locale,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                userId,
                email,
                hashToken(token),
                purpose.name(),
                UserLocale.orDefault(locale),
                now.plusMinutes(expiresMinutes),
                now);
        return new IssuedLink(verificationLink(token), expiresMinutes);
    }

    public Verification inspect(String token) {
        return findValid(token, null, false);
    }

    public Verification lockValid(String token, Purpose expectedPurpose) {
        Verification snapshot = findValid(token, expectedPurpose, false);
        if (snapshot.userId() != null) {
            jdbc.queryForList("SELECT id FROM users WHERE id=? FOR UPDATE", snapshot.userId());
        }
        return findValid(token, expectedPurpose, true);
    }

    public void consume(long id, LocalDateTime now) {
        int consumed = jdbc.update(
                "UPDATE email_verifications SET consumed=TRUE,consumed_at=? WHERE id=? AND consumed=FALSE AND expires_at>?",
                now,
                id,
                now);
        if (consumed != 1) throw invalidLink();
    }

    public void invalidateOutstandingForUser(long userId, LocalDateTime now) {
        jdbc.update(
                "UPDATE email_verifications SET consumed=TRUE,consumed_at=? WHERE user_id=? AND consumed=FALSE",
                now,
                userId);
    }

    public String rateLimitKey(String token) {
        if (!validToken(token)) return "invalid";
        return hashToken(token).substring(0, 20);
    }

    public int expiresMinutes() {
        return expiresMinutes;
    }

    public static ApiException invalidLink() {
        return new ApiException(
                HttpStatus.BAD_REQUEST,
                "INVALID_VERIFICATION_LINK",
                "The verification link is invalid, expired, or already used.");
    }

    private Verification findValid(String token, Purpose expectedPurpose, boolean forUpdate) {
        if (!validToken(token)) throw invalidLink();
        String sql = """
        SELECT id,user_id,email,purpose,requested_locale,expires_at
        FROM email_verifications
        WHERE token_hash=? AND consumed=FALSE AND expires_at>?
        LIMIT 1
        """ + (forUpdate ? " FOR UPDATE" : "");
        Verification verification = jdbc.query(
                sql,
                rs -> rs.next()
                        ? new Verification(
                                rs.getLong("id"),
                                rs.getObject("user_id", Long.class),
                                rs.getString("email"),
                                Purpose.valueOf(rs.getString("purpose")),
                                UserLocale.orDefault(rs.getString("requested_locale")),
                                rs.getTimestamp("expires_at").toLocalDateTime())
                        : null,
                hashToken(token), LocalDateTime.now());
        if (verification == null
                || (expectedPurpose != null && verification.purpose() != expectedPurpose)) {
            throw invalidLink();
        }
        return verification;
    }

    String verificationLink(String token) {
        return publicBaseUrl + "/account/verify#token=" + token;
    }

    static String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String hashToken(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(Objects.toString(token, "").getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable.", error);
        }
    }

    static boolean validToken(String token) {
        return token != null && token.matches("[A-Za-z0-9_-]{43}");
    }

    public static String maskEmail(String email) {
        String value = Objects.toString(email, "").trim();
        int at = value.indexOf('@');
        if (at <= 0) return "***";
        String local = value.substring(0, at);
        String visible = local.substring(0, Math.min(2, local.length()));
        return visible + "***" + value.substring(at);
    }

    private static String trimSlash(String value) {
        String result = Objects.toString(value, "").trim();
        while (result.endsWith("/")) result = result.substring(0, result.length() - 1);
        return result;
    }

    public enum Purpose {
        REGISTER,
        PASSWORD_RESET,
        EMAIL_UPDATE
    }

    public record IssuedLink(String url, int expiresMinutes) {}

    public record Verification(
            long id,
            Long userId,
            String email,
            Purpose purpose,
            String locale,
            LocalDateTime expiresAt) {}
}
