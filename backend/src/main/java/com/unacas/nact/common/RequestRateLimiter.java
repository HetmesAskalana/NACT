package com.unacas.nact.common;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Limits requests within fixed time windows for each scope and key.
 */
@org.springframework.stereotype.Service
public class RequestRateLimiter {
    private static final int MAX_SCOPES = 128;
    private static final int EXACT_BUCKETS_PER_SCOPE = 1_024;
    private static final int OVERFLOW_BUCKETS_PER_SCOPE = 1_024;
    private final Map<ScopeKey, ScopeBuckets> scopes = new HashMap<>();
    private final int exactCapacity;
    private final int overflowCapacity;
    private final LongSupplier clockMillis;
    private final byte[] hashSalt = new byte[32];

    /**
     * Creates a rate limiter with the default bucket capacities and a monotonic clock.
     */
    public RequestRateLimiter() {
        this(EXACT_BUCKETS_PER_SCOPE, OVERFLOW_BUCKETS_PER_SCOPE,
            () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()));
    }

    RequestRateLimiter(int exactCapacity, int overflowCapacity, LongSupplier clockMillis) {
        if (exactCapacity < 1 || overflowCapacity < 1) {
            throw new IllegalArgumentException("Invalid rate limiter capacity.");
        }
        this.exactCapacity = exactCapacity;
        this.overflowCapacity = overflowCapacity;
        this.clockMillis = clockMillis;
        new SecureRandom().nextBytes(hashSalt);
    }

    /**
     * Checks and records a request after trimming and lowercasing its key.
     *
     * @param scope name of the rate limit policy
     * @param key request key, or {@code null} for an empty key
     * @param limit maximum number of requests permitted in each window
     * @param window duration of each fixed window
     * @throws ApiException if the request exceeds the configured limit
     */
    public void check(String scope, String key, int limit, Duration window) {
        check(scope, normalize(key), limit, window, false);
    }

    private void check(
        String scope, String key, int limit, Duration window, boolean opaque) {
        long windowMillis = window.toMillis();
        if (limit < 1 || windowMillis < 1 || scope == null
            || !scope.matches("[a-z0-9-]{1,80}")) {
            throw new IllegalArgumentException("Invalid rate limit configuration.");
        }
        String scopedKey = key.length() <= 512 ? key : key.substring(0, 512);
        String digest = hash(scope + ":" + (opaque ? "o:" : "n:") + scopedKey);
        scopeBuckets(new ScopeKey(scope, opaque), limit, windowMillis)
            .check(digest, clockMillis.getAsLong());
    }

    /**
     * Checks and records a request without trimming or changing the case of its key.
     *
     * @param scope name of the rate limit policy
     * @param key request key, or {@code null} for an empty key
     * @param limit maximum number of requests permitted in each window
     * @param window duration of each fixed window
     * @throws ApiException if the request exceeds the configured limit
     */
    public void checkOpaque(String scope, String key, int limit, Duration window) {
        check(scope, key == null ? "" : key, limit, window, true);
    }

    private synchronized ScopeBuckets scopeBuckets(ScopeKey scope, int limit, long windowMillis) {
        ScopeBuckets existing = scopes.get(scope);
        if (existing != null) {
            if (existing.limit != limit || existing.windowMillis != windowMillis) {
                throw new IllegalArgumentException("A rate limit scope must use one fixed policy.");
            }
            return existing;
        }
        if (scopes.size() >= MAX_SCOPES) {
            throw new IllegalStateException("Too many configured rate limit scopes.");
        }
        ScopeBuckets created = new ScopeBuckets(limit, windowMillis);
        scopes.put(scope, created);
        return created;
    }

    /**
     * Returns the client address from the header or servlet request.
     *
     * @param request HTTP request to inspect
     * @return client address, or {@code "unknown"} when unavailable
     */
    public String clientAddress(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Real-IP");
        if (forwarded != null) {
            String value = forwarded.trim();
            if (!value.isBlank()
                && value.length() <= 64
                && value.chars().noneMatch(Character::isISOControl)) {
                return value;
            }
        }
        String remote = request.getRemoteAddr();
        return remote == null || remote.isBlank() ? "unknown" : remote;
    }

    /**
     * Clears request counters in scopes whose current windows have expired.
     */
    @Scheduled(fixedDelay = 600_000, initialDelay = 600_000)
    public synchronized void cleanup() {
        long now = clockMillis.getAsLong();
        scopes.values().forEach(scope -> scope.expire(now));
    }

    private static ApiException limited() {
        return new ApiException(
            HttpStatus.TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "Too many requests. Try again later.");
    }

    private static String normalize(String value) {
        String normalized = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        return normalized.length() <= 512 ? normalized : normalized.substring(0, 512);
    }

    private String hash(String value) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(hashSalt);
            byte[] digest = sha256.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 is unavailable.", e);
        }
    }

    private record ScopeKey(String name, boolean opaque) {}

    private final class ScopeBuckets {
        private final int limit;
        private final long windowMillis;
        private final Map<String, Integer> exact = new HashMap<>();
        private final int[] overflow = new int[overflowCapacity];
        private long startedAtMillis;
        private boolean started;

        private ScopeBuckets(int limit, long windowMillis) {
            this.limit = limit;
            this.windowMillis = windowMillis;
        }

        private synchronized void check(String digest, long now) {
            expire(now);
            if (!started) {
                startedAtMillis = now;
                started = true;
            }
            Integer count = exact.get(digest);
            if (count != null || exact.size() < exactCapacity) {
                int used = count == null ? 0 : count;
                if (used >= limit) {
                    throw limited();
                }
                exact.put(digest, used + 1);
                return;
            }
            int index = (int) (Long.parseLong(digest.substring(0, 8), 16) % overflow.length);
            if (overflow[index] >= limit) {
                throw limited();
            }
            overflow[index]++;
        }

        private synchronized void expire(long now) {
            if (started && now - startedAtMillis >= windowMillis) {
                exact.clear();
                Arrays.fill(overflow, 0);
                started = false;
            }
        }
    }
}
