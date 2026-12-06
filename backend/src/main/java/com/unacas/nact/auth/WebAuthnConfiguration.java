package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

@Component
public final class WebAuthnConfiguration {
    private final boolean enabled;
    private final String rpId;
    private final String rpName;
    private final String origin;
    private final String publicBaseUrl;
    private final int challengeExpiresMinutes;
    private final int emailLinkExpiresMinutes;
    private final int restrictedAuthorizationExpiresMinutes;
    private final int recentAuthenticationMinutes;
    private final int maxCredentials;
    private final int maxPendingCeremonies;

    public WebAuthnConfiguration(
            @Value("${nact.webauthn.enabled:false}") boolean enabled,
            @Value("${nact.webauthn.rp-id:}") String rpId,
            @Value("${nact.webauthn.rp-name:NACT}") String rpName,
            @Value("${nact.webauthn.origin:}") String origin,
            @Value("${nact.public-base-url:}") String publicBaseUrl,
            @Value("${nact.webauthn.challenge-expires-minutes:5}") int challengeExpiresMinutes,
            @Value("${nact.webauthn.email-link-expires-minutes:10}") int emailLinkExpiresMinutes,
            @Value("${nact.webauthn.restricted-authorization-expires-minutes:10}")
                    int restrictedAuthorizationExpiresMinutes,
            @Value("${nact.webauthn.recent-authentication-minutes:10}")
                    int recentAuthenticationMinutes,
            @Value("${nact.webauthn.max-credentials:10}") int maxCredentials,
            @Value("${nact.webauthn.max-pending-ceremonies:4}") int maxPendingCeremonies) {
        this.enabled = enabled;
        this.rpId = Objects.toString(rpId, "").trim().toLowerCase(Locale.ROOT);
        this.rpName = Objects.toString(rpName, "").trim();
        this.origin = enabled ? BrowserOriginPolicy.normalizePublicBaseUrl(origin) : Objects.toString(origin, "").trim();
        this.publicBaseUrl = enabled ? BrowserOriginPolicy.normalizePublicBaseUrl(publicBaseUrl) : Objects.toString(publicBaseUrl, "").trim();
        this.challengeExpiresMinutes = challengeExpiresMinutes;
        this.emailLinkExpiresMinutes = emailLinkExpiresMinutes;
        this.restrictedAuthorizationExpiresMinutes = restrictedAuthorizationExpiresMinutes;
        this.recentAuthenticationMinutes = recentAuthenticationMinutes;
        this.maxCredentials = maxCredentials;
        this.maxPendingCeremonies = maxPendingCeremonies;
    }

    @PostConstruct
    void validate() {
        if (!enabled) return;
        if (!validRpId(rpId)) {
            throw new IllegalStateException("nact.webauthn.rp-id must be a narrow DNS RP ID.");
        }
        if (rpName.isBlank() || rpName.length() > 64) {
            throw new IllegalStateException("nact.webauthn.rp-name must contain 1-64 characters.");
        }
        validateExactOrigin(origin, "nact.webauthn.origin");
        validateExactOrigin(publicBaseUrl, "nact.public-base-url");
        if (!origin.equals(publicBaseUrl)) {
            throw new IllegalStateException(
                    "nact.webauthn.origin must exactly match nact.public-base-url.");
        }
        requireRange(challengeExpiresMinutes, 1, 15, "WebAuthn challenge expiry");
        requireRange(emailLinkExpiresMinutes, 1, 60, "WebAuthn email-link expiry");
        requireRange(
                restrictedAuthorizationExpiresMinutes,
                1,
                30,
                "WebAuthn restricted authorization expiry");
        requireRange(recentAuthenticationMinutes, 1, 60, "Recent authentication");
        requireRange(maxCredentials, 1, 10, "WebAuthn credential limit");
        requireRange(maxPendingCeremonies, 1, 10, "WebAuthn pending ceremony limit");
    }

    public void requireEnabled() {
        if (!enabled) {
            throw new ApiException(
                    HttpStatus.NOT_FOUND,
                    "PASSKEY_DISABLED",
                    "Passkey authentication is not enabled.");
        }
    }

    public void requireExactOrigin(HttpServletRequest request) {
        requireEnabled();
        if (!origin.equals(request.getHeader("Origin"))) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "INVALID_ORIGIN",
                    "The request origin is not allowed.");
        }
    }

    public boolean enabled() {
        return enabled;
    }

    public String rpId() {
        return rpId;
    }

    public String rpName() {
        return rpName;
    }

    public String origin() {
        return origin;
    }

    public Set<String> origins() {
        return Set.of(origin);
    }

    public int challengeExpiresMinutes() {
        return challengeExpiresMinutes;
    }

    public int emailLinkExpiresMinutes() {
        return emailLinkExpiresMinutes;
    }

    public int restrictedAuthorizationExpiresMinutes() {
        return restrictedAuthorizationExpiresMinutes;
    }

    public int recentAuthenticationMinutes() {
        return recentAuthenticationMinutes;
    }

    public int maxCredentials() {
        return maxCredentials;
    }

    public int maxPendingCeremonies() {
        return maxPendingCeremonies;
    }

    private static void requireRange(int value, int min, int max, String name) {
        if (value < min || value > max) {
            throw new IllegalStateException(
                    name + " must be between " + min + " and " + max + ".");
        }
    }

    private static boolean validRpId(String value) {
        if (value.isBlank()
                || value.length() > 253
                || value.startsWith(".")
                || value.endsWith(".")
                || value.contains("*")
                || value.matches("[0-9]+(?:\\.[0-9]+){3}")) {
            return false;
        }
        for (String label : value.split("\\.")) {
            if (label.isBlank()
                    || label.length() > 63
                    || label.startsWith("-")
                    || label.endsWith("-")
                    || !label.matches("[a-z0-9-]+")) {
                return false;
            }
        }
        return true;
    }

    private void validateExactOrigin(String value, String property) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException error) {
            throw new IllegalStateException(property + " must be one exact HTTPS origin.", error);
        }
        String host = Objects.toString(uri.getHost(), "").toLowerCase(Locale.ROOT);
        if (!"https".equals(uri.getScheme())
                || !rpId.equals(host)
                || uri.getUserInfo() != null
                || (uri.getPath() != null && !uri.getPath().isEmpty())
                || uri.getQuery() != null
                || uri.getFragment() != null) {
            throw new IllegalStateException(
                    property + " must be one exact HTTPS origin whose host equals the RP ID.");
        }
        String canonical = "https://" + host + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
        if (!canonical.equals(value)) {
            throw new IllegalStateException(property + " must use canonical exact form: " + canonical);
        }
    }

}
