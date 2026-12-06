package com.unacas.nact.auth;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public final class BrowserOriginPolicy {
    private final String expectedOrigin;

    public BrowserOriginPolicy(@Value("${nact.public-base-url}") String publicBaseUrl) {
        this.expectedOrigin = normalizePublicBaseUrl(publicBaseUrl);
    }

    public boolean accepts(String requestOrigin) {
        return expectedOrigin.equals(requestOrigin);
    }

    public String expectedOrigin() {
        return expectedOrigin;
    }

    public static String normalizePublicBaseUrl(String value) {
        String normalized = Objects.toString(value, "").trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        try {
            URI uri = URI.create(normalized);
            String scheme = Objects.toString(uri.getScheme(), "").toLowerCase(Locale.ROOT);
            String host = Objects.toString(uri.getHost(), "").toLowerCase(Locale.ROOT);
            String unbracketedHost = host.startsWith("[") && host.endsWith("]")
                    ? host.substring(1, host.length() - 1)
                    : host;
            boolean localHttp = "http".equals(scheme)
                    && Set.of("localhost", "127.0.0.1", "::1").contains(unbracketedHost);
            boolean pathValid = uri.getRawPath() == null || uri.getRawPath().isEmpty();
            int port = uri.getPort();
            if (uri.getUserInfo() != null
                    || uri.getRawQuery() != null
                    || uri.getRawFragment() != null
                    || host.isBlank()
                    || port == 0 || port > 65535
                    || !pathValid
                    || (!("https".equals(scheme)) && !localHttp)) {
                throw new IllegalArgumentException();
            }
            boolean defaultPort = ("https".equals(scheme) && port == 443)
                    || ("http".equals(scheme) && port == 80);
            return scheme + "://" + host + (port < 0 || defaultPort ? "" : ":" + port);
        } catch (RuntimeException e) {
            throw new IllegalStateException(
                    "NACT_PUBLIC_BASE_URL must be an HTTPS origin without a path, query, or fragment; HTTP is allowed only for localhost.");
        }
    }
}
