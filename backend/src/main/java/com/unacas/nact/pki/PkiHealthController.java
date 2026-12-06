package com.unacas.nact.pki;

import com.unacas.nact.auth.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/pki")
public class PkiHealthController {
    private final AuthService auth;
    private final PkiService pki;
    private volatile long cacheExpiresAt;
    private volatile boolean cachedAbnormal;

    public PkiHealthController(AuthService auth, PkiService pki) {
        this.auth = auth;
        this.pki = pki;
    }

    @PostMapping("/health")
    public Map<String, Boolean> health(HttpServletRequest request) {
        auth.require(request);
        long now = System.currentTimeMillis();
        if (now >= cacheExpiresAt) refreshHealth(now);
        return Map.of("ca_abnormal", cachedAbnormal);
    }

    private synchronized void refreshHealth(long now) {
        if (now < cacheExpiresAt) return;
        try {
            Map<String, Object> status = pki.status();
            cachedAbnormal = !Boolean.TRUE.equals(status.get("can_issue"));
        } catch (RuntimeException ignored) {
            cachedAbnormal = true;
        }
        cacheExpiresAt = now + 30_000;
    }
}
