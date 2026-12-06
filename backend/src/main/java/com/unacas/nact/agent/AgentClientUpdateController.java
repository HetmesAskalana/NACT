package com.unacas.nact.agent;

import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.packagegen.ClientReleaseService;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.*;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
public class AgentClientUpdateController {
    private final AgentAuth auth;
    private final ClientReleaseService releases;
    private final RequestRateLimiter limiter;

    public AgentClientUpdateController(AgentAuth auth, ClientReleaseService releases, RequestRateLimiter limiter) {
        this.auth = auth;
        this.releases = releases;
        this.limiter = limiter;
    }

    @GetMapping("/api/agent/client-binary")
    @Transactional(rollbackFor = Exception.class)
    public ResponseEntity<Resource> download(HttpServletRequest request,
            @RequestParam String platform, @RequestParam String sha256) throws Exception {
        AgentContext context = auth.verify(request, new byte[0]);
        auth.enforceCredentialPolicy(request, context, false, "STATUS_CHECKED");
        limiter.check("agent-client-update-cert", context.certFingerprint(), 6, Duration.ofMinutes(1));
        limiter.check("agent-client-update-ip", context.sourceIp(), 30, Duration.ofMinutes(1));
        var artifact = releases.binary(platform, sha256);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_OCTET_STREAM)
                .contentLength(artifact.size()).header("X-Content-Type-Options", "nosniff")
                .body(new FileSystemResource(artifact.path()));
    }
}
