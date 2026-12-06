package com.unacas.nact.pki;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.Permissions;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ServerInteractionController {
    private final AuthService auth;
    private final ServerInteractionService identity;

    public ServerInteractionController(AuthService auth, ServerInteractionService identity) {
        this.auth = auth;
        this.identity = identity;
    }

    @GetMapping("/api/admin/pki/server-interaction")
    public Map<String, Object> status(HttpServletRequest request) {
        auth.require(request, Permissions.PERM_CA_CONFIG_VIEW);
        return identity.status();
    }
}
