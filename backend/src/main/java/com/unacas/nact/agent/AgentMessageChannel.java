package com.unacas.nact.agent;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.pki.ServerInteractionService;
import com.unacas.nact.packagegen.ClientReleaseService;
import com.unacas.nact.protocol.NactProtocolRegistry;
import com.unacas.nact.task.TaskAgentMessageService;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.jdbc.core.JdbcTemplate;

@Service
public class AgentMessageChannel {
    private final AgentAuth auth;
    private final TaskAgentMessageService messages;
    private final PkiService pki;
    private final NactProtocolRegistry protocols;
    private final ObjectMapper json;
    private final JdbcTemplate jdbc;
    private final ServerInteractionService serverIdentity;
    private final ClientReleaseService releases;

    public AgentMessageChannel(AgentAuth auth, TaskAgentMessageService messages, PkiService pki,
            NactProtocolRegistry protocols, ObjectMapper json, JdbcTemplate jdbc,
            ServerInteractionService serverIdentity, ClientReleaseService releases) {
        this.auth = auth;
        this.messages = messages;
        this.pki = pki;
        this.protocols = protocols;
        this.json = json;
        this.jdbc = jdbc;
        this.serverIdentity = serverIdentity;
        this.releases = releases;
    }

    public Map<String, Object> attach(HttpServletRequest req, AgentContext ctx,
            Map<String, Object> response) throws Exception {
        if (!protocols.agentVersion(ctx.protocolVersion()).orElseThrow().messageReceipts()) return response;
        var deliveries = messages.exchange(ctx.userId(), ctx.taskId(), req.getHeader("X-NACT-Message-Ack"),
                !req.getRequestURI().equals("/api/agent/messages/ack"));
        Map<String, Object> result = new LinkedHashMap<>(response);
        Map<String, Object> update = releases.available(req.getHeader("User-Agent"), req.getHeader("X-NACT-Platform"));
        if (update != null) result.put("client_update", update);
        String requestHash = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(auth.canonical(req, ctx.bodyHash())
                        .getBytes(StandardCharsets.UTF_8)));
        String bundleHash = response.get("bundle") instanceof String bundle
                ? Base64.getUrlEncoder().withoutPadding().encodeToString(
                        MessageDigest.getInstance("SHA-256").digest(bundle.getBytes(StandardCharsets.UTF_8))) : "";
        String payload = json.writeValueAsString(Map.of("task_id", ctx.taskKey(),
                "request_sha256", requestHash, "bundle_sha256", bundleHash,
                "issued_at", Instant.now().toString(), "messages", deliveries, "response", result));
        result.put("agent_messages", protocols.agentVersion(ctx.protocolVersion()).orElseThrow().certifiedResponses()
                ? serverIdentity.sign(payload) : pki.signAgentMessages(payload));
        return result;
    }

    public Map<String, Object> acknowledge(HttpServletRequest req, AgentContext ctx) throws Exception {
        String status = jdbc.queryForObject("SELECT status FROM tasks WHERE id=? FOR UPDATE",
                String.class, ctx.taskId());
        auth.enforceCredentialPolicyLocked(req, ctx, false, "STATUS_CHECKED", status);
        return attach(req, ctx, Map.of("accepted", true, "code", "OK"));
    }
}
