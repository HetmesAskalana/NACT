package com.unacas.nact.agent;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.packagegen.BundleService;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.realtime.SseHub;
import com.unacas.nact.task.TaskService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/agent")
public class AgentController {
    private final AgentAuth agentAuth;
    private final TaskService tasks;
    private final ObjectMapper om;
    private final PkiService pki;
    private final BundleService bundles;
    private final SseHub sse;
    private final AgentMessageChannel messages;

    @ModelAttribute
    public void privateResponse(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store, private");
    }

    public AgentController(
            AgentAuth agentAuth,
            TaskService tasks,
            ObjectMapper om,
            PkiService pki,
            BundleService bundles,
            SseHub sse,
            AgentMessageChannel messages) {
        this.agentAuth = agentAuth;
        this.tasks = tasks;
        this.om = om;
        this.pki = pki;
        this.bundles = bundles;
        this.sse = sse;
        this.messages = messages;
    }

    @GetMapping("/status")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> status(HttpServletRequest req) throws Exception {
        AgentContext ctx = agentAuth.verify(req, new byte[0]);
        Map<String, Object> task = tasks.recordAgentStatus(
                ctx.taskId(),
                lockedStatus -> agentAuth.enforceCredentialPolicyLocked(
                        req, ctx, false, "STATUS_CHECKED", lockedStatus));
        sse.publishAfterCommit(
                ctx.userId(),
                "task-status-checked",
                Map.of(
                        "task_id", ctx.taskId(),
                        "checked_at", task.get("last_status_checked_at")));
        String taskStatus = String.valueOf(task.get("status"));
        Map<String, Object> feedback = tasks.pendingAcceptanceFeedback(ctx.taskId());
        Map<String, Object> response = new LinkedHashMap<>(
                ok(ctx, TaskService.agentStatusMessage(taskStatus)));
        response.put("task_status", taskStatus);
        response.put("acceptance_rejected", feedback != null);
        if (feedback != null) {
            String reason = String.valueOf(feedback.getOrDefault("reason", "")).trim();
            response.put("acceptance_rejection_reason", reason);
            response.put(
                    "acceptance_notice",
                    reason.isEmpty()
                            ? "The user reviewed the previous completion and did not accept it. No specific reason was provided. Continue the task and run `nactcli ready` again when it is ready for another review."
                            : "The user reviewed the previous completion and did not accept it. Reason from the user: "
                                    + reason
                                    + " Address this feedback, continue the task, and run `nactcli ready` again when it is ready for another review.");
        }
        response.put("task_open", !Set.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED")
                .contains(taskStatus));
        response.put(
                "can_init", TaskService.canAcceptAgentRequest(taskStatus, "INIT"));
        response.put(
                "can_resume", TaskService.canAcceptAgentRequest(taskStatus, "RESUMED"));
        return messages.attach(req, ctx, response);
    }

    @PostMapping({
        "/init",
        "/report",
        "/need-user-action",
        "/block",
        "/ready",
        "/fail",
        "/resume"
    })
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> report(HttpServletRequest req)
            throws Exception {
        byte[] body = readBody(req);
        String uri = req.getRequestURI();
        String fixedEvent =
                switch (uri.substring(uri.lastIndexOf('/') + 1)) {
                    case "init" -> "INIT";
                    case "need-user-action" -> "NEED_USER_ACTION";
                    case "block" -> "BLOCKED";
                    case "ready" -> "READY_FOR_CONFIRMATION";
                    case "fail" -> "FAILED";
                    case "resume" -> "RESUMED";
                    default -> null;
                };

        AgentContext ctx = agentAuth.verify(req, body);
        Map<String, Object> data = parseBody(body);
        String event = fixedEvent != null ? fixedEvent : eventType(data);
        TaskService.validateAgentEventPayload(event, data);
        Map<String, Object> task = tasks.reportAgentEvent(
                ctx.taskId(),
                event,
                data,
                ctx.certId(),
                ctx.sourceIp(),
                ctx.bodyHash(),
                lockedStatus -> agentAuth.enforceCredentialPolicyLocked(
                        req, ctx, false, event, lockedStatus));
        sse.publishAfterCommit(ctx.userId(), "task-updated", task);
        return messages.attach(req, ctx, ok(ctx, event + " accepted"));
    }

    @PostMapping("/credential/rotate")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> rotate(HttpServletRequest req)
            throws Exception {
        byte[] body = readBody(req);
        AgentContext ctx = agentAuth.verify(req, body);
        agentAuth.enforceCredentialPolicy(req, ctx, true, "CREDENTIAL_ROTATE");
        PkiService.CredentialMutation mutation = pki.rotate(ctx.certId(), ctx.taskId());
        Map<String, Object> cert = mutation.credential();
        boolean converged = mutation.outcome()
                == PkiService.CredentialMutationOutcome.CONVERGED;
        tasks.event(
                ctx.taskId(),
                converged ? "CREDENTIAL_CONVERGED" : "CREDENTIAL_ROTATED",
                converged
                        ? "Task credential synchronized"
                        : "Task credentials rotated",
                converged
                        ? "The superseded credential was synchronized to the task's current credential."
                        : "",
                ((Number) cert.get("cert_id")).longValue(),
                ctx.sourceIp(),
                ctx.bodyHash());
        Map<String, String> bundle = bundles.bundle(ctx.taskId(), ctx.taskKey(), cert);
        sse.publishAfterCommit(ctx.userId(), "task-updated", tasks.detail(ctx.taskId()));
        return messages.attach(req, ctx, Map.of(
                "accepted",
                true,
                "code",
                "OK",
                "bundle",
                bundle.get("bundle"),
                "bundle_signature",
                bundle.get("signature")));
    }

    private Map<String, Object> ok(AgentContext ctx, String message) {
        return Map.of("accepted", true, "code", "OK", "message", message, "task", ctx.taskKey());
    }

    @PostMapping("/messages/ack")
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> acknowledgeMessages(HttpServletRequest req) throws Exception {
        AgentContext ctx = agentAuth.verify(req, readBody(req));
        return messages.acknowledge(req, ctx);
    }

    private Map<String, Object> parseBody(byte[] body) {
        if (body.length == 0) return Map.of();
        try {
            Map<String, Object> parsed =
                    om.readValue(body, new TypeReference<Map<String, Object>>() {});
            if (parsed == null) {
                throw new ApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_JSON",
                        "Agent request body must be a JSON object.");
            }
            return parsed;
        } catch (IOException e) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_JSON",
                    "Agent request body must be a valid JSON object.");
        }
    }

    private String eventType(Map<String, Object> data) {
        Object value = data.getOrDefault("type", "MILESTONE");
        if (!(value instanceof String text)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_TYPE",
                    "Agent event type must be a string.");
        }
        String event = text.trim().toUpperCase(Locale.ROOT);
        if (!tasks.isAllowedAgentReportEvent(event)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EVENT_TYPE",
                    "Unsupported Agent event type.");
        }
        return event;
    }

    private byte[] readBody(HttpServletRequest request) throws IOException {
        if (request.getContentLengthLong() > AgentAuth.MAX_BODY_BYTES) {
            throw new ApiException(
                    HttpStatus.PAYLOAD_TOO_LARGE,
                    "REQUEST_TOO_LARGE",
                    "Agent request body must not exceed 64 KiB.");
        }
        byte[] body = request.getInputStream().readNBytes(AgentAuth.MAX_BODY_BYTES + 1);
        if (body.length > AgentAuth.MAX_BODY_BYTES) {
            throw new ApiException(
                    HttpStatus.PAYLOAD_TOO_LARGE,
                    "REQUEST_TOO_LARGE",
                    "Agent request body must not exceed 64 KiB.");
        }
        return body;
    }
}
