package com.unacas.nact.task;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.common.RequestRateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/tasks/{taskId}/agent-messages")
public class TaskAgentMessageController {
    private final AuthService auth;
    private final TaskAgentMessageService messages;
    private final RequestRateLimiter limiter;

    @ModelAttribute
    public void privateResponse(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store, private");
    }

    public TaskAgentMessageController(AuthService auth, TaskAgentMessageService messages, RequestRateLimiter limiter) {
        this.auth = auth;
        this.messages = messages;
        this.limiter = limiter;
    }

    @GetMapping
    public Map<String, List<Map<String, Object>>> list(@PathVariable long taskId, HttpServletRequest req) {
        return Map.of("messages", messages.list(auth.require(req, Permissions.PERM_TASK_VIEW_OWN).id(), taskId));
    }

    @PostMapping
    public Map<String, Boolean> create(@PathVariable long taskId, @RequestBody Map<String, Object> body,
            HttpServletRequest req) {
        long userId = requireWrite(req);
        messages.enqueue(userId, taskId, body.get("content"));
        return Map.of("ok", true);
    }

    @DeleteMapping("/{messageId}")
    public Map<String, Boolean> cancel(@PathVariable long taskId, @PathVariable long messageId,
            HttpServletRequest req) {
        messages.cancel(requireWrite(req), taskId, messageId);
        return Map.of("ok", true);
    }

    private long requireWrite(HttpServletRequest req) {
        long userId = auth.require(req, Permissions.PERM_TASK_UPDATE_OWN).id();
        limiter.check("agent-message-user", String.valueOf(userId), 60, Duration.ofHours(1));
        limiter.check("agent-message-ip", limiter.clientAddress(req), 120, Duration.ofHours(1));
        return userId;
    }
}
