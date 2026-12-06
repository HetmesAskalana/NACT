package com.unacas.nact.task;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.realtime.SseHub;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TaskAgentMessageService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final SseHub sse;

    public TaskAgentMessageService(JdbcTemplate jdbc, SseHub sse) {
        this.jdbc = jdbc;
        this.sse = sse;
    }

    public List<Map<String, Object>> list(long userId, long taskId) {
        requireTask(userId, taskId, false);
        return jdbc.queryForList("""
                SELECT id,content,created_at,offered_at,received_at,cancelled_at
                FROM task_agent_messages WHERE task_id=? ORDER BY id DESC LIMIT 100
                """, taskId);
    }

    @Transactional
    public void enqueue(long userId, long taskId, Object value) {
        String content = validateContent(value);
        requireTask(userId, taskId, true);
        Integer pending = jdbc.queryForObject("""
                SELECT COUNT(*) FROM task_agent_messages
                WHERE task_id=? AND received_at IS NULL AND cancelled_at IS NULL
                """, Integer.class, taskId);
        if (pending != null && pending >= 20) {
            throw new ApiException(HttpStatus.CONFLICT, "MESSAGE_QUEUE_FULL",
                    "This task already has 20 pending messages.");
        }
        byte[] token = new byte[32];
        RANDOM.nextBytes(token);
        jdbc.update("""
                INSERT INTO task_agent_messages(task_id,content,receipt_token,created_at)
                VALUES(?,?,?,?)
                """, taskId, content, Base64.getUrlEncoder().withoutPadding().encodeToString(token),
                LocalDateTime.now());
        publish(userId, taskId);
    }

    @Transactional
    public void cancel(long userId, long taskId, long messageId) {
        requireTask(userId, taskId, true);
        if (jdbc.update("""
                UPDATE task_agent_messages SET cancelled_at=?,receipt_token=NULL
                WHERE id=? AND task_id=? AND offered_at IS NULL
                    AND received_at IS NULL AND cancelled_at IS NULL
                """, LocalDateTime.now(), messageId, taskId) != 1) {
            throw new ApiException(HttpStatus.CONFLICT, "MESSAGE_NOT_CANCELLABLE",
                    "Only messages not yet offered to a client can be cancelled.");
        }
        publish(userId, taskId);
    }

    public List<Map<String, Object>> exchange(long userId, long taskId, String receipt, boolean offerNext) {
        requireTask(userId, taskId, true);
        if (receipt != null && !receipt.isEmpty()) {
            int dot = receipt.indexOf('.');
            long id;
            try {
                id = Long.parseLong(receipt.substring(0, dot));
            } catch (RuntimeException error) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_MESSAGE_RECEIPT", "Invalid message receipt.");
            }
            Map<String, Object> row = jdbc.query("""
                    SELECT receipt_token,offered_at,received_at FROM task_agent_messages
                    WHERE task_id=? AND id=? FOR UPDATE
                    """, rs -> rs.next() ? AuthService.row(rs) : null, taskId, id);
            if (row != null && row.get("received_at") == null) {
                String token = Objects.toString(row.get("receipt_token"), "");
                if (row.get("offered_at") == null || token.isEmpty()
                        || !MessageDigest.isEqual(token.getBytes(StandardCharsets.US_ASCII),
                                receipt.substring(dot + 1).getBytes(StandardCharsets.US_ASCII))) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_MESSAGE_RECEIPT", "Invalid message receipt.");
                }
                jdbc.update("UPDATE task_agent_messages SET received_at=?,receipt_token=NULL WHERE id=?",
                        LocalDateTime.now(), id);
                publish(userId, taskId);
            }
        }
        if (!offerNext) return List.of();
        Map<String, Object> next = jdbc.query("""
                SELECT id,content,created_at,receipt_token FROM task_agent_messages
                WHERE task_id=? AND received_at IS NULL AND cancelled_at IS NULL
                ORDER BY id LIMIT 1 FOR UPDATE
                """, rs -> rs.next() ? AuthService.row(rs) : null, taskId);
        if (next == null) return List.of();
        long id = ((Number) next.get("id")).longValue();
        if (jdbc.update("UPDATE task_agent_messages SET offered_at=? WHERE id=? AND offered_at IS NULL",
                LocalDateTime.now(), id) == 1) publish(userId, taskId);
        return List.of(Map.of("id", String.valueOf(id), "content", next.get("content"),
                "created_at", next.get("created_at").toString(),
                "receipt", id + "." + next.get("receipt_token")));
    }

    static String validateContent(Object value) {
        if (!(value instanceof String raw)) throw invalidContent();
        String content = raw.strip();
        if (content.isEmpty() || raw.codePointCount(0, raw.length()) > 2000
                || raw.codePoints().anyMatch(cp -> (Character.isISOControl(cp) && cp != '\n' && cp != '\t' && cp != '\r')
                        || Character.getType(cp) == Character.FORMAT
                        || Character.getType(cp) == Character.SURROGATE
                        || cp == 0x2028 || cp == 0x2029)) throw invalidContent();
        return content;
    }

    private static ApiException invalidContent() {
        return new ApiException(HttpStatus.BAD_REQUEST, "INVALID_AGENT_MESSAGE",
                "Message must contain 1-2000 characters without hidden control characters.");
    }

    private void requireTask(long userId, long taskId, boolean lock) {
        String status = jdbc.query("SELECT status FROM tasks WHERE id=? AND user_id=?" + (lock ? " FOR UPDATE" : ""),
                rs -> rs.next() ? rs.getString(1) : null, taskId, userId);
        if (status == null) throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        if (lock && List.of("CONFIRMED_DONE", "CANCELLED", "EXPIRED").contains(status)) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed.");
        }
    }

    private void publish(long userId, long taskId) {
        sse.publishAfterCommit(userId, "task-messages-updated", Map.of("task_id", taskId));
    }
}
