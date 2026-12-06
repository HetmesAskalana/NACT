package com.unacas.nact.realtime;

import com.unacas.nact.common.ApiException;
import com.unacas.nact.auth.Permissions;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongFunction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@org.springframework.stereotype.Service
public class SseHub {
    private static final int MAX_CONNECTIONS_PER_USER = 5;
    private static final long CONNECTION_TIMEOUT_MILLIS = 30 * 60 * 1000L;
    private static final Set<String> TASK_EVENTS = Set.of("task-updated", "task-status-checked", "task-folders-updated", "task-messages-updated");
    private final JdbcTemplate jdbc;
    private final LongFunction<SseEmitter> emitterFactory;
    private final Map<Long, List<Connection>> userConnections = new ConcurrentHashMap<>();

    @Autowired
    public SseHub(JdbcTemplate jdbc) {
        this(jdbc, SseEmitter::new);
    }

    SseHub(JdbcTemplate jdbc, LongFunction<SseEmitter> emitterFactory) {
        this.jdbc = jdbc;
        this.emitterFactory = emitterFactory;
    }

    public SseEmitter connect(long userId, String sessionHash) {
        return connect(userId, sessionHash, TASK_EVENTS);
    }

    public SseEmitter connect(long userId, String sessionHash, Set<String> events) {
        Set<String> subscriptions = Set.copyOf(events);
        long requiredPermission = subscriptions.stream().anyMatch(TASK_EVENTS::contains)
                ? Permissions.PERM_TASK_VIEW_OWN : 0;
        if (!activeSession(userId, sessionHash, requiredPermission)) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication is required.");
        }
        SseEmitter emitter = emitterFactory.apply(CONNECTION_TIMEOUT_MILLIS);
        Connection connection = new Connection(emitter, sessionHash, subscriptions, requiredPermission);
        List<Connection> evicted = new ArrayList<>();
        while (true) {
            List<Connection> connections = userConnections.computeIfAbsent(
                    userId, ignored -> new ArrayList<>());
            synchronized (connections) {
                if (userConnections.get(userId) != connections) continue;
                while (connections.size() >= MAX_CONNECTIONS_PER_USER) {
                    evicted.add(connections.removeFirst());
                }
                connections.add(connection);
                break;
            }
        }
        emitter.onCompletion(() -> remove(userId, connection));
        emitter.onTimeout(() -> remove(userId, connection));
        emitter.onError(error -> remove(userId, connection));
        evicted.forEach(SseHub::close);
        send(userId, connection, "connected", Map.of("ok", true));
        return emitter;
    }

    public void publish(long userId, String event, Object data) {
        for (Connection connection : activeConnections(userId)) {
            if (connection.events().contains(event)) send(userId, connection, event, data);
        }
    }

    public void publishAfterCommit(long userId, String event, Object data) {
        afterCommit(() -> publish(userId, event, data));
    }

    public void disconnectUserAfterCommit(long userId) {
        afterCommit(() -> disconnectUser(userId));
    }

    public void disconnectSessionAfterCommit(String sessionHash) {
        afterCommit(() -> disconnectSession(sessionHash));
    }

    public void disconnectUser(long userId) {
        List<Connection> connections = userConnections.remove(userId);
        if (connections == null) return;
        List<Connection> snapshot;
        synchronized (connections) {
            snapshot = List.copyOf(connections);
            connections.clear();
        }
        snapshot.forEach(SseHub::close);
    }

    public void disconnectSession(String sessionHash) {
        if (sessionHash == null) return;
        for (Map.Entry<Long, List<Connection>> entry : userConnections.entrySet()) {
            List<Connection> connections = entry.getValue();
            List<Connection> removed = new ArrayList<>();
            synchronized (connections) {
                connections.removeIf(connection -> {
                    if (!sessionHash.equals(connection.sessionHash())) return false;
                    removed.add(connection);
                    return true;
                });
                if (connections.isEmpty()) {
                    userConnections.remove(entry.getKey(), connections);
                }
            }
            removed.forEach(SseHub::close);
        }
    }

    @Scheduled(fixedDelay = 25_000, initialDelay = 25_000)
    public void heartbeat() {
        for (Long userId : List.copyOf(userConnections.keySet())) {
            for (Connection connection : activeConnections(userId)) {
                send(userId, connection, "heartbeat", Map.of("time", System.currentTimeMillis()));
            }
        }
    }

    @EventListener(ContextClosedEvent.class)
    public void shutdown(ContextClosedEvent event) {
        for (Long userId : List.copyOf(userConnections.keySet())) disconnectUser(userId);
    }

    private List<Connection> activeConnections(long userId) {
        List<Connection> connections = userConnections.get(userId);
        if (connections == null) return List.of();
        List<Connection> active = new ArrayList<>();
        List<Connection> expired = new ArrayList<>();
        synchronized (connections) {
            for (Connection connection : connections) {
                if (activeSession(userId, connection.sessionHash(), connection.requiredPermission())) {
                    active.add(connection);
                } else {
                    expired.add(connection);
                }
            }
            connections.removeAll(expired);
            if (connections.isEmpty()) userConnections.remove(userId, connections);
        }
        expired.forEach(SseHub::close);
        return active;
    }

    private boolean activeSession(long userId, String sessionHash, long requiredPermission) {
        if (sessionHash == null || !sessionHash.matches("[a-f0-9]{64}")) return false;
        try {
            Integer count = jdbc.queryForObject(
                    """
                    SELECT COUNT(*) FROM sessions s JOIN users u ON u.id=s.user_id
                    WHERE s.token=? AND s.user_id=? AND s.expires_at>? AND u.status='ACTIVE'
                        AND (?=0 OR u.self_permission_mask=-1 OR
                            ((u.self_permission_mask | COALESCE((SELECT BIT_OR(r.permission_mask)
                                FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                                WHERE ur.user_id=u.id AND r.enabled=TRUE),0)) & ?)=?)
                    """,
                    Integer.class,
                    sessionHash,
                    userId,
                    LocalDateTime.now(), requiredPermission, requiredPermission, requiredPermission);
            return count != null && count == 1;
        } catch (RuntimeException error) {
            return false;
        }
    }

    private void send(long userId, Connection connection, String event, Object data) {
        try {
            connection.emitter().send(SseEmitter.event().name(event).data(data));
        } catch (Exception error) {
            remove(userId, connection);
            try {
                connection.emitter().completeWithError(error);
            } catch (Exception ignored) {
                close(connection);
            }
        }
    }

    private void afterCommit(Runnable action) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            action.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                action.run();
            }
        });
    }

    private void remove(long userId, Connection connection) {
        List<Connection> connections = userConnections.get(userId);
        if (connections == null) return;
        synchronized (connections) {
            connections.remove(connection);
            if (connections.isEmpty()) userConnections.remove(userId, connections);
        }
    }

    private static void close(Connection connection) {
        try {
            connection.emitter().complete();
        } catch (Exception ignored) {
        }
    }

    private record Connection(SseEmitter emitter, String sessionHash, Set<String> events, long requiredPermission) {}
}
