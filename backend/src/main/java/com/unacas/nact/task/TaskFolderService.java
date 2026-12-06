package com.unacas.nact.task;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.realtime.SseHub;
import java.sql.Statement;
import java.text.Normalizer;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TaskFolderService {
    public static final int MAX_FOLDERS = 50;
    public static final int MAX_NAME_LENGTH = 80;
    public static final int MAX_TASKS_PER_FOLDER = 1000;
    private final JdbcTemplate jdbc;
    private final SseHub sse;

    public TaskFolderService(JdbcTemplate jdbc, SseHub sse) {
        this.jdbc = jdbc;
        this.sse = sse;
    }

    public record Folder(long id, String name, @JsonProperty("task_ids") List<Long> taskIds) {
        public Folder {
            taskIds = List.copyOf(taskIds);
        }
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Folder> list(long userId) {
        return readFolders(userId, null);
    }

    @Transactional
    public Folder create(long userId, Object rawName) {
        String name = normalizeName(rawName);
        lockUser(userId);
        if (jdbc.queryForList("SELECT id FROM task_folders WHERE user_id=? FOR UPDATE", Long.class, userId)
                .size() >= MAX_FOLDERS) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_FOLDER_LIMIT",
                    "The maximum number of task folders has been reached.");
        }
        GeneratedKeyHolder key = new GeneratedKeyHolder();
        LocalDateTime now = LocalDateTime.now();
        try {
            jdbc.update(connection -> {
                var statement = connection.prepareStatement(
                        "INSERT INTO task_folders(user_id,name,name_key,created_at,updated_at) VALUES(?,?,?,?,?)",
                        Statement.RETURN_GENERATED_KEYS);
                statement.setLong(1, userId);
                statement.setString(2, name);
                statement.setString(3, nameKey(name));
                statement.setObject(4, now);
                statement.setObject(5, now);
                return statement;
            }, key);
        } catch (DuplicateKeyException error) {
            throw duplicateName();
        }
        Folder folder = new Folder(key.getKey().longValue(), name, List.of());
        changed(userId);
        return folder;
    }

    @Transactional
    public Folder rename(long userId, long folderId, Object rawName) {
        String name = normalizeName(rawName);
        lockUser(userId);
        String previousName = lockFolder(userId, folderId);
        if (!name.equals(previousName)) {
            try {
                jdbc.update("UPDATE task_folders SET name=?,name_key=?,updated_at=? WHERE id=? AND user_id=?",
                        name, nameKey(name), LocalDateTime.now(), folderId, userId);
            } catch (DuplicateKeyException error) {
                throw duplicateName();
            }
            changed(userId);
        }
        return readFolder(userId, folderId);
    }

    @Transactional
    public void delete(long userId, long folderId) {
        lockUser(userId);
        lockFolder(userId, folderId);
        jdbc.update("DELETE FROM task_folders WHERE id=? AND user_id=?", folderId, userId);
        changed(userId);
    }

    @Transactional
    public Folder addTask(long userId, long folderId, long taskId) {
        lockUser(userId);
        lockFolder(userId, folderId);
        lockTask(userId, taskId);
        if (!containsTask(folderId, taskId)) {
            requireCapacity(folderId);
            jdbc.update("INSERT INTO task_folder_tasks(folder_id,task_id) VALUES(?,?)", folderId, taskId);
            changed(userId);
        }
        return readFolder(userId, folderId);
    }

    @Transactional
    public Folder removeTask(long userId, long folderId, long taskId) {
        lockUser(userId);
        lockFolder(userId, folderId);
        lockTask(userId, taskId);
        if (jdbc.update("DELETE FROM task_folder_tasks WHERE folder_id=? AND task_id=?", folderId, taskId) > 0) {
            changed(userId);
        }
        return readFolder(userId, folderId);
    }

    @Transactional
    public List<Folder> replaceTaskFolders(long userId, long taskId, Object rawFolderIds) {
        Set<Long> selected = normalizeFolderIds(rawFolderIds);
        lockUser(userId);
        for (long folderId : selected) lockFolder(userId, folderId);
        lockTask(userId, taskId);
        Set<Long> previous = new TreeSet<>(jdbc.queryForList(
                "SELECT m.folder_id FROM task_folder_tasks m JOIN task_folders f ON f.id=m.folder_id "
                        + "WHERE m.task_id=? AND f.user_id=? ORDER BY m.folder_id FOR UPDATE",
                Long.class, taskId, userId));
        for (long folderId : selected) {
            if (!previous.contains(folderId)) requireCapacity(folderId);
        }
        if (!previous.equals(selected)) {
            for (long folderId : previous) {
                if (!selected.contains(folderId)) {
                    jdbc.update("DELETE FROM task_folder_tasks WHERE folder_id=? AND task_id=?", folderId, taskId);
                }
            }
            for (long folderId : selected) {
                if (!previous.contains(folderId)) {
                    jdbc.update("INSERT INTO task_folder_tasks(folder_id,task_id) VALUES(?,?)", folderId, taskId);
                }
            }
            changed(userId);
        }
        return readFolders(userId, null);
    }

    private void lockUser(long userId) {
        Long id = jdbc.query("SELECT id FROM users WHERE id=? AND status='ACTIVE' FOR UPDATE",
                result -> result.next() ? result.getLong(1) : null, userId);
        if (id == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication is required.");
        }
    }

    private String lockFolder(long userId, long folderId) {
        String name = jdbc.query("SELECT name FROM task_folders WHERE id=? AND user_id=? FOR UPDATE",
                result -> result.next() ? result.getString(1) : null, folderId, userId);
        if (name == null) throw folderNotFound();
        return name;
    }

    private void lockTask(long userId, long taskId) {
        Long id = jdbc.query("SELECT id FROM tasks WHERE id=? AND user_id=? FOR UPDATE",
                result -> result.next() ? result.getLong(1) : null, taskId, userId);
        if (id == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "The task was not found.");
        }
    }

    private boolean containsTask(long folderId, long taskId) {
        return !jdbc.queryForList("SELECT task_id FROM task_folder_tasks WHERE folder_id=? AND task_id=? FOR UPDATE",
                Long.class, folderId, taskId).isEmpty();
    }

    private void requireCapacity(long folderId) {
        if (jdbc.queryForList("SELECT task_id FROM task_folder_tasks WHERE folder_id=? FOR UPDATE",
                Long.class, folderId).size() >= MAX_TASKS_PER_FOLDER) {
            throw new ApiException(HttpStatus.CONFLICT, "TASK_FOLDER_TASK_LIMIT",
                    "The maximum number of tasks in a folder has been reached.");
        }
    }

    private Folder readFolder(long userId, long folderId) {
        List<Folder> result = readFolders(userId, folderId);
        if (result.isEmpty()) throw folderNotFound();
        return result.getFirst();
    }

    private List<Folder> readFolders(long userId, Long folderId) {
        Map<Long, String> names = new LinkedHashMap<>();
        Map<Long, List<Long>> members = new LinkedHashMap<>();
        String sql = "SELECT f.id,f.name,t.id AS task_id FROM task_folders f "
                + "LEFT JOIN task_folder_tasks m ON m.folder_id=f.id "
                + "LEFT JOIN tasks t ON t.id=m.task_id AND t.user_id=f.user_id "
                + "WHERE f.user_id=?" + (folderId == null ? "" : " AND f.id=?")
                + " ORDER BY f.id,t.id";
        Object[] arguments = folderId == null ? new Object[] {userId} : new Object[] {userId, folderId};
        jdbc.query(sql, result -> {
            long id = result.getLong("id");
            names.putIfAbsent(id, result.getString("name"));
            List<Long> tasks = members.computeIfAbsent(id, ignored -> new ArrayList<>());
            long taskId = result.getLong("task_id");
            if (!result.wasNull()) tasks.add(taskId);
        }, arguments);
        return names.entrySet().stream()
                .map(entry -> new Folder(entry.getKey(), entry.getValue(), members.get(entry.getKey())))
                .toList();
    }

    private void changed(long userId) {
        sse.publishAfterCommit(userId, "task-folders-updated", Map.of("ok", true));
    }

    private static String normalizeName(Object rawName) {
        if (!(rawName instanceof String text)
                || text.codePoints().anyMatch(TaskFolderService::invalidNameCodePoint)) {
            throw invalidName();
        }
        String name = Normalizer.normalize(text.strip(), Normalizer.Form.NFC);
        if (name.isBlank() || name.codePointCount(0, name.length()) > MAX_NAME_LENGTH) throw invalidName();
        return name;
    }

    private static boolean invalidNameCodePoint(int codePoint) {
        int type = Character.getType(codePoint);
        return Character.isISOControl(codePoint) || type == Character.FORMAT
                || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
                || type == Character.SURROGATE;
    }

    private static String nameKey(String name) {
        return Normalizer.normalize(name.toLowerCase(Locale.ROOT), Normalizer.Form.NFC);
    }

    private static Set<Long> normalizeFolderIds(Object rawFolderIds) {
        if (!(rawFolderIds instanceof List<?> ids) || ids.size() > MAX_FOLDERS) throw invalidIds();
        Set<Long> selected = new TreeSet<>();
        for (Object value : ids) {
            if (!(value instanceof Integer || value instanceof Long)
                    || ((Number) value).longValue() <= 0
                    || !selected.add(((Number) value).longValue())) throw invalidIds();
        }
        return selected;
    }

    private static ApiException invalidName() {
        return new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TASK_FOLDER_NAME",
                "A folder name must contain 1 to 80 characters without control or formatting characters.");
    }

    private static ApiException invalidIds() {
        return new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TASK_FOLDER_IDS",
                "folder_ids must be an array of at most 50 distinct positive integer IDs.");
    }

    private static ApiException duplicateName() {
        return new ApiException(HttpStatus.CONFLICT, "TASK_FOLDER_NAME_EXISTS",
                "A task folder with this name already exists.");
    }

    private static ApiException folderNotFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "TASK_FOLDER_NOT_FOUND", "The task folder was not found.");
    }
}
