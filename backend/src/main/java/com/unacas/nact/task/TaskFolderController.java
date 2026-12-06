package com.unacas.nact.task;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.auth.Permissions;
import com.unacas.nact.common.RequestRateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class TaskFolderController {
    private final AuthService auth;
    private final TaskFolderService folders;
    private final RequestRateLimiter rateLimiter;

    public TaskFolderController(AuthService auth, TaskFolderService folders, RequestRateLimiter rateLimiter) {
        this.auth = auth;
        this.folders = folders;
        this.rateLimiter = rateLimiter;
    }

    @GetMapping("/task-folders")
    public Map<String, List<TaskFolderService.Folder>> list(HttpServletRequest request) {
        long userId = auth.require(request, Permissions.PERM_TASK_VIEW_OWN).id();
        return Map.of("folders", folders.list(userId));
    }

    @PostMapping("/task-folders")
    public TaskFolderService.Folder create(
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        long userId = requireWriteUser(request);
        return folders.create(userId, body.get("name"));
    }

    @PutMapping("/task-folders/{id}")
    public TaskFolderService.Folder rename(
            @PathVariable long id,
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        long userId = requireWriteUser(request);
        return folders.rename(userId, id, body.get("name"));
    }

    @DeleteMapping("/task-folders/{id}")
    public Map<String, Boolean> delete(@PathVariable long id, HttpServletRequest request) {
        long userId = requireWriteUser(request);
        folders.delete(userId, id);
        return Map.of("ok", true);
    }

    @PutMapping("/task-folders/{id}/tasks/{taskId}")
    public TaskFolderService.Folder addTask(
            @PathVariable long id, @PathVariable long taskId, HttpServletRequest request) {
        long userId = requireWriteUser(request);
        return folders.addTask(userId, id, taskId);
    }

    @DeleteMapping("/task-folders/{id}/tasks/{taskId}")
    public TaskFolderService.Folder removeTask(
            @PathVariable long id, @PathVariable long taskId, HttpServletRequest request) {
        long userId = requireWriteUser(request);
        return folders.removeTask(userId, id, taskId);
    }

    @PutMapping("/tasks/{taskId}/folders")
    public Map<String, List<TaskFolderService.Folder>> replaceTaskFolders(
            @PathVariable long taskId,
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        long userId = requireWriteUser(request);
        return Map.of("folders", folders.replaceTaskFolders(userId, taskId, body.get("folder_ids")));
    }

    private long requireWriteUser(HttpServletRequest request) {
        long userId = auth.require(request, Permissions.PERM_TASK_VIEW_OWN).id();
        rateLimiter.check("task-folder-write", String.valueOf(userId), 120, Duration.ofMinutes(1));
        return userId;
    }
}
