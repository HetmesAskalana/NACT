package com.unacas.nact.task;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class TaskGuideRenderer {
    private static final String TEMPLATE_RESOURCE = "/task-package/NACT_TASK.md.template";
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{([A-Z_]+)}}");
    private static final Pattern SPACE_RUN = Pattern.compile("[\\p{Cc}\\p{Z}\\s]+");
    private static final Pattern TASK_KEY = Pattern.compile("[A-Za-z0-9_-]+");
    private static final String TEMPLATE = loadTemplate();

    private TaskGuideRenderer() {}

    static String render(Map<String, Object> task, String platform) {
        Objects.requireNonNull(task, "task");
        String normalizedPlatform =
                Objects.requireNonNullElse(platform, "").toLowerCase(Locale.ROOT);
        if (!Set.of("linux", "windows").contains(normalizedPlatform)) {
            throw new IllegalArgumentException("Task-guide platform must be linux or windows.");
        }

        String taskKey = singleLine(task.get("task_key"));
        if (taskKey == null || !TASK_KEY.matcher(taskKey).matches()) {
            taskKey = "(invalid task key)";
        }
        String title = singleLine(task.get("title"));
        String description = singleLine(task.get("summary"));
        String client = "windows".equals(normalizedPlatform)
                ? ".\\.nact\\bin\\nactcli.exe"
                : "./.nact/bin/nactcli";
        String setup = "windows".equals(normalizedPlatform)
                ? "Extract the ZIP in the workspace root and run the bundled executable directly. No permission command is required."
                : "Extract the `.tar.gz` in the workspace root. The archive preserves executable mode; only if the extractor removes it, run `chmod +x ./.nact/bin/nactcli`.";

        Map<String, String> values = new HashMap<>();
        values.put("TASK_KEY", taskKey);
        values.put(
                "TASK_TITLE",
                title == null ? "(not provided by task owner)" : markdownText(title));
        values.put(
                "TASK_DESCRIPTION",
                description == null
                        ? "(not provided by task owner)"
                        : markdownText(description));
        values.put(
                "PLATFORM",
                "windows".equals(normalizedPlatform) ? "Windows" : "Linux");
        values.put("CLIENT_COMMAND", client);
        values.put("PACKAGE_SETUP", setup);

        Matcher matcher = PLACEHOLDER.matcher(TEMPLATE);
        StringBuffer rendered = new StringBuffer(TEMPLATE.length() + 256);
        Set<String> used = new HashSet<>();
        while (matcher.find()) {
            String name = matcher.group(1);
            String value = values.get(name);
            if (value == null) {
                throw new IllegalStateException("Unknown task-guide placeholder: " + name);
            }
            used.add(name);
            matcher.appendReplacement(rendered, Matcher.quoteReplacement(value));
        }
        matcher.appendTail(rendered);
        if (!used.equals(values.keySet())) {
            throw new IllegalStateException("Task-guide template placeholders are incomplete.");
        }
        return rendered.toString();
    }

    private static String singleLine(Object value) {
        if (value == null) return null;
        String normalized = SPACE_RUN.matcher(String.valueOf(value)).replaceAll(" ").trim();
        return normalized.isEmpty() ? null : normalized;
    }

    private static String markdownText(String value) {
        return value.replace("\\", "\\\\")
                .replace("`", "\\`")
                .replace("*", "\\*")
                .replace("_", "\\_")
                .replace("[", "\\[")
                .replace("]", "\\]")
                .replace("<", "\\<")
                .replace(">", "\\>")
                .replace("|", "\\|");
    }

    private static String loadTemplate() {
        try (InputStream input = TaskGuideRenderer.class.getResourceAsStream(TEMPLATE_RESOURCE)) {
            if (input == null) {
                throw new IllegalStateException(
                        "Task-guide template is missing: " + TEMPLATE_RESOURCE);
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Task-guide template cannot be read: " + TEMPLATE_RESOURCE,
                    e);
        }
    }
}
