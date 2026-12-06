package com.unacas.nact.notification;

import com.unacas.nact.auth.UserLocale;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public final class TaskNotificationEmailRenderer {
    private static final DateTimeFormatter DATE_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.ROOT);
    private static final Map<String, String> SYSTEM_TEXT_KEYS = Map.ofEntries(
            Map.entry("Task created", "system.taskCreated.summary"),
            Map.entry("Waiting for Agent initialization.", "system.taskCreated.detail"),
            Map.entry("Agent checked status", "system.statusChecked.summary"),
            Map.entry("Task credentials rotated", "system.credentialsRotated.summary"),
            Map.entry("Task credential synchronized", "system.credentialConverged.summary"),
            Map.entry(
                    "The superseded credential was synchronized to the task's current credential.",
                    "system.credentialConverged.detail"),
            Map.entry("Completion confirmed by user", "system.completionConfirmed.summary"),
            Map.entry(
                    "Task credentials were revoked immediately.",
                    "system.completionConfirmed.detail"),
            Map.entry("Task cancelled", "system.taskCancelled.summary"),
            Map.entry("Task credentials were revoked.", "system.taskCancelled.detail"));

    private final MailMessages messages;
    private final String publicBaseUrl;

    public TaskNotificationEmailRenderer(
            MailMessages messages,
            @Value("${nact.public-base-url}") String publicBaseUrl) {
        this.messages = messages;
        this.publicBaseUrl = publicBaseUrl.replaceAll("/+$", "");
    }

    public RenderedEmail render(
            Map<String, Object> task,
            List<Map<String, Object>> events,
            LocalDateTime sentAt,
            boolean olderEventsOmitted) {
        List<Map<String, Object>> safeEvents = events == null ? List.of() : events;
        LocalDateTime deliveryTime = sentAt == null ? LocalDateTime.now() : sentAt;
        String locale = UserLocale.orDefault(task == null ? null : task.get("preferred_locale"));
        String title = displayTaskName(task, locale);
        String statusCode = value(task, "status", "UNKNOWN");
        String status = localizedCode(locale, "status.", statusCode);
        String taskUrl = taskUrl(task);
        return new RenderedEmail(
                plainText(
                        title,
                        status,
                        safeEvents,
                        deliveryTime,
                        olderEventsOmitted,
                        taskUrl,
                        locale),
                htmlText(
                        title,
                        status,
                        statusCode,
                        safeEvents,
                        deliveryTime,
                        olderEventsOmitted,
                        taskUrl,
                        locale));
    }

    String subject(Map<String, Object> task) {
        String locale = UserLocale.orDefault(task == null ? null : task.get("preferred_locale"));
        return "[NACT] " + displayTaskName(task, locale);
    }

    private String plainText(
            String title,
            String status,
            List<Map<String, Object>> events,
            LocalDateTime sentAt,
            boolean olderEventsOmitted,
            String taskUrl,
            String locale) {
        StringBuilder text = new StringBuilder();
        text.append(messages.text(locale, "brand.product"))
                .append("\n\n")
                .append(messages.text(locale, "task.label"))
                .append(": ")
                .append(title)
                .append('\n')
                .append(messages.text(locale, "task.statusLabel"))
                .append(": ")
                .append(status)
                .append('\n')
                .append(messages.text(locale, "task.deliveredAtLabel"))
                .append(": ")
                .append(DATE_TIME.format(sentAt))
                .append('\n')
                .append(messages.text(locale, "task.newUpdatesLabel"))
                .append(": ")
                .append(events.size())
                .append("\n\n");
        for (Map<String, Object> event : events) {
            text.append('[')
                    .append(formatTime(event.get("created_at"), locale))
                    .append("] ")
                    .append(eventLabel(event, locale))
                    .append('\n')
                    .append(summary(event, locale))
                    .append('\n');
            String detail = localizedContent(
                    Objects.toString(event.get("detail"), "").trim(), locale);
            if (!detail.isEmpty()) text.append(detail).append('\n');
            text.append('\n');
        }
        if (olderEventsOmitted) {
            text.append("... ")
                    .append(messages.text(locale, "task.olderOmitted"))
                    .append('\n');
        }
        if (!taskUrl.isEmpty()) {
            text.append('\n')
                    .append(messages.text(locale, "task.openTask"))
                    .append(": ")
                    .append(taskUrl)
                    .append('\n');
        }
        text.append('\n')
                .append(messages.text(locale, "task.footerWhyReceived"))
                .append('\n')
                .append(messages.text(locale, "task.footer"))
                .append('\n');
        return text.toString();
    }

    private String htmlText(
            String title,
            String status,
            String statusCode,
            List<Map<String, Object>> events,
            LocalDateTime sentAt,
            boolean olderEventsOmitted,
            String taskUrl,
            String locale) {
        StringBuilder html = new StringBuilder(8_192);
        html.append("<!doctype html><html lang=\"")
                .append(escape(messages.text(locale, "locale.htmlLang")))
                .append("\"><head><meta charset=\"UTF-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"><title>")
                .append(escape(messages.text(locale, "task.emailTitle")))
                .append("</title>")
                .append("""
                    <style>
                        html { min-height: 100%; background: #edf4f6; }
                        body { min-height: 100vh; margin: 0; padding: 0; background: #edf4f6; color: #1f2937; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
                        table { border-collapse: collapse; }
                        .shell { width: 100%; background: #edf4f6; }
                        .frame { width: 100%; max-width: 680px; }
                        .card { overflow: hidden; border: 1px solid #d7e4e8; border-radius: 8px; background: #ffffff; box-shadow: 0 12px 34px rgba(31, 78, 92, 0.10); }
                        .header { border-top: 4px solid #0f7892; border-bottom: 1px solid #dde8eb; background: #f4f9fa; }
                        .brand { color: #12313a; font-size: 20px; font-weight: 800; }
                        .eyebrow { color: #0f7892; font-size: 11px; font-weight: 800; text-transform: uppercase; }
                        .title { margin: 8px 0; color: #18282e; font-size: 26px; line-height: 1.28; }
                        .brand-accent { color: #0f7892; }
                        .badge { display: inline-block; margin: 0 6px 6px 0; padding: 4px 8px; border: 1px solid #c5dce2; border-radius: 5px; background: #ffffff; color: #24596a; font-size: 11px; font-weight: 700; }
                        .status-badge { display: inline-block; margin: 0 6px 6px 0; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 750; }
                        .section-label { color: #0f7892; font-size: 11px; font-weight: 800; text-transform: uppercase; }
                        .section-title { margin: 4px 0 0; color: #1f2937; font-size: 18px; }
                        .event-card { border: 1px solid #dce7ea; border-radius: 8px; background: #ffffff; box-shadow: 0 6px 18px rgba(25, 48, 60, 0.05); }
                        .event-type { display: inline-block; padding: 3px 7px; border: 1px solid #c9e0e5; border-radius: 5px; background: #f0f8f9; color: #176a80; font-size: 10px; font-weight: 800; text-transform: uppercase; }
                        .event-time { color: #526971; font-size: 11px; }
                        .event-summary { color: #1f2937; font-size: 15px; font-weight: 750; line-height: 1.5; }
                        .event-detail { color: #52646b; font-size: 13px; line-height: 1.65; }
                        .history-note { border: 1px dashed #c8d8dc; border-radius: 7px; background: #f8fbfc; color: #526971; font-size: 12px; line-height: 1.5; }
                        .action-pad { padding-top: 24px; padding-bottom: 20px; }
                        .button { display: inline-block; padding: 12px 22px; border-radius: 7px; background: #0f7892; color: #ffffff !important; text-decoration: none; font-size: 14px; font-weight: 750; }
                        .preheader { display: none !important; visibility: hidden; opacity: 0; color: transparent; height: 0; width: 0; font-size: 1px; line-height: 1px; max-height: 0; max-width: 0; overflow: hidden; mso-hide: all; }
                        .footer { color: #526971; font-size: 11px; line-height: 1.6; }
                        @media only screen and (max-width: 620px) {
                            .page-pad { padding: 16px 10px !important; }
                            .header-pad, .content-pad { padding-right: 18px !important; padding-left: 18px !important; }
                            .title { font-size: 22px !important; }
                        }
                    </style></head><body style="margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Arial,sans-serif">
                    <div class="preheader" style="display:none!important;visibility:hidden;opacity:0;height:0;width:0;font-size:1px;line-height:1px;max-height:0;max-width:0;overflow:hidden;mso-hide:all">""")
                .append(escape(messages.text(locale, "task.latestProgress")))
                .append(" &middot; ")
                .append(escape(title))
                .append("""
                    </div>
                    <table role="presentation" class="shell" style="width:100%;background:#edf4f6;border-collapse:collapse" width="100%"><tr>
                    <td class="page-pad" align="center" style="padding: 28px 14px;">
                    <table role="presentation" class="frame" style="width:100%;max-width:680px;table-layout:fixed;border-collapse:collapse;overflow-wrap:anywhere;word-break:break-word" width="680"><tr><td class="card" style="border:1px solid #d7e4e8;border-radius:8px;background:#fff">
                    <table role="presentation" width="100%"><tr>
                    <td class="header header-pad" style="padding: 20px 26px 22px;">
                    <table role="presentation" width="100%"><tr>
                    <td class="brand" style="font-size:20px;font-weight:800;color:#12313a" valign="middle">N<span class="brand-accent" style="color:#0f7892">ACT</span></td><td align="right" valign="middle"><span class="badge" style="display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700">
                    """)
                .append(escape(messages.text(locale, "task.updateBadge")))
                .append("</span></td></tr></table><div class=\"eyebrow\" style=\"margin-top: 20px;\">")
                .append(escape(messages.text(locale, "task.latestProgress")))
                .append("</div><h1 class=\"title\" style=\"margin:8px 0;color:#18282e;font-size:24px;line-height:1.3;overflow-wrap:anywhere;word-break:break-word\">")
                .append(escape(title))
                .append("</h1><div style=\"margin-top: 11px;\"><span class=\"status-badge\" style=\"")
                .append(statusBadgeStyle(statusCode))
                .append("\">")
                .append(escape(status))
                .append("</span><span class=\"badge\" style=\"display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700\">")
                .append(escape(messages.text(locale, "task.deliveredLabel")))
                .append(' ')
                .append(escape(DATE_TIME.format(sentAt)))
                .append("</span></div></td></tr><tr><td class=\"content-pad\" style=\"padding: 24px 26px 12px;\">")
                .append("<div class=\"section-label\">")
                .append(escape(messages.text(locale, "task.progressTimeline")))
                .append("</div><h2 class=\"section-title\">")
                .append(escape(messages.text(
                        locale,
                        events.size() == 1 ? "task.newUpdateCount" : "task.newUpdatesCount",
                        events.size())))
                .append("</h2></td></tr>");

        for (int index = 0; index < events.size(); index++) {
            Map<String, Object> event = events.get(index);
            boolean hasFollowingItem = index < events.size() - 1 || olderEventsOmitted;
            String eventCode = value(event, "event_type", "UNKNOWN");
            html.append("<tr><td class=\"content-pad\" style=\"padding: 0 26px;\">")
                    .append("<table role=\"presentation\" width=\"100%\"><tr><td width=\"28\" valign=\"top\">")
                    .append("<div style=\"width: 10px; height: 10px; margin: 15px auto 0; border-radius: 50%; ")
                    .append(eventMarkerStyle(eventCode))
                    .append("\"></div>");
            if (hasFollowingItem) {
                html.append("<div style=\"height: 100%; min-height: 82px; margin: 2px 13px 0; border-left: 2px solid #d7e4e8;\"></div>");
            }
            html.append("</td><td style=\"padding: 0 0 12px 10px;\"><table role=\"presentation\" class=\"event-card\" width=\"100%\">")
                    .append("<tr><td style=\"padding: 14px 16px 15px;\"><table role=\"presentation\" width=\"100%\"><tr>")
                    .append("<td><span class=\"event-type\" style=\"")
                    .append(eventTypeStyle(eventCode))
                    .append("\">")
                    .append(escape(eventLabel(event, locale)))
                    .append("</span></td><td class=\"event-time\" style=\"color:#526971;font-size:12px\" align=\"right\">")
                    .append(escape(formatTime(event.get("created_at"), locale)))
                    .append("</td></tr></table><div class=\"event-summary\" style=\"margin-top: 10px;\">")
                    .append(multiline(summary(event, locale)))
                    .append("</div>");
            String detail = localizedContent(
                    Objects.toString(event.get("detail"), "").trim(), locale);
            if (!detail.isEmpty()) {
                html.append("<div class=\"event-detail\" style=\"margin-top: 7px;\">")
                        .append(multiline(detail))
                        .append("</div>");
            }
            html.append("</td></tr></table></td></tr></table></td></tr>");
        }

        if (olderEventsOmitted) {
            html.append("<tr><td class=\"content-pad\" style=\"padding: 0 26px 12px;\">")
                    .append("<table role=\"presentation\" width=\"100%\"><tr><td width=\"28\" valign=\"top\">")
                    .append("<div style=\"height: 28px; margin: 0 13px; border-left: 2px dashed #b9cdd2;\"></div>")
                    .append("<div style=\"width: 6px; height: 6px; margin: 1px auto 4px; border-radius: 50%; background: #8cabb3;\"></div>")
                    .append("<div style=\"width: 5px; height: 5px; margin: 0 auto 4px; border-radius: 50%; background: #b4c9ce;\"></div>")
                    .append("<div style=\"width: 4px; height: 4px; margin: 0 auto; border-radius: 50%; background: #d8e3e6;\"></div>")
                    .append("</td><td style=\"padding: 2px 0 0 10px;\"><div class=\"history-note\" style=\"padding: 11px 13px;\">")
                    .append(escape(messages.text(locale, "task.olderOmitted")))
                    .append("</div></td></tr></table></td></tr>");
        }

        if (!taskUrl.isEmpty()) {
            html.append("<tr><td class=\"content-pad action-pad\" style=\"padding: 24px 26px 20px;\">")
                    .append("<a class=\"button\" style=\"display:inline-block;padding:12px 20px;border-radius:6px;background:#0f7892;color:#fff!important;font-size:14px;font-weight:700;line-height:1.4;text-decoration:none;text-align:center\" href=\"")
                    .append(escape(taskUrl))
                    .append("\">")
                    .append(escape(messages.text(locale, "task.openTask")))
                    .append("</a></td></tr>");
        }

        html.append("<tr><td class=\"content-pad\" style=\"padding: 14px 26px 24px;\"><div class=\"footer\" ")
                .append("style=\"padding-top:16px;border-top:1px solid #e6edef;color:#526971;font-size:12px;line-height:1.6\">NACT &middot; Task Manager for Coding Agents<br>")
                .append(escape(messages.text(locale, "task.footerWhyReceived")))
                .append("<br>")
                .append(escape(messages.text(locale, "task.footer")))
                .append("</div></td></tr></table></td></tr></table></td></tr></table></body></html>");
        return html.toString();
    }

    private String statusBadgeStyle(String statusCode) {
        String normalized = statusCode == null ? "" : statusCode.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "RUNNING", "CREATED" -> "background:#e7f3fa;color:#1a6a96;";
            case "PENDING_CONFIRMATION" -> "background:#dff1f5;color:#09586d;";
            case "NEED_USER_ACTION" -> "background:#edf0fb;color:#39478b;";
            case "BLOCKED" -> "background:#fdf3e2;color:#7c4807;";
            case "CONFIRMED_DONE" -> "background:#e2f5ec;color:#0e6d4d;";
            case "FAILED" -> "background:#fbeceb;color:#b23b45;";
            case "CANCELLED", "EXPIRED" -> "background:#eef3f5;color:#5d7078;";
            default -> "background:#eef3f5;color:#5d7078;";
        };
    }

    private String eventMarkerStyle(String eventCode) {
        String normalized = eventCode == null ? "" : eventCode.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "READY_FOR_CONFIRMATION" -> "border: 3px solid #b7dde3; background: #0f7892;";
            case "NEED_USER_ACTION" -> "border: 3px solid #cbd2ee; background: #5367b5;";
            case "BLOCKED" -> "border: 3px solid #ecd3ab; background: #b86b12;";
            case "FAILED", "TEST_FAILED" -> "border: 3px solid #edc1c6; background: #c2414d;";
            case "CONFIRMED_DONE", "TEST_PASSED" -> "border: 3px solid #bde4d5; background: #138a63;";
            case "CANCELLED" -> "border: 3px solid #cbd6db; background: #667780;";
            default -> "border: 3px solid #d4edf1; background: #0f7892;";
        };
    }

    private String eventTypeStyle(String eventCode) {
        String normalized = eventCode == null ? "" : eventCode.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "READY_FOR_CONFIRMATION" -> "border-color:#b7dde3;background:#dff1f5;color:#09586d;";
            case "NEED_USER_ACTION" -> "border-color:#cbd2ee;background:#edf0fb;color:#39478b;";
            case "BLOCKED" -> "border-color:#ecd3ab;background:#fdf3e2;color:#7c4807;";
            case "FAILED", "TEST_FAILED" -> "border-color:#edc1c6;background:#fbeceb;color:#9d2732;";
            case "CONFIRMED_DONE", "TEST_PASSED" -> "border-color:#bde4d5;background:#e2f5ec;color:#0e6d4d;";
            case "CANCELLED" -> "border-color:#cbd6db;background:#eef2f4;color:#3d4f59;";
            default -> "border-color:#c9e0e5;background:#f0f8f9;color:#176a80;";
        };
    }

    private String displayTaskName(Map<String, Object> task, String locale) {
        String title = value(task, "title", "").trim();
        return title.isEmpty() ? messages.text(locale, "task.fallback") : title;
    }

    private String taskUrl(Map<String, Object> task) {
        String taskId = value(task, "id", "").trim();
        if (taskId.isEmpty()) taskId = value(task, "task_id", "").trim();
        return taskId.isEmpty() ? "" : publicBaseUrl + "/app/tasks/" + taskId;
    }

    private String summary(Map<String, Object> event, String locale) {
        String summary = value(event, "summary", "").trim();
        return summary.isEmpty()
                ? messages.text(locale, "task.noSummary")
                : localizedContent(summary, locale);
    }

    private String eventLabel(Map<String, Object> event, String locale) {
        return localizedCode(locale, "event.", value(event, "event_type", "UNKNOWN"));
    }

    private String localizedCode(String locale, String prefix, String value) {
        String normalized = value.trim().replace('-', '_').replace(' ', '_').toUpperCase(Locale.ROOT);
        String key = prefix + normalized;
        return messages.has(locale, key) ? messages.text(locale, key) : humanize(value, locale);
    }

    private String localizedContent(String value, String locale) {
        String key = SYSTEM_TEXT_KEYS.get(value);
        return key == null ? value : messages.text(locale, key);
    }

    private String formatTime(Object value, String locale) {
        if (value == null) return messages.text(locale, "task.timeNotRecorded");
        try {
            if (value instanceof LocalDateTime dateTime) return DATE_TIME.format(dateTime);
            if (value instanceof Timestamp timestamp) return DATE_TIME.format(timestamp.toLocalDateTime());
            if (value instanceof OffsetDateTime offsetDateTime)
                return DATE_TIME.format(offsetDateTime.toLocalDateTime());
            return DATE_TIME.format(LocalDateTime.parse(String.valueOf(value).replace(' ', 'T')));
        } catch (RuntimeException ignored) {
            return String.valueOf(value);
        }
    }

    private String humanize(String value, String locale) {
        String normalized = value.trim().replace('-', '_').replace(' ', '_').toLowerCase(Locale.ROOT);
        StringBuilder result = new StringBuilder(normalized.length());
        for (String word : normalized.split("_+")) {
            if (word.isEmpty()) continue;
            if (!result.isEmpty()) result.append(' ');
            result.append(Character.toUpperCase(word.charAt(0))).append(word.substring(1));
        }
        return result.isEmpty() ? messages.text(locale, "common.unknown") : result.toString();
    }

    private String value(Map<String, Object> source, String key, String fallback) {
        return source == null ? fallback : Objects.toString(source.get(key), fallback);
    }

    private String multiline(String value) {
        return escape(value).replace("\r\n", "\n").replace('\r', '\n').replace("\n", "<br>");
    }

    private String escape(String value) {
        StringBuilder escaped = new StringBuilder(value.length());
        for (int index = 0; index < value.length(); index++) {
            switch (value.charAt(index)) {
                case '&' -> escaped.append("&amp;");
                case '<' -> escaped.append("&lt;");
                case '>' -> escaped.append("&gt;");
                case '"' -> escaped.append("&quot;");
                case '\'' -> escaped.append("&#39;");
                default -> escaped.append(value.charAt(index));
            }
        }
        return escaped.toString();
    }

    public record RenderedEmail(String plainText, String htmlText) {}
}
