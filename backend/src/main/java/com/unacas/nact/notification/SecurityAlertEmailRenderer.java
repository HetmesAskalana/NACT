package com.unacas.nact.notification;

import com.unacas.nact.auth.UserLocale;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public final class SecurityAlertEmailRenderer {
    private static final DateTimeFormatter DATE_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);

    private final MailMessages messages;
    private final String publicBaseUrl;

    public SecurityAlertEmailRenderer(
            MailMessages messages,
            @Value("${nact.public-base-url}") String publicBaseUrl) {
        this.messages = messages;
        this.publicBaseUrl = publicBaseUrl.replaceAll("/+$", "");
    }

    public RenderedEmail render(Map<String, Object> alert) {
        String locale = UserLocale.orDefault(alert.get("preferred_locale"));
        String title = value(alert, "title", "").trim();
        if (title.isEmpty()) title = messages.text(locale, "task.fallback");
        String eventType = value(alert, "event_type", "UNKNOWN");
        String eventKey = "event." + eventType.trim().toUpperCase(Locale.ROOT);
        String event = messages.has(locale, eventKey)
                ? messages.text(locale, eventKey)
                : eventType;
        SecurityAlertReason reason = SecurityAlertReason.from(alert.get("reason_code"));
        String reasonText = messages.text(locale, "security.alert.reason." + reason.name());
        String unexpected = messages.text(locale, "security.alert.unexpected." + reason.name());
        String attemptedAt = formatTime(alert.get("attempted_at"));
        String sourceIp = value(alert, "source_ip", messages.text(locale, "common.unknown"));
        String issuerSubject = value(alert, "subject_dn", messages.text(locale, "common.unknown"));
        String issuerFingerprint = value(alert, "issuer_fingerprint", "-");
        String credentialFingerprint = value(alert, "cert_fingerprint", "-");
        String attemptCount = value(alert, "attempt_count", "1");
        String taskUrl = publicBaseUrl + "/app/tasks/" + value(alert, "task_id", "");
        String subject = messages.text(locale, "security.alert.subject", title);

        return new RenderedEmail(
                subject,
                plainText(
                        locale,
                        title,
                        reasonText,
                        event,
                        attemptedAt,
                        sourceIp,
                        issuerSubject,
                        issuerFingerprint,
                        credentialFingerprint,
                        attemptCount,
                        unexpected,
                        taskUrl),
                htmlText(
                        locale,
                        title,
                        reasonText,
                        event,
                        attemptedAt,
                        sourceIp,
                        issuerSubject,
                        issuerFingerprint,
                        credentialFingerprint,
                        attemptCount,
                        unexpected,
                        taskUrl));
    }

    private String plainText(
            String locale,
            String title,
            String reason,
            String event,
            String attemptedAt,
            String sourceIp,
            String issuerSubject,
            String issuerFingerprint,
            String credentialFingerprint,
            String attemptCount,
            String unexpected,
            String taskUrl) {
        return String.join(
                "\n",
                messages.text(locale, "brand.product"),
                "",
                messages.text(locale, "security.alert.title"),
                messages.text(locale, "security.alert.intro"),
                "",
                fact(locale, "taskLabel", title),
                fact(locale, "reasonLabel", reason),
                fact(locale, "attemptedAtLabel", attemptedAt),
                fact(locale, "eventLabel", event),
                fact(locale, "sourceIpLabel", sourceIp),
                fact(locale, "issuerSubjectLabel", issuerSubject),
                fact(locale, "issuerFingerprintLabel", issuerFingerprint),
                fact(locale, "credentialFingerprintLabel", credentialFingerprint),
                fact(locale, "attemptCountLabel", attemptCount),
                "",
                messages.text(locale, "security.alert.actionTitle"),
                "1. " + messages.text(locale, "security.alert.step1"),
                "2. " + messages.text(locale, "security.alert.step2"),
                "3. " + messages.text(locale, "security.alert.step3"),
                "",
                messages.text(locale, "security.alert.rotateUnavailable"),
                unexpected,
                "",
                messages.text(locale, "security.alert.cta") + ": " + taskUrl,
                "",
                messages.text(locale, "security.alert.footer"));
    }

    private String htmlText(
            String locale,
            String title,
            String reason,
            String event,
            String attemptedAt,
            String sourceIp,
            String issuerSubject,
            String issuerFingerprint,
            String credentialFingerprint,
            String attemptCount,
            String unexpected,
            String taskUrl) {
        String htmlLang = escape(messages.text(locale, "locale.htmlLang"));
        return """
        <!doctype html><html lang="%s"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>%s</title>
        <style>
        html{min-height:100%%;background:#f2f4f5}body{min-height:100vh;margin:0;padding:0;background:#f2f4f5;color:#202b30;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
        table{border-collapse:collapse}.shell{width:100%%;background:#f2f4f5}.frame{width:100%%;max-width:680px}
        .card{overflow:hidden;border:1px solid #d9e0e3;border-radius:8px;background:#fff;box-shadow:0 12px 34px rgba(30,47,55,.10)}
        .header{border-top:5px solid #b42318;background:#fff7f6;border-bottom:1px solid #eadbd8}.brand{font-size:20px;font-weight:800;color:#27363c}.brand-accent{color:#0f7892}
        .badge{display:inline-block;padding:4px 8px;border:1px solid #e7b6b0;border-radius:5px;background:#fff;color:#9f241b;font-size:11px;font-weight:800}
        .title{margin:18px 0 8px;font-size:26px;line-height:1.28;color:#7a1b15}.intro{font-size:14px;line-height:1.65;color:#5c3c39}
        .section{padding:22px 26px}.section-title{margin:0 0 12px;color:#26363d;font-size:17px}.facts{width:100%%;border:1px solid #e0e6e8;border-radius:7px;background:#fbfcfc}
        .label{width:34%%;padding:9px 12px;color:#63747b;font-size:12px;vertical-align:top}.value{padding:9px 12px;color:#25343a;font-size:12px;line-height:1.55;word-break:break-word}
        .steps{margin:0;padding-left:21px;color:#33454c;font-size:13px;line-height:1.7}.notice{margin-top:14px;padding:12px 14px;border-left:3px solid #b42318;background:#fff6f5;color:#6f2923;font-size:12px;line-height:1.6}
        .action-cell{padding-top:28px}.button{display:inline-block;padding:10px 15px;border-radius:6px;background:#0f6f84;color:#fff!important;text-decoration:none;font-size:13px;font-weight:750}
        .footer{padding:16px 26px 22px;border-top:1px solid #e6ebed;color:#78898f;font-size:11px;line-height:1.6}
        @media only screen and (max-width:620px){.page-pad{padding:14px 8px!important}.section,.header-pad{padding-right:17px!important;padding-left:17px!important}.title{font-size:22px!important}.label{width:40%%!important}}
        </style></head><body style="margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Arial,sans-serif"><table role="presentation" class="shell" style="width:100%%;background:#edf4f6;border-collapse:collapse" width="100%%"><tr><td class="page-pad" align="center" style="padding:28px 14px">
        <table role="presentation" class="frame" style="width:100%%;max-width:680px;table-layout:fixed;border-collapse:collapse;overflow-wrap:anywhere;word-break:break-word" width="680"><tr><td class="card" style="border:1px solid #d7e4e8;border-radius:8px;background:#fff">
        <table role="presentation" width="100%%"><tr><td class="header header-pad" style="padding:20px 26px 22px">
        <table role="presentation" width="100%%"><tr><td class="brand" style="font-size:20px;font-weight:800;color:#12313a">N<span class="brand-accent" style="color:#0f7892">ACT</span></td><td align="right"><span class="badge" style="display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700">%s</span></td></tr></table>
        <h1 class="title" style="margin:8px 0;color:#18282e;font-size:24px;line-height:1.3;overflow-wrap:anywhere;word-break:break-word">%s</h1><div class="intro" style="margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65">%s</div></td></tr>
        <tr><td class="section" style="padding:24px 26px"><h2 class="section-title">%s</h2><table role="presentation" class="facts" style="width:100%%;table-layout:fixed;border-collapse:collapse" width="100%%">
        %s</table></td></tr>
        <tr><td class="section" style="padding-top:0"><h2 class="section-title">%s</h2>
        <ol class="steps"><li>%s</li><li>%s</li><li>%s</li></ol>
        <div class="notice"><strong>%s</strong><br>%s</div>
        <table role="presentation" width="100%%"><tr><td class="action-cell" style="padding-top:28px"><a class="button" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#0f7892;color:#fff!important;font-size:14px;font-weight:700;line-height:1.4;text-decoration:none;text-align:center" href="%s">%s</a></td></tr></table></td></tr>
        <tr><td class="footer" style="padding:16px 26px 22px;color:#526971;font-size:12px;line-height:1.6">NACT &middot; Task Manager for Coding Agents<br>%s</td></tr>
        </table></td></tr></table></td></tr></table></body></html>
        """.formatted(
                htmlLang,
                escape(messages.text(locale, "security.alert.emailTitle")),
                escape(messages.text(locale, "security.alert.badge")),
                escape(messages.text(locale, "security.alert.title")),
                escape(messages.text(locale, "security.alert.intro")),
                escape(messages.text(locale, "security.alert.detailsTitle")),
                factRows(
                        locale,
                        title,
                        reason,
                        attemptedAt,
                        event,
                        sourceIp,
                        issuerSubject,
                        issuerFingerprint,
                        credentialFingerprint,
                        attemptCount),
                escape(messages.text(locale, "security.alert.actionTitle")),
                escape(messages.text(locale, "security.alert.step1")),
                escape(messages.text(locale, "security.alert.step2")),
                escape(messages.text(locale, "security.alert.step3")),
                escape(messages.text(locale, "security.alert.rotateUnavailable")),
                escape(unexpected),
                escape(taskUrl),
                escape(messages.text(locale, "security.alert.cta")),
                escape(messages.text(locale, "security.alert.footer")));
    }

    private String factRows(
            String locale,
            String title,
            String reason,
            String attemptedAt,
            String event,
            String sourceIp,
            String issuerSubject,
            String issuerFingerprint,
            String credentialFingerprint,
            String attemptCount) {
        return row(locale, "taskLabel", title)
                + row(locale, "reasonLabel", reason)
                + row(locale, "attemptedAtLabel", attemptedAt)
                + row(locale, "eventLabel", event)
                + row(locale, "sourceIpLabel", sourceIp)
                + row(locale, "issuerSubjectLabel", issuerSubject)
                + row(locale, "issuerFingerprintLabel", issuerFingerprint)
                + row(locale, "credentialFingerprintLabel", credentialFingerprint)
                + row(locale, "attemptCountLabel", attemptCount);
    }

    private String fact(String locale, String labelKey, String value) {
        return messages.text(locale, "security.alert." + labelKey) + ": " + value;
    }

    private String row(String locale, String labelKey, String value) {
        return "<tr><td class=\"label\">"
                + escape(messages.text(locale, "security.alert." + labelKey))
                + "</td><td class=\"value\">"
                + escape(value)
                + "</td></tr>";
    }

    private String value(Map<String, Object> source, String key, String fallback) {
        String value = Objects.toString(source.get(key), "").trim();
        return value.isEmpty() ? fallback : value;
    }

    private String formatTime(Object value) {
        if (value instanceof LocalDateTime dateTime) return DATE_TIME.format(dateTime);
        if (value instanceof Timestamp timestamp) return DATE_TIME.format(timestamp.toLocalDateTime());
        if (value instanceof OffsetDateTime offsetDateTime)
            return DATE_TIME.format(offsetDateTime.toLocalDateTime());
        try {
            return DATE_TIME.format(LocalDateTime.parse(String.valueOf(value).replace(' ', 'T')));
        } catch (RuntimeException ignored) {
            return Objects.toString(value, "-");
        }
    }

    private String escape(String value) {
        StringBuilder result = new StringBuilder(value.length());
        for (int index = 0; index < value.length(); index++) {
            switch (value.charAt(index)) {
                case '&' -> result.append("&amp;");
                case '<' -> result.append("&lt;");
                case '>' -> result.append("&gt;");
                case '"' -> result.append("&quot;");
                case '\'' -> result.append("&#39;");
                default -> result.append(value.charAt(index));
            }
        }
        return result.toString();
    }

    public record RenderedEmail(String subject, String plainText, String htmlText) {}
}
