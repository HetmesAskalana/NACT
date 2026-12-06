package com.unacas.nact.notification;

import com.unacas.nact.auth.UserLocale;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public final class AccountEmailRenderer {
    private static final Set<String> PASSKEY_CHANGE_PURPOSES =
            Set.of("ADD", "DELETE");
    private final MailMessages messages;

    public AccountEmailRenderer(MailMessages messages) {
        this.messages = messages;
    }

    public RenderedEmail registration(
            String locale, String verificationUrl, int expiresMinutes) {
        return renderLink(locale, verificationUrl, "registration", expiresMinutes);
    }

    public RenderedEmail passwordReset(
            String locale, String verificationUrl, int expiresMinutes) {
        return renderLink(locale, verificationUrl, "passwordReset", expiresMinutes);
    }

    public RenderedEmail emailUpdate(
            String locale, String verificationUrl, int expiresMinutes) {
        return renderLink(locale, verificationUrl, "emailUpdate", expiresMinutes);
    }

    public RenderedEmail accountExists(String locale, String loginUrl) {
        return render(locale, loginUrl, "accountExists");
    }

    public RenderedEmail passkeyAuthorization(
            String locale,
            String verificationUrl,
            String purpose,
            PasskeyAuthorizationContext context) {
        if (!PASSKEY_CHANGE_PURPOSES.contains(purpose)) {
            throw new IllegalArgumentException("Unknown passkey authorization purpose.");
        }
        requirePasskeyContext(context);
        return render(locale, verificationUrl, "passkeyAuthorization", context, purpose, null);
    }

    public RenderedEmail passkeyChangeCompleted(
            String locale, String purpose, PasskeyChangeContext context) {
        if (!PASSKEY_CHANGE_PURPOSES.contains(purpose)) {
            throw new IllegalArgumentException("Unknown passkey change purpose.");
        }
        if ("DELETE".equals(purpose)) {
            if (context != null) {
                throw new IllegalArgumentException(
                        "Passkey deletion mail must not describe a new credential.");
            }
        } else {
            requirePasskeyChangeContext(context);
        }
        return renderPasskeyChangeNotice(locale, purpose, context);
    }

    public RenderedEmail passkeyRisk(String locale, String reason) {
        String type = switch (String.valueOf(reason)) {
            case "BACKUP_ELIGIBLE_COUNTER_NON_MONOTONIC" -> "passkeyCounterRisk";
            case "CREDENTIAL_PUBLIC_KEY_CORRUPT" -> "passkeyCredentialCorrupt";
            default -> "passkeyRisk";
        };
        return renderNotice(locale, type, null);
    }

    private RenderedEmail render(String requestedLocale, String verificationUrl, String type) {
        return render(requestedLocale, verificationUrl, type, null, null, null);
    }

    private RenderedEmail renderLink(
            String requestedLocale,
            String verificationUrl,
            String type,
            int expiresMinutes) {
        if (expiresMinutes <= 0) {
            throw new IllegalArgumentException("Link expiry must be positive.");
        }
        return render(
                requestedLocale,
                verificationUrl,
                type,
                null,
                null,
                expiresMinutes);
    }

    private RenderedEmail render(
            String requestedLocale,
            String verificationUrl,
            String type,
            PasskeyAuthorizationContext passkeyContext,
            String purpose,
            Integer linkExpiresMinutes) {
        String locale = UserLocale.orDefault(requestedLocale);
        String prefix = "account." + type + ".";
        String subject = messages.text(locale, prefix + "subject");
        String operation = passkeyContext != null && "passkeyAuthorization".equals(type)
                ? messages.text(locale, "account.passkeyAuthorization.operation." + purpose)
                : null;
        String plain = passkeyContext == null
                ? linkExpiresMinutes == null
                        ? messages.text(locale, prefix + "body", verificationUrl)
                        : messages.text(
                                locale,
                                prefix + "body",
                                verificationUrl,
                                linkExpiresMinutes)
                : operation == null
                        ? messages.text(
                                locale,
                                prefix + "body",
                                verificationUrl,
                                passkeyContext.expiresMinutes())
                        : messages.text(
                                locale,
                                prefix + "body",
                                verificationUrl,
                                operation,
                                passkeyContext.expiresMinutes());
        String title = operation == null
                ? messages.text(locale, prefix + "title")
                : messages.text(locale, prefix + "title", operation);
        String intro = operation == null
                ? messages.text(locale, prefix + "intro")
                : messages.text(locale, prefix + "intro", operation);
        String note = passkeyContext == null
                ? linkExpiresMinutes == null
                        ? messages.text(locale, prefix + "note")
                        : messages.text(locale, prefix + "note", linkExpiresMinutes)
                : operation == null
                        ? messages.text(locale, prefix + "note", passkeyContext.expiresMinutes())
                        : messages.text(
                                locale,
                                prefix + "note",
                                passkeyContext.expiresMinutes(),
                                operation);
        String securityNotice = passkeyContext == null
                ? ""
                : messages.text(locale, "account.passkeyRequest.unexpected");
        String metadataPlain = passkeyContext == null
                ? ""
                : plainMetadata(locale, passkeyContext);
        String metadataHtml = passkeyContext == null
                ? ""
                : htmlMetadata(locale, passkeyContext);
        plain += metadataPlain;
        if (passkeyContext != null) {
            plain += "\n\n" + note + "\n\n" + securityNotice;
        }
        String escapedUrl = escape(verificationUrl);
        String securityNoticeHtml = passkeyContext == null
                ? ""
                : "<p class=\"security-note\" style=\"margin:14px 0 0;padding:12px 14px;border-left:3px solid #b45309;background:#fff8eb;color:#66410f;font-size:13px;line-height:1.65\">"
                        + escape(securityNotice)
                        + "</p>";
        String html = """
        <!doctype html><html lang="%s"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0"><title>%s</title>
        <style>
        html{min-height:100%%;background:#edf4f6}body{min-height:100vh;margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
        table{border-collapse:collapse}.shell{width:100%%;background:#edf4f6}.frame{width:100%%;max-width:600px}
        .card{overflow:hidden;border:1px solid #d7e4e8;border-radius:8px;background:#fff;box-shadow:0 12px 34px rgba(31,78,92,.10)}
        .header{padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa}.brand{font-size:20px;font-weight:800;color:#12313a}.brand-accent{color:#0f7892}
        .badge{display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:800}
        .content{padding:28px 26px}.title{margin:0;color:#18282e;font-size:24px;line-height:1.3}.intro{margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65}
        .request-meta{margin-top:20px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb}.request-title{padding:11px 13px;border-bottom:1px solid #dfe9ec;color:#2b4b55;font-size:12px;font-weight:800}.request-row{padding:8px 13px;border-bottom:1px solid #e5edef}.request-meta tr:last-child .request-row{border-bottom:0}.request-label{width:38%%;border-right:1px solid #e5edef;color:#526971;font-size:11px;vertical-align:top}.request-value{color:#273c43;font-size:12px;font-weight:650;word-break:break-word;vertical-align:top}
        .action-cell{padding:30px 0 10px}.button{display:inline-block;padding:12px 20px;border-radius:6px;background:#0f7892;color:#fff!important;font-size:14px;font-weight:750;line-height:1.3;text-decoration:none}
        .note{margin:18px 0 0;color:#52646b;font-size:13px;line-height:1.65}.security-note{margin:14px 0 0;padding:12px 14px;border-left:3px solid #b45309;background:#fff8eb;color:#66410f;font-size:13px;line-height:1.65}.fallback{margin-top:18px;padding:12px 14px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb;color:#526971;font-size:11px;line-height:1.55}
        .fallback a{display:block;margin-top:5px;color:#0d6175;text-decoration:underline;word-break:break-all}.footer{padding:16px 26px 22px;border-top:1px solid #e6edef;color:#526971;font-size:11px;line-height:1.6}
        @media only screen and (max-width:620px){.page-pad{padding:14px 8px!important}.header,.content,.footer{padding-right:17px!important;padding-left:17px!important}.title{font-size:21px!important}.action-cell{padding-top:26px!important}.button{display:block!important;text-align:center!important}}
        </style></head><body style="margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Arial,sans-serif"><table role="presentation" class="shell" style="width:100%%;background:#edf4f6;border-collapse:collapse" width="100%%"><tr><td class="page-pad" align="center" style="padding:28px 14px">
        <table role="presentation" class="frame" style="width:100%%;max-width:600px;table-layout:fixed;border-collapse:collapse;overflow-wrap:anywhere;word-break:break-word" width="600"><tr><td class="card" style="border:1px solid #d7e4e8;border-radius:8px;background:#fff"><table role="presentation" width="100%%">
        <tr><td class="header" style="padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa"><table role="presentation" width="100%%"><tr><td class="brand" style="font-size:20px;font-weight:800;color:#12313a">N<span class="brand-accent" style="color:#0f7892">ACT</span></td><td align="right"><span class="badge" style="display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700">%s</span></td></tr></table></td></tr>
        <tr><td class="content" style="padding:28px 26px"><h1 class="title" style="margin:8px 0;color:#18282e;font-size:24px;line-height:1.3;overflow-wrap:anywhere;word-break:break-word">%s</h1><p class="intro" style="margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65">%s</p>%s
        <table role="presentation" width="100%%"><tr><td class="action-cell" align="left" style="padding:30px 0 10px"><a class="button" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#0f7892;color:#fff!important;font-size:14px;font-weight:700;line-height:1.4;text-decoration:none;text-align:center" href="%s" target="_blank" rel="noopener noreferrer">%s</a></td></tr></table>
        <p class="note" style="margin:18px 0 0;color:#52646b;font-size:13px;line-height:1.65">%s</p>%s<div class="fallback" style="margin-top:18px;padding:12px 14px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb;color:#526971;font-size:12px;line-height:1.55;overflow-wrap:anywhere;word-break:break-all">%s<a href="%s" target="_blank" rel="noopener noreferrer">%s</a></div></td></tr>
        <tr><td class="footer" style="padding:16px 26px 22px;color:#526971;font-size:12px;line-height:1.6">NACT &middot; Task Manager for Coding Agents<br>%s</td></tr>
        </table></td></tr></table></td></tr></table></body></html>
        """.formatted(
                escape(messages.text(locale, "locale.htmlLang")),
                escape(subject),
                escape(messages.text(locale, "account.securityBadge")),
                escape(title),
                escape(intro),
                metadataHtml,
                escapedUrl,
                escape(messages.text(locale, prefix + "cta")),
                escape(note),
                securityNoticeHtml,
                escape(messages.text(locale, "account.linkFallback")),
                escapedUrl,
                escapedUrl,
                escape(messages.text(locale, linkExpiresMinutes != null || passkeyContext != null
                        ? "account.footer" : "account.noticeFooter")));
        return new RenderedEmail(subject, plain, html);
    }

    private String plainMetadata(String locale, PasskeyAuthorizationContext context) {
        return "\n\n" + messages.text(locale, "account.passkeyRequest.detailsTitle")
                + "\n" + metadataLine(locale, "requestDeviceLabel", context.requestDevice())
                + "\n" + metadataLine(locale, "requestBrowserLabel", context.requestBrowser())
                + "\n" + metadataLine(locale, "requestPlatformLabel", context.requestPlatform())
                + "\n" + metadataLine(locale, "requestIpLabel", context.requestIp())
                + "\n" + metadataLine(
                        locale, "requestedAtLabel", timestamp(context.requestedAt()));
    }

    private String htmlMetadata(String locale, PasskeyAuthorizationContext context) {
        StringBuilder html = new StringBuilder();
        html.append("<table role=\"presentation\" class=\"request-meta\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"width:100%;table-layout:fixed;margin-top:20px;border:1px solid #d7e4e8;border-collapse:collapse;background:#f7fafb\">")
                .append("<tr><td class=\"request-title\" colspan=\"2\" style=\"padding:11px 13px;border-bottom:1px solid #dfe9ec;color:#2b4b55;font-size:12px;font-weight:800\">")
                .append(escape(messages.text(locale, "account.passkeyRequest.detailsTitle")))
                .append("</td></tr>");
        metadataRow(html, locale, "requestDeviceLabel", context.requestDevice(), false);
        metadataRow(html, locale, "requestBrowserLabel", context.requestBrowser(), false);
        metadataRow(html, locale, "requestPlatformLabel", context.requestPlatform(), false);
        metadataRow(html, locale, "requestIpLabel", context.requestIp(), false);
        metadataRow(html, locale, "requestedAtLabel", timestamp(context.requestedAt()), true);
        return html.append("</table>").toString();
    }

    private String metadataLine(String locale, String key, String value) {
        return messages.text(locale, "account.passkeyRequest." + key) + ": " + value;
    }

    private void metadataRow(
            StringBuilder html, String locale, String key, String value, boolean lastRow) {
        String border = lastRow ? "border-bottom:0" : "border-bottom:1px solid #e5edef";
        html.append("<tr><td class=\"request-row request-label\" style=\"width:38%;padding:8px 13px;")
                .append(border)
                .append(";border-right:1px solid #e5edef;color:#526971;font-size:11px;vertical-align:top\">")
                .append(escape(messages.text(locale, "account.passkeyRequest." + key)))
                .append("</td><td class=\"request-row request-value\" style=\"padding:8px 13px;")
                .append(border)
                .append(";color:#273c43;font-size:12px;font-weight:650;word-break:break-word;vertical-align:top\">")
                .append(escape(value))
                .append("</td></tr>");
    }

    private String timestamp(LocalDateTime value) {
        return value.atZone(ZoneId.systemDefault()).format(
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss XXX", Locale.ROOT));
    }

    private void requirePasskeyContext(PasskeyAuthorizationContext context) {
        if (context == null
                || context.expiresMinutes() <= 0
                || context.requestedAt() == null
                || context.expiresAt() == null
                || !context.expiresAt().isAfter(context.requestedAt())
                || blank(context.requestDevice())
                || blank(context.requestBrowser())
                || blank(context.requestPlatform())
                || blank(context.requestIp())) {
            throw new IllegalArgumentException("Passkey authorization mail context is invalid.");
        }
    }

    private boolean blank(String value) {
        return value == null || value.isBlank();
    }

    private RenderedEmail renderPasskeyChangeNotice(
            String requestedLocale, String purpose, PasskeyChangeContext context) {
        String locale = UserLocale.orDefault(requestedLocale);
        String prefix = "account.passkeyChanged.";
        String variantPrefix = prefix + purpose + ".";
        String subject = messages.text(locale, prefix + "subject");
        String plain = messages.text(locale, variantPrefix + "body");
        String metadataHtml = "";
        String actionHtml = "";
        if (context != null) {
            String accountSecurityUrl = context.accountSecurityUrl();
            plain += passkeyChangePlainMetadata(locale, context)
                    + "\n\n" + messages.text(locale, prefix + "unexpected")
                    + "\n" + messages.text(locale, prefix + "revokeCta") + ": "
                    + accountSecurityUrl
                    + "\n\n" + messages.text(locale, prefix + "revokeNote");
            metadataHtml = passkeyChangeHtmlMetadata(locale, context);
            String escapedUrl = escape(accountSecurityUrl);
            actionHtml = """
                    <p class="danger-prompt" style="margin:20px 0 0;padding:12px 14px;border-left:3px solid #b42318;background:#fff2f0;color:#74211a;font-size:13px;line-height:1.65">%s</p>
                    <table role="presentation" width="100%%"><tr><td class="danger-action-cell" align="left" style="padding:24px 0 8px"><a class="danger-button" href="%s" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#b42318;color:#fff!important;font-size:14px;font-weight:750;line-height:1.3;text-decoration:none">%s</a></td></tr></table>
                    <p class="action-note" style="margin:10px 0 0;color:#52646b;font-size:13px;line-height:1.65">%s</p>
                    <div class="fallback" style="margin-top:18px;padding:12px 14px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb;color:#526971;font-size:11px;line-height:1.55">%s<a href="%s" target="_blank" rel="noopener noreferrer" style="display:block;margin-top:5px;color:#0d6175;text-decoration:underline;word-break:break-all">%s</a></div>
                    """.formatted(
                    escape(messages.text(locale, prefix + "unexpected")),
                    escapedUrl,
                    escape(messages.text(locale, prefix + "revokeCta")),
                    escape(messages.text(locale, prefix + "revokeNote")),
                    escape(messages.text(locale, prefix + "linkFallback")),
                    escapedUrl,
                    escapedUrl);
        }
        String html = """
        <!doctype html><html lang="%s"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0"><title>%s</title>
        <style>
        html{min-height:100%%;background:#edf4f6}body{min-height:100vh;margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
        table{border-collapse:collapse}.shell{width:100%%;background:#edf4f6}.frame{width:100%%;max-width:600px}.card{overflow:hidden;border:1px solid #d7e4e8;border-radius:8px;background:#fff;box-shadow:0 12px 34px rgba(31,78,92,.10)}
        .header{padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa}.brand{font-size:20px;font-weight:800;color:#12313a}.brand-accent{color:#0f7892}.badge{display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:800}
        .content{padding:28px 26px}.title{margin:0;color:#18282e;font-size:24px;line-height:1.3}.intro{margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65}.change-detail{margin:14px 0 0;color:#344b53;font-size:13px;line-height:1.65}.request-meta{margin-top:20px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb}.request-title{padding:11px 13px;border-bottom:1px solid #dfe9ec;color:#2b4b55;font-size:12px;font-weight:800}.request-row{padding:8px 13px;border-bottom:1px solid #e5edef}.request-meta tr:last-child .request-row{border-bottom:0}.request-label{width:38%%;border-right:1px solid #e5edef;color:#526971;font-size:11px;vertical-align:top}.request-value{color:#273c43;font-size:12px;font-weight:650;word-break:break-word;vertical-align:top}.note{margin:18px 0 0;padding:12px 14px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb;color:#52646b;font-size:13px;line-height:1.65}.footer{padding:16px 26px 22px;border-top:1px solid #e6edef;color:#526971;font-size:11px;line-height:1.6}
        @media only screen and (max-width:620px){.page-pad{padding:14px 8px!important}.header,.content,.footer{padding-right:17px!important;padding-left:17px!important}.title{font-size:21px!important}.danger-button{display:block!important;text-align:center!important}}
        </style></head><body style="margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Arial,sans-serif"><table role="presentation" class="shell" style="width:100%%;background:#edf4f6;border-collapse:collapse" width="100%%"><tr><td class="page-pad" align="center" style="padding:28px 14px"><table role="presentation" class="frame" style="width:100%%;max-width:600px;table-layout:fixed;border-collapse:collapse;overflow-wrap:anywhere;word-break:break-word" width="600"><tr><td class="card" style="border:1px solid #d7e4e8;border-radius:8px;background:#fff"><table role="presentation" width="100%%">
        <tr><td class="header" style="padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa"><table role="presentation" width="100%%"><tr><td class="brand" style="font-size:20px;font-weight:800;color:#12313a">N<span class="brand-accent" style="color:#0f7892">ACT</span></td><td align="right"><span class="badge" style="display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700">%s</span></td></tr></table></td></tr>
        <tr><td class="content" style="padding:28px 26px"><h1 class="title" style="margin:8px 0;color:#18282e;font-size:24px;line-height:1.3;overflow-wrap:anywhere;word-break:break-word">%s</h1><p class="intro" style="margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65">%s</p>%s%s<p class="note" style="margin:18px 0 0;color:#52646b;font-size:13px;line-height:1.65">%s</p></td></tr>
        <tr><td class="footer" style="padding:16px 26px 22px;color:#526971;font-size:12px;line-height:1.6">NACT &middot; Task Manager for Coding Agents<br>%s</td></tr>
        </table></td></tr></table></td></tr></table></body></html>
        """.formatted(
                escape(messages.text(locale, "locale.htmlLang")),
                escape(subject),
                escape(messages.text(locale, "account.securityBadge")),
                escape(messages.text(locale, prefix + "title")),
                escape(messages.text(locale, variantPrefix + "body")),
                metadataHtml,
                actionHtml,
                escape(messages.text(locale, prefix + "note")),
                escape(messages.text(locale, "account.noticeFooter")));
        return new RenderedEmail(subject, plain, html);
    }

    private String passkeyChangePlainMetadata(String locale, PasskeyChangeContext context) {
        return "\n\n" + messages.text(locale, "account.passkeyChanged.detailsTitle")
                + "\n" + passkeyChangeMetadataLine(
                        locale, "deviceLabel", context.deviceIdentifier())
                + "\n" + passkeyChangeMetadataLine(
                        locale, "attachmentLabel", attachment(locale, context.authenticatorAttachment()))
                + "\n" + passkeyChangeMetadataLine(
                        locale, "transportLabel", transports(locale, context.transports()))
                + "\n" + passkeyChangeMetadataLine(
                        locale,
                        "availabilityLabel",
                        availability(locale, context.backupEligible(), context.backupState()))
                + "\n" + passkeyChangeMetadataLine(
                        locale, "createdAtLabel", timestamp(context.createdAt()));
    }

    private String passkeyChangeHtmlMetadata(String locale, PasskeyChangeContext context) {
        StringBuilder html = new StringBuilder();
        html.append("<table role=\"presentation\" class=\"request-meta\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"width:100%;table-layout:fixed;margin-top:20px;border:1px solid #d7e4e8;border-collapse:collapse;background:#f7fafb\">")
                .append("<tr><td class=\"request-title\" colspan=\"2\" style=\"padding:11px 13px;border-bottom:1px solid #dfe9ec;color:#2b4b55;font-size:12px;font-weight:800\">")
                .append(escape(messages.text(locale, "account.passkeyChanged.detailsTitle")))
                .append("</td></tr>");
        passkeyChangeMetadataRow(html, locale, "deviceLabel", context.deviceIdentifier(), false);
        passkeyChangeMetadataRow(
                html,
                locale,
                "attachmentLabel",
                attachment(locale, context.authenticatorAttachment()),
                false);
        passkeyChangeMetadataRow(
                html, locale, "transportLabel", transports(locale, context.transports()), false);
        passkeyChangeMetadataRow(
                html,
                locale,
                "availabilityLabel",
                availability(locale, context.backupEligible(), context.backupState()),
                false);
        passkeyChangeMetadataRow(
                html, locale, "createdAtLabel", timestamp(context.createdAt()), true);
        return html.append("</table>").toString();
    }

    private String passkeyChangeMetadataLine(String locale, String key, String value) {
        return messages.text(locale, "account.passkeyChanged." + key) + ": " + value;
    }

    private void passkeyChangeMetadataRow(
            StringBuilder html, String locale, String key, String value, boolean lastRow) {
        String border = lastRow ? "border-bottom:0" : "border-bottom:1px solid #e5edef";
        html.append("<tr><td class=\"request-row request-label\" style=\"width:38%;padding:8px 13px;")
                .append(border)
                .append(";border-right:1px solid #e5edef;color:#526971;font-size:11px;vertical-align:top\">")
                .append(escape(messages.text(locale, "account.passkeyChanged." + key)))
                .append("</td><td class=\"request-row request-value\" style=\"padding:8px 13px;")
                .append(border)
                .append(";color:#273c43;font-size:12px;font-weight:650;word-break:break-word;vertical-align:top\">")
                .append(escape(value))
                .append("</td></tr>");
    }

    private String attachment(String locale, String value) {
        String key = switch (String.valueOf(value).toLowerCase(Locale.ROOT)) {
            case "platform" -> "PLATFORM";
            case "cross-platform" -> "CROSS_PLATFORM";
            default -> "UNKNOWN";
        };
        return messages.text(locale, "account.passkeyChanged.attachment." + key);
    }

    private String transports(String locale, String value) {
        if (blank(value)) {
            return messages.text(locale, "account.passkeyChanged.transport.UNKNOWN");
        }
        return java.util.Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(item -> !item.isBlank())
                .map(item -> switch (item.toLowerCase(Locale.ROOT)) {
                    case "internal" -> "INTERNAL";
                    case "hybrid" -> "HYBRID";
                    case "usb" -> "USB";
                    case "nfc" -> "NFC";
                    case "ble" -> "BLE";
                    default -> "UNKNOWN";
                })
                .distinct()
                .map(key -> messages.text(locale, "account.passkeyChanged.transport." + key))
                .collect(java.util.stream.Collectors.joining(", "));
    }

    private String availability(String locale, boolean backupEligible, boolean backupState) {
        String key = backupState ? "SYNCED" : backupEligible ? "ELIGIBLE" : "DEVICE_BOUND";
        return messages.text(locale, "account.passkeyChanged.availability." + key);
    }

    private void requirePasskeyChangeContext(PasskeyChangeContext context) {
        if (context == null
                || blank(context.accountSecurityUrl())
                || blank(context.deviceIdentifier())
                || context.createdAt() == null) {
            throw new IllegalArgumentException("Passkey change mail context is invalid.");
        }
    }

    private RenderedEmail renderNotice(
            String requestedLocale, String type, String variant) {
        String locale = UserLocale.orDefault(requestedLocale);
        String prefix = "account." + type + ".";
        String subject = messages.text(locale, prefix + "subject");
        String variantPrefix = variant == null ? prefix : prefix + variant + ".";
        String plain = messages.text(locale, variantPrefix + "body");
        String note = messages.text(locale, variant == null ? prefix + "note" : variantPrefix + "body");
        String html = """
        <!doctype html><html lang="%s"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0"><title>%s</title>
        <style>
        html{min-height:100%%;background:#edf4f6}body{min-height:100vh;margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
        table{border-collapse:collapse}.shell{width:100%%;background:#edf4f6}.frame{width:100%%;max-width:600px}.card{overflow:hidden;border:1px solid #d7e4e8;border-radius:8px;background:#fff;box-shadow:0 12px 34px rgba(31,78,92,.10)}
        .header{padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa}.brand{font-size:20px;font-weight:800;color:#12313a}.brand-accent{color:#0f7892}.badge{display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:800}
        .content{padding:28px 26px}.title{margin:0;color:#18282e;font-size:24px;line-height:1.3}.intro{margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65}.note{margin:18px 0 0;padding:12px 14px;border:1px solid #d7e4e8;border-radius:6px;background:#f7fafb;color:#52646b;font-size:13px;line-height:1.65}.footer{padding:16px 26px 22px;border-top:1px solid #e6edef;color:#526971;font-size:11px;line-height:1.6}
        @media only screen and (max-width:620px){.page-pad{padding:14px 8px!important}.header,.content,.footer{padding-right:17px!important;padding-left:17px!important}.title{font-size:21px!important}}
        </style></head><body style="margin:0;padding:0;background:#edf4f6;color:#1f2937;font-family:Arial,sans-serif"><table role="presentation" class="shell" style="width:100%%;background:#edf4f6;border-collapse:collapse" width="100%%"><tr><td class="page-pad" align="center" style="padding:28px 14px"><table role="presentation" class="frame" style="width:100%%;max-width:600px;table-layout:fixed;border-collapse:collapse;overflow-wrap:anywhere;word-break:break-word" width="600"><tr><td class="card" style="border:1px solid #d7e4e8;border-radius:8px;background:#fff"><table role="presentation" width="100%%">
        <tr><td class="header" style="padding:20px 26px;border-top:4px solid #0f7892;border-bottom:1px solid #dde8eb;background:#f4f9fa"><table role="presentation" width="100%%"><tr><td class="brand" style="font-size:20px;font-weight:800;color:#12313a">N<span class="brand-accent" style="color:#0f7892">ACT</span></td><td align="right"><span class="badge" style="display:inline-block;padding:4px 8px;border:1px solid #c5dce2;border-radius:5px;background:#fff;color:#24596a;font-size:11px;font-weight:700">%s</span></td></tr></table></td></tr>
        <tr><td class="content" style="padding:28px 26px"><h1 class="title" style="margin:8px 0;color:#18282e;font-size:24px;line-height:1.3;overflow-wrap:anywhere;word-break:break-word">%s</h1><p class="intro" style="margin:12px 0 0;color:#52646b;font-size:14px;line-height:1.65">%s</p><p class="note" style="margin:18px 0 0;color:#52646b;font-size:13px;line-height:1.65">%s</p></td></tr>
        <tr><td class="footer" style="padding:16px 26px 22px;color:#526971;font-size:12px;line-height:1.6">NACT &middot; Task Manager for Coding Agents<br>%s</td></tr>
        </table></td></tr></table></td></tr></table></body></html>
        """.formatted(
                escape(messages.text(locale, "locale.htmlLang")),
                escape(subject),
                escape(messages.text(locale, "account.securityBadge")),
                escape(messages.text(locale, prefix + "title")),
                escape(messages.text(locale, variantPrefix + "body")),
                escape(note),
                escape(messages.text(locale, "account.noticeFooter")));
        return new RenderedEmail(subject, plain, html);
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

    public record PasskeyAuthorizationContext(
            int expiresMinutes,
            LocalDateTime requestedAt,
            LocalDateTime expiresAt,
            String requestDevice,
            String requestBrowser,
            String requestPlatform,
            String requestIp) {}

    public record PasskeyChangeContext(
            String accountSecurityUrl,
            String deviceIdentifier,
            String authenticatorAttachment,
            String transports,
            boolean backupEligible,
            boolean backupState,
            LocalDateTime createdAt) {}
}
