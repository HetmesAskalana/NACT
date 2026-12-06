package com.unacas.nact.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;
import ua_parser.Client;
import ua_parser.OS;
import ua_parser.Parser;
import ua_parser.UserAgent;

@Component
public final class PasskeyRequestMetadata {
    private static final int MAX_IDENTIFIER_LENGTH = 160;
    private static final Set<String> CLIENT_DEVICE_CLASSES = Set.of(
            "iPad", "iPhone", "Android", "macOS", "Windows", "ChromeOS", "Linux");
    private final Parser parser;

    public PasskeyRequestMetadata() {
        this(new Parser());
    }

    PasskeyRequestMetadata(Parser parser) {
        this.parser = parser;
    }

    public Snapshot from(HttpServletRequest request, String requestIp) {
        String userAgentValue = safe(request.getHeader("User-Agent"), 1024);
        Client parsed = parser.parse(userAgentValue);
        String browser = browser(parsed.userAgent);
        String platform = platform(
                parsed.os,
                request.getHeader("Sec-CH-UA-Platform"),
                request.getHeader("X-NACT-Platform-Version"));
        String device = device(
                parsed.device == null ? null : parsed.device.family,
                request.getHeader("X-NACT-Device-Class"),
                request.getHeader("X-NACT-Device-Model"),
                platform,
                userAgentValue);
        if ("iPad".equals(device) && platform.startsWith("macOS")) platform = "iPadOS";
        String identifier = identifier(device, browser, platform);
        String safeRequestIp = safe(requestIp, 64);
        return new Snapshot(
                identifier,
                device,
                browser,
                platform,
                safeRequestIp.isBlank() ? "unknown" : safeRequestIp);
    }

    private static String browser(UserAgent userAgent) {
        if (userAgent == null || unknown(userAgent.family)) return "Unknown browser";
        return withVersion(normalizeBrowser(userAgent.family), userAgent.major, null);
    }

    private static String platform(
            OS os, String clientHintPlatform, String clientHintPlatformVersion) {
        String family = os == null ? null : os.family;
        String hint = unquote(safe(clientHintPlatform, 64));
        String versionHint = platformVersion(clientHintPlatformVersion);
        if (!versionHint.isBlank()) {
            String hintedFamily = meaningful(hint) ? normalizePlatform(hint) : normalizePlatform(family);
            if (!unknown(hintedFamily)) return platformWithVersionHint(hintedFamily, versionHint);
        }
        if (unknown(family) && meaningful(hint)) family = hint;
        if (unknown(family)) return "Unknown platform";
        return withVersion(
                normalizePlatform(family),
                os == null ? null : os.major,
                os == null ? null : os.minor);
    }

    private static String device(
            String parsedFamily,
            String clientDeviceClass,
            String clientModel,
            String platform,
            String userAgent) {
        String model = unquote(safe(clientModel, 80));
        if (meaningful(model)) return model;
        String deviceClass = unquote(safe(clientDeviceClass, 32));
        if (CLIENT_DEVICE_CLASSES.contains(deviceClass)) return deviceClass(deviceClass);
        if (meaningful(parsedFamily)) return parsedFamily;
        String lowerAgent = userAgent.toLowerCase(Locale.ROOT);
        if (lowerAgent.contains("ipad")) return "iPad";
        if (lowerAgent.contains("iphone")) return "iPhone";
        if (platform.startsWith("macOS")) return "Mac";
        if (platform.startsWith("Windows")) return "Windows PC";
        if (platform.startsWith("Android")) return "Android device";
        if (platform.startsWith("Chrome OS")) return "ChromeOS device";
        if (platform.startsWith("Linux")) return "Linux device";
        return "Unknown device";
    }

    private static String identifier(String device, String browser, String platform) {
        List<String> parts = new ArrayList<>();
        for (String value : List.of(device, browser, platform)) {
            if (!parts.contains(value)) parts.add(value);
        }
        return safe(String.join(" · ", parts), MAX_IDENTIFIER_LENGTH);
    }

    private static String normalizeBrowser(String family) {
        return switch (family) {
            case "Chrome Mobile" -> "Chrome";
            case "Mobile Safari" -> "Safari";
            case "Edge" -> "Microsoft Edge";
            default -> family;
        };
    }

    private static String normalizePlatform(String family) {
        if ("Mac OS X".equals(family)) return "macOS";
        if ("Chrome OS".equals(family)) return "Chrome OS";
        return family;
    }

    private static String deviceClass(String value) {
        return switch (value) {
            case "macOS" -> "Mac";
            case "Windows" -> "Windows PC";
            case "Android" -> "Android device";
            case "ChromeOS" -> "ChromeOS device";
            case "Linux" -> "Linux device";
            default -> value;
        };
    }

    private static String platformVersion(String value) {
        String candidate = unquote(safe(value, 32));
        if (!candidate.matches("[0-9]+(?:\\.[0-9]+){0,3}")) return "";
        List<String> parts = new ArrayList<>();
        for (String part : candidate.split("\\.")) {
            try {
                parts.add(String.valueOf(Integer.parseInt(part)));
            } catch (NumberFormatException error) {
                return "";
            }
        }
        while (parts.size() > 1 && "0".equals(parts.get(parts.size() - 1))) {
            parts.remove(parts.size() - 1);
        }
        return String.join(".", parts);
    }

    private static String platformWithVersionHint(String family, String version) {
        if (family.startsWith("Windows")) {
            String[] parts = version.split("\\.");
            int major = Integer.parseInt(parts[0]);
            int minor = parts.length > 1 ? Integer.parseInt(parts[1]) : 0;
            if (major >= 13) return "Windows 11";
            if (major == 10) return "Windows 10";
            if (major == 0 && minor == 3) return "Windows 8.1";
            if (major == 0 && minor == 2) return "Windows 8";
            if (major == 0 && minor == 1) return "Windows 7";
            return family;
        }
        return safe(family + " " + version, 128);
    }

    private static String withVersion(String family, String major, String minor) {
        StringBuilder value = new StringBuilder(family);
        if (meaningful(major)) {
            value.append(' ').append(major);
            if (meaningful(minor)) value.append('.').append(minor);
        }
        return safe(value.toString(), 128);
    }

    private static boolean meaningful(String value) {
        return value != null
                && !value.isBlank()
                && !"Other".equalsIgnoreCase(value)
                && !"Unknown".equalsIgnoreCase(value)
                && !"0".equals(value);
    }

    private static boolean unknown(String value) {
        return !meaningful(value);
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    static String safe(String value, int maxLength) {
        if (value == null) return "";
        StringBuilder result = new StringBuilder(Math.min(value.length(), maxLength));
        for (int offset = 0; offset < value.length(); ) {
            int codePoint = value.codePointAt(offset);
            offset += Character.charCount(codePoint);
            if (Character.isISOControl(codePoint)) continue;
            if (result.length() + Character.charCount(codePoint) > maxLength) break;
            result.appendCodePoint(codePoint);
        }
        return result.toString().trim().replaceAll("\\s+", " ");
    }

    public record Snapshot(
            String identifier,
            String device,
            String browser,
            String platform,
            String requestIp) {}
}
