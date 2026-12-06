package com.unacas.nact.auth;

import java.util.Locale;
import java.util.Map;

public final class UserLocale {
    private static final Map<String, String> ALIASES = Map.ofEntries(
            Map.entry("zh", "zh"),
            Map.entry("zh-cn", "zh"),
            Map.entry("zh-hans", "zh"),
            Map.entry("en", "en"),
            Map.entry("en-us", "en"),
            Map.entry("en-gb", "en"),
            Map.entry("ja", "ja"),
            Map.entry("ja-jp", "ja"));

    private UserLocale() {}

    public static String normalize(Object value) {
        if (value == null) return null;
        String locale = String.valueOf(value).trim().toLowerCase(Locale.ROOT);
        return ALIASES.get(locale);
    }

    public static String orDefault(Object value) {
        String locale = normalize(value);
        return locale == null ? "en" : locale;
    }
}
