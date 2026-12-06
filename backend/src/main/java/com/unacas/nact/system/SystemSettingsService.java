package com.unacas.nact.system;

import java.time.LocalDateTime;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;

@org.springframework.stereotype.Service
public class SystemSettingsService {
    private final JdbcTemplate jdbc;

    public SystemSettingsService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public String get(String key, String fallback) {
        String value = jdbc.query(
                "SELECT setting_value FROM system_settings WHERE setting_key=?",
                rs -> rs.next() ? rs.getString(1) : null,
                key);
        return value == null || value.isBlank() ? fallback : value;
    }

    public boolean bool(String key, boolean fallback) {
        return Boolean.parseBoolean(get(key, String.valueOf(fallback)));
    }

    public int integer(String key, int fallback) {
        try {
            return Integer.parseInt(get(key, String.valueOf(fallback)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public void put(String key, Object value, long updatedBy) {
        jdbc.update(
                """
        INSERT INTO system_settings(setting_key,setting_value,updated_by,updated_at) VALUES(?,?,?,?)
        ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value),updated_by=VALUES(updated_by),updated_at=VALUES(updated_at)
        """,
                key,
                value == null ? "" : String.valueOf(value),
                updatedBy,
                LocalDateTime.now());
    }

    public Map<String, String> allByPrefix(String prefix) {
        Map<String, String> values = new LinkedHashMap<>();
        jdbc.query(
                "SELECT setting_key,setting_value FROM system_settings WHERE setting_key LIKE ? ORDER BY setting_key",
                rs -> {
                    values.put(rs.getString(1), rs.getString(2));
                },
                prefix + "%");
        return values;
    }
}
