package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import java.util.Objects;
import org.springframework.http.HttpStatus;

public final class AccountValidation {
    private static final String USERNAME_PATTERN = "[A-Za-z0-9_\\-]{3,64}";
    private static final String EMAIL_PATTERN = "^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$";

    private AccountValidation() {}

    public static String username(Object value) {
        String username = Objects.toString(value, "").trim();
        if (!username.matches(USERNAME_PATTERN)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_USERNAME",
                    "Username must be 3-64 characters and contain only letters, numbers, underscores, or hyphens.");
        }
        return username;
    }

    public static String email(Object value) {
        String email = Objects.toString(value, "").trim();
        if (email.length() > 255 || !email.matches(EMAIL_PATTERN)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_EMAIL",
                    "Invalid email address format.");
        }
        return email;
    }

    public static String displayName(Object value, String fallbackUsername) {
        String displayName = Objects.toString(value, "").trim();
        if (displayName.isBlank()) displayName = fallbackUsername;
        if (displayName.length() > 128
                || displayName.chars().anyMatch(Character::isISOControl)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_DISPLAY_NAME",
                    "Display name must not exceed 128 characters or contain control characters.");
        }
        return displayName;
    }
}
