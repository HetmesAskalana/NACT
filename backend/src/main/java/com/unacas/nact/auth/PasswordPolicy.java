package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

public final class PasswordPolicy {
    private static final int MIN_CHARACTERS = 8;
    private static final int MAX_UTF8_BYTES = 72;
    private static final Pattern VISIBLE_ASCII = Pattern.compile("^[\\x21-\\x7e]+$");
    private static final Pattern LETTER = Pattern.compile("[A-Za-z]");
    private static final Pattern NUMBER = Pattern.compile("[0-9]");

    private PasswordPolicy() {}

    public static void validate(String password) {
        if (password == null) {
            throw weakPassword();
        }
        if (!supportedLength(password)) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "PASSWORD_TOO_LONG",
                    "Password must be no more than 72 characters.");
        }
        if (password.length() < MIN_CHARACTERS
                || !VISIBLE_ASCII.matcher(password).matches()
                || !LETTER.matcher(password).find()
                || !NUMBER.matcher(password).find()) {
            throw weakPassword();
        }
    }

    private static ApiException weakPassword() {
        return new ApiException(
                HttpStatus.BAD_REQUEST,
                "WEAK_PASSWORD",
                "Password must be 8 to 72 characters, include a letter and a number, "
                        + "and contain only visible ASCII characters.");
    }

    public static boolean supportedLength(String password) {
        return password != null
                && password.getBytes(StandardCharsets.UTF_8).length <= MAX_UTF8_BYTES;
    }
}
