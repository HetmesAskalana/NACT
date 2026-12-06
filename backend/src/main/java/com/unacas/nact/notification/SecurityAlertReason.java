package com.unacas.nact.notification;

public enum SecurityAlertReason {
    ISSUER_NOT_TRUSTED,
    TASK_CREDENTIAL_REVOKED;

    public static SecurityAlertReason from(Object value) {
        try {
            return value == null
                    ? ISSUER_NOT_TRUSTED
                    : valueOf(String.valueOf(value));
        } catch (IllegalArgumentException ignored) {
            return ISSUER_NOT_TRUSTED;
        }
    }
}
