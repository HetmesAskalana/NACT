package com.unacas.nact.common;

import java.sql.SQLException;
import org.springframework.dao.ConcurrencyFailureException;

public final class DatabaseConflicts {
    private DatabaseConflicts() {}

    public static boolean isConflict(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConcurrencyFailureException) return true;
            if (cause instanceof SQLException sql
                    && (sql.getErrorCode() == 1020 || "40001".equals(sql.getSQLState()))) return true;
        }
        return false;
    }
}
