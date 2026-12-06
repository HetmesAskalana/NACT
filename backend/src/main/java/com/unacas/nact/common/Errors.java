package com.unacas.nact.common;

import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;
import org.springframework.web.context.request.async.AsyncRequestTimeoutException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class Errors {
    @ExceptionHandler(ApiException.class)
    public ResponseEntity<Map<String, Object>> api(ApiException e) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accepted", false);
        body.put("code", e.code);
        body.put("message", e.getMessage());
        e.details.forEach(body::putIfAbsent);
        return ResponseEntity.status(e.status).body(body);
    }

    @ExceptionHandler({
        HttpMessageNotReadableException.class,
        MethodArgumentTypeMismatchException.class,
        MissingServletRequestParameterException.class,
        MissingRequestHeaderException.class
    })
    public ResponseEntity<Map<String, Object>> invalidRequest(Exception e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of(
                        "accepted", false,
                        "code", "INVALID_REQUEST",
                        "message", "The request body or parameters are invalid."));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> notFound(NoResourceFoundException e) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of(
                        "accepted", false,
                        "code", "NOT_FOUND",
                        "message", "The requested resource was not found."));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> methodNotAllowed(
            HttpRequestMethodNotSupportedException e) {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
                .body(Map.of(
                        "accepted", false,
                        "code", "METHOD_NOT_ALLOWED",
                        "message", "The request method is not supported for this resource."));
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> unsupportedMediaType(
            HttpMediaTypeNotSupportedException e) {
        return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE)
                .body(Map.of(
                        "accepted", false,
                        "code", "UNSUPPORTED_MEDIA_TYPE",
                        "message", "The request content type is not supported."));
    }

    @ExceptionHandler({
        AsyncRequestTimeoutException.class,
        AsyncRequestNotUsableException.class
    })
    public void asyncConnectionClosed(Exception ignored) {}

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> all(Exception e) {
        if (DatabaseConflicts.isConflict(e)) {
            return api(new ApiException(HttpStatus.CONFLICT, "TRANSACTION_CONFLICT",
                    "Another request changed the same data. Refresh and try again."));
        }
        StackTraceElement[] trace = e.getStackTrace();
        System.err.println("NACT internal error: " + e.getClass().getName()
                + (trace.length == 0 ? "" : " at " + trace[0]));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accepted", false);
        body.put("code", "INTERNAL_ERROR");
        body.put("message", "Internal server error.");
        return ResponseEntity.status(500).body(body);
    }
}
