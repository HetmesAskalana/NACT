package com.unacas.nact.agent;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.notification.NotificationService;
import com.unacas.nact.notification.SecurityAlertReason;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.protocol.NactProtocolRegistry;
import com.unacas.nact.task.TaskService;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

@org.springframework.stereotype.Service
public class AgentAuth {
    static final int MAX_BODY_BYTES = 65_536;

    private final JdbcTemplate jdbc;
    private final int windowSeconds;
    private final int nonceTtl;
    private final PkiService pki;
    private final NactProtocolRegistry protocols;
    private final RequestRateLimiter rateLimiter;
    private final AuditService audit;
    private final NotificationService notifications;
    private final TransactionTemplate nonceTransactions;
    private final TransactionTemplate securityAlertTransactions;

    public AgentAuth(
            JdbcTemplate jdbc,
            @Value("${nact.pki.timestamp-window-seconds}") int windowSeconds,
            @Value("${nact.pki.nonce-ttl-seconds}") int nonceTtl,
            PkiService pki,
            NactProtocolRegistry protocols,
            RequestRateLimiter rateLimiter,
            AuditService audit,
            NotificationService notifications,
            PlatformTransactionManager transactionManager) {

        if (windowSeconds < 1 || nonceTtl < 2L * windowSeconds) {
            throw new IllegalStateException(
                    "nact.pki.nonce-ttl-seconds (" + nonceTtl
                            + ") must be at least twice nact.pki.timestamp-window-seconds ("
                            + windowSeconds + ") to prevent replay after nonce expiry.");
        }
        this.jdbc = jdbc;
        this.windowSeconds = windowSeconds;
        this.nonceTtl = nonceTtl;
        this.pki = pki;
        this.protocols = protocols;
        this.rateLimiter = rateLimiter;
        this.audit = audit;
        this.notifications = notifications;
        this.nonceTransactions = new TransactionTemplate(transactionManager);
        this.nonceTransactions.setPropagationBehavior(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.securityAlertTransactions = new TransactionTemplate(transactionManager);
        this.securityAlertTransactions.setPropagationBehavior(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public AgentContext verify(HttpServletRequest req, byte[] body) throws Exception {
        if (body.length > MAX_BODY_BYTES) {
            throw new ApiException(
                    HttpStatus.PAYLOAD_TOO_LARGE,
                    "REQUEST_TOO_LARGE",
                    "Agent request body must not exceed 64 KiB.");
        }
        String sourceIp = rateLimiter.clientAddress(req);
        rateLimiter.check(
                "agent-ip",
                sourceIp,
                600,
                Duration.ofMinutes(1));
        int protocolVersion = protocolVersion(req).number();
        String signatureAlgorithm = header(req, "X-NACT-Signature-Alg", 32);
        if (!"Ed25519".equals(signatureAlgorithm)) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED,
                    "UNSUPPORTED_SIGNATURE_ALGORITHM",
                    "Agent task requests support only Ed25519 signatures.");
        }
        String taskKey = header(req, "X-NACT-Task", 64);
        if (!taskKey.matches("[A-Za-z0-9_-]{1,64}")) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_TASK_ID", "Invalid task identifier format.");
        }
        String fp = header(req, "X-NACT-Cert-Fingerprint", 128);
        if (!fp.matches("sha256:[0-9a-f]{64}")) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "BAD_CERTIFICATE", "Invalid task credential fingerprint format.");
        }
        Map<String, Object> cert = jdbc.query(
                "SELECT tc.id,tc.task_id,tc.issuer_id,tc.cert_fingerprint,tc.public_key_pem,tc.not_before,tc.not_after,tc.status,t.task_key,t.status task_status,t.user_id,ci.status issuer_status,ci.trusted issuer_trusted FROM task_certificates tc JOIN tasks t ON t.id=tc.task_id JOIN ca_issuers ci ON ci.id=tc.issuer_id WHERE t.task_key=? AND tc.cert_fingerprint=?",
                rs -> rs.next() ? AuthService.row(rs) : null,
                taskKey,
                fp);
        if (cert == null) {
            String closedTaskStatus = jdbc.query(
                    "SELECT status FROM tasks WHERE task_key=?",
                    rs -> rs.next() ? rs.getString(1) : null,
                    taskKey);
            if ("CONFIRMED_DONE".equals(closedTaskStatus))
                throw new ApiException(HttpStatus.CONFLICT, "TASK_CONFIRMED_DONE", "The task was confirmed complete by the user and its credentials were revoked.");
            if ("CANCELLED".equals(closedTaskStatus) || "EXPIRED".equals(closedTaskStatus))
                throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed and cannot accept Agent requests.");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_CERTIFICATE", "Task credential not found.");
        }

        OffsetDateTime ts;
        try {
            ts = OffsetDateTime.parse(header(req, "X-NACT-Timestamp", 64));
        } catch (DateTimeParseException e) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "INVALID_TIMESTAMP", "Invalid request timestamp format.");
        }
        if (Math.abs(Duration.between(OffsetDateTime.now(), ts).toSeconds()) > windowSeconds) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "TIMESTAMP_OUT_OF_WINDOW", "The request timestamp is outside the allowed time window.");
        }
        String nonce = header(req, "X-NACT-Nonce", 128);
        if (!nonce.matches("[A-Za-z0-9_-]{16,128}")) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_NONCE", "Invalid request nonce format.");
        }

        String bodyHash = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(body));
        String suppliedBodyHash = header(req, "X-NACT-Body-SHA256", 64);
        if (!MessageDigest.isEqual(
                bodyHash.getBytes(StandardCharsets.US_ASCII),
                suppliedBodyHash.getBytes(StandardCharsets.US_ASCII)))
            throw signatureFailure(req, taskKey, fp, "BAD_BODY_HASH", "Request body digest mismatch.");
        String canonical = canonical(req, bodyHash);
        PublicKey pub = KeyFactory.getInstance("Ed25519")
                .generatePublic(new X509EncodedKeySpec(
                        PkiService.readPem((String) cert.get("public_key_pem"))));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(pub);
        sig.update(canonical.getBytes(StandardCharsets.UTF_8));
        byte[] signatureBytes;
        try {
            signatureBytes = Base64.getUrlDecoder().decode(header(req, "X-NACT-Signature", 512));
        } catch (IllegalArgumentException e) {
            throw signatureFailure(req, taskKey, fp, "BAD_SIGNATURE", "Invalid signature encoding.");
        }
        boolean valid;
        try {
            valid = sig.verify(signatureBytes);
        } catch (SignatureException e) {
            valid = false;
        }
        if (!valid) {
            throw signatureFailure(req, taskKey, fp, "BAD_SIGNATURE", "Signature verification failed.");
        }

        rateLimiter.check("agent-task", taskKey, 600, Duration.ofMinutes(1));
        rateLimiter.check("agent-certificate", fp, 300, Duration.ofMinutes(1));

        try {
            consumeNonce(fp, nonce);
        } catch (DuplicateKeyException error) {
            audit.logSecurityFailure(
                    "AGENT_NONCE_REPLAY",
                    "TASK",
                    taskKey,
                    req,
                    "cert_fingerprint=" + fp);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "NONCE_REPLAY", "Duplicate nonce rejected.");
        }

        return new AgentContext(
                ((Number) cert.get("task_id")).longValue(),
                taskKey,
                ((Number) cert.get("user_id")).longValue(),
                ((Number) cert.get("id")).longValue(),
                fp,
                bodyHash,
                protocolVersion,
                sourceIp);
    }

    public void enforceCredentialPolicy(
            HttpServletRequest req,
            AgentContext context,
            boolean rotate,
            String eventType) {
        Map<String, Object> cert = jdbc.query(
                "SELECT tc.id,tc.task_id,tc.issuer_id,tc.cert_fingerprint,tc.not_before,tc.not_after,tc.status,t.status task_status,ci.status issuer_status,ci.trusted issuer_trusted FROM task_certificates tc JOIN tasks t ON t.id=tc.task_id JOIN ca_issuers ci ON ci.id=tc.issuer_id WHERE tc.id=? AND tc.task_id=? AND tc.cert_fingerprint=?",
                result -> result.next() ? AuthService.row(result) : null,
                context.certId(),
                context.taskId(),
                context.certFingerprint());
        if (cert == null) {
            String taskStatus = jdbc.query(
                    "SELECT status FROM tasks WHERE id=?",
                    result -> result.next() ? result.getString(1) : null,
                    context.taskId());
            throw missingCredential(taskStatus);
        }
        enforceCredentialPolicy(req, context, rotate, eventType, cert);
    }

    public void enforceCredentialPolicyLocked(
            HttpServletRequest req,
            AgentContext context,
            boolean rotate,
            String eventType,
            String lockedTaskStatus) {
        Map<String, Object> cert = jdbc.query("""
                SELECT tc.id,tc.task_id,tc.issuer_id,tc.cert_fingerprint,
                    tc.not_before,tc.not_after,tc.status,
                    ci.status issuer_status,ci.trusted issuer_trusted
                FROM task_certificates tc
                JOIN ca_issuers ci ON ci.id=tc.issuer_id
                WHERE tc.id=? AND tc.task_id=? AND tc.cert_fingerprint=?
                FOR UPDATE
                """,
                result -> result.next() ? AuthService.row(result) : null,
                context.certId(),
                context.taskId(),
                context.certFingerprint());
        if (cert == null) throw missingCredential(lockedTaskStatus);
        cert.put("task_status", lockedTaskStatus);
        enforceCredentialPolicy(req, context, rotate, eventType, cert);
    }

    private void enforceCredentialPolicy(
            HttpServletRequest req,
            AgentContext context,
            boolean rotate,
            String eventType,
            Map<String, Object> cert) {

        LocalDateTime now = LocalDateTime.now();
        String taskStatus = (String) cert.get("task_status");
        if ("CONFIRMED_DONE".equals(taskStatus))
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CONFIRMED_DONE", "The task was confirmed complete by the user and its credentials were revoked.");
        if ("CANCELLED".equals(taskStatus) || "EXPIRED".equals(taskStatus))
            throw new ApiException(HttpStatus.CONFLICT, "TASK_CLOSED", "The task is closed and cannot accept Agent requests.");
        String certStatus = (String) cert.get("status");
        boolean revoked = "REVOKED".equals(certStatus);
        boolean superseded =
                "SUPERSEDED".equals(certStatus) || "EXPIRED_SUPERSEDED".equals(certStatus);
        if (!revoked && !superseded && !"ACTIVE".equals(certStatus))
            throw new ApiException(HttpStatus.CONFLICT, "CERT_NOT_ACTIVE", "The task credential is inactive.");
        LocalDateTime notBefore = asLocalDateTime(cert.get("not_before"));
        if (notBefore.isAfter(now)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "CERT_NOT_YET_VALID", "The task credential is not valid yet.");
        }
        LocalDateTime notAfter = asLocalDateTime(cert.get("not_after"));
        String issuerStatus = String.valueOf(cert.get("issuer_status"));
        boolean issuerTrusted = Boolean.TRUE.equals(cert.get("issuer_trusted"));
        if (!Set.of("ACTIVE", "HISTORICAL").contains(issuerStatus)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "ISSUER_NOT_ACTIVE",
                    "The credential issuer lifecycle state does not allow Agent requests.");
        }
        if (!revoked && issuerTrusted && !rotate) {
            String rotationReason = null;
            if (superseded) {
                rotationReason = "CREDENTIAL_SUPERSEDED";
            } else if (!notAfter.isAfter(now)) {
                rotationReason = "CERT_EXPIRED";
            } else if (!"ACTIVE".equals(issuerStatus)) {
                rotationReason = "ISSUER_HISTORICAL";
            } else if (Duration.between(now, notAfter).toDays() <= pki.renewBeforeDays()) {
                rotationReason = "CERT_RENEWAL_WINDOW";
            }
            if (rotationReason != null) throw rotationRequired(rotationReason);
        }
        if (!revoked
                && issuerTrusted
                && rotate
                && notAfter.plusDays(pki.expiredGraceDays()).isBefore(now)) {
            throw new ApiException(HttpStatus.CONFLICT, "CERT_EXPIRED", "The credential is beyond its rotation grace period.");
        }
        if (revoked) {
            if (!rotate && securityAlertEligible(taskStatus, eventType)) {
                queueSecurityAlert(
                        cert,
                        context.certFingerprint(),
                        context.sourceIp(),
                        eventType,
                        SecurityAlertReason.TASK_CREDENTIAL_REVOKED);
            }
            audit.logSecurityFailure(
                    "AGENT_REVOKED_CREDENTIAL_REJECTED",
                    "TASK",
                    context.taskKey(),
                    req,
                    "cert_fingerprint=" + context.certFingerprint()
                            + ",issuer_id=" + cert.get("issuer_id")
                            + ",event_type=" + eventType + ",rotate=" + rotate);
            throw revokedCredential();
        }
        if (!issuerTrusted) {
            if (!rotate && securityAlertEligible(taskStatus, eventType)) {
                queueSecurityAlert(
                        cert,
                        context.certFingerprint(),
                        context.sourceIp(),
                        eventType,
                        SecurityAlertReason.ISSUER_NOT_TRUSTED);
            }
            audit.logSecurityFailure(
                    "AGENT_UNTRUSTED_ISSUER_REJECTED",
                    "TASK",
                    context.taskKey(),
                    req,
                    "cert_fingerprint=" + context.certFingerprint()
                            + ",issuer_id=" + cert.get("issuer_id")
                            + ",event_type=" + eventType + ",rotate=" + rotate);
            throw untrustedIssuer();
        }
    }

    private ApiException missingCredential(String taskStatus) {
        if ("CONFIRMED_DONE".equals(taskStatus)) {
            return new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CONFIRMED_DONE",
                    "The task was confirmed complete by the user and its credentials were revoked.");
        }
        if ("CANCELLED".equals(taskStatus) || "EXPIRED".equals(taskStatus)) {
            return new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CLOSED",
                    "The task is closed and cannot accept Agent requests.");
        }
        return new ApiException(
                HttpStatus.UNAUTHORIZED, "BAD_CERTIFICATE", "Task credential not found.");
    }

    private boolean securityAlertEligible(String taskStatus, String eventType) {
        return !"STATUS_CHECKED".equals(eventType)
                && TaskService.canAcceptAgentRequest(taskStatus, eventType);
    }

    void consumeNonce(String fingerprint, String nonce) {
        nonceTransactions.executeWithoutResult(transaction -> {
            LocalDateTime now = LocalDateTime.now();
            jdbc.update(
                    "INSERT INTO request_nonces(cert_fingerprint,nonce,created_at,expires_at) VALUES(?,?,?,?)",
                    fingerprint,
                    nonce,
                    now,
                    now.plusSeconds(nonceTtl));
        });
    }

    public String canonical(HttpServletRequest req, String bodyHash) {
        NactProtocolRegistry.AgentVersion protocol = protocolVersion(req);
        String path = URI.create(req.getRequestURI()).getRawPath();
        String query = req.getQueryString() == null ? "" : req.getQueryString();
        List<String> fields = new ArrayList<>();
        fields.addAll(List.of(
                req.getMethod(),
                path,
                query,
                header(req, "Host", 255),
                Optional.ofNullable(req.getContentType()).orElse(""),
                header(req, "X-NACT-Task", 64),
                header(req, "X-NACT-Cert-Fingerprint", 128),
                header(req, "X-NACT-Timestamp", 64),
                header(req, "X-NACT-Nonce", 128),
                bodyHash));
        if (protocol.messageReceipts()) {
            String receipt = Objects.toString(req.getHeader("X-NACT-Message-Ack"), "");
            if (!receipt.isEmpty() && !receipt.matches("[1-9][0-9]{0,18}\\.[A-Za-z0-9_-]{43}")) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_MESSAGE_RECEIPT",
                        "Invalid message receipt format.");
            }
            fields.add(receipt);
        }
        return protocol.canonical(fields);
    }

    public String header(HttpServletRequest req, String name) {
        return header(req, name, 1024);
    }

    public String header(HttpServletRequest req, String name, int maxLength) {
        String value = req.getHeader(name);
        if (value == null || value.isBlank())
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MISSING_HEADER", "Missing request header " + name + ".");
        if (value.length() > maxLength)
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_HEADER", "Request header " + name + " is too long.");
        return value;
    }

    private NactProtocolRegistry.AgentVersion protocolVersion(HttpServletRequest req) {
        String value = header(req, "X-NACT-Version", 8);
        try {
            int version = Integer.parseInt(value);
            return protocols.agentVersion(version).orElseThrow(NumberFormatException::new);
        } catch (NumberFormatException ignored) {
        }
        throw new ApiException(
                HttpStatus.UNAUTHORIZED,
                "UNSUPPORTED_PROTOCOL_VERSION",
                "Unsupported NACT Client protocol version.");
    }

    private LocalDateTime asLocalDateTime(Object value) {
        if (value instanceof LocalDateTime time) return time;
        if (value instanceof Timestamp timestamp) return timestamp.toLocalDateTime();
        return LocalDateTime.parse(String.valueOf(value).replace(" ", "T"));
    }

    private ApiException signatureFailure(
            HttpServletRequest request,
            String taskKey,
            String fingerprint,
            String code,
            String message) {
        audit.logSecurityFailure(
                "AGENT_SIGNATURE_REJECTED",
                "TASK",
                taskKey,
                request,
                "code=" + code + ",cert_fingerprint=" + fingerprint);
        return new ApiException(HttpStatus.UNAUTHORIZED, code, message);
    }

    private ApiException rotationRequired(String reason) {
        return new ApiException(
                HttpStatus.CONFLICT,
                "CREDENTIAL_ROTATION_REQUIRED",
                "Credential rotation is required.",
                Map.of(
                        "action", "ROTATE_CREDENTIAL",
                        "rotate_endpoint", "/api/agent/credential/rotate",
                        "retry_original_request", true,
                        "reason", reason));
    }

    private ApiException untrustedIssuer() {
        return new ApiException(
                HttpStatus.CONFLICT,
                "ISSUER_NOT_TRUSTED",
                "The task credential issuer is marked untrusted. Download a new task package, replace the entire .nact directory in the workspace, and continue normal work. Credential rotation is unavailable for this package.",
                Map.of(
                        "action", "REPLACE_TASK_PACKAGE",
                        "replacement_scope", ".nact",
                        "retry_original_request", false,
                        "rotate_available", false,
                        "reason", "ISSUER_MARKED_UNTRUSTED"));
    }

    private ApiException revokedCredential() {
        return new ApiException(
                HttpStatus.CONFLICT,
                "CERT_REVOKED",
                "This task credential was revoked for security. Download a new task package, replace the entire .nact directory in the workspace, and continue normal work. Credential rotation is unavailable for this package.",
                Map.of(
                        "action", "REPLACE_TASK_PACKAGE",
                        "replacement_scope", ".nact",
                        "retry_original_request", false,
                        "rotate_available", false,
                        "reason", "TASK_CREDENTIAL_REVOKED"));
    }

    private void queueSecurityAlert(
            Map<String, Object> cert,
            String fingerprint,
            String sourceIp,
            String eventType,
            SecurityAlertReason reason) {
        try {
            securityAlertTransactions.executeWithoutResult(transaction ->
                    notifications.queueSecurityInterceptAlert(
                            ((Number) cert.get("task_id")).longValue(),
                            ((Number) cert.get("issuer_id")).longValue(),
                            ((Number) cert.get("id")).longValue(),
                            fingerprint,
                            sourceIp,
                            eventType,
                            reason));
        } catch (RuntimeException error) {
            System.err.println(
                    "NACT security notification queue failed: "
                            + error.getClass().getSimpleName());
        }
    }
}
