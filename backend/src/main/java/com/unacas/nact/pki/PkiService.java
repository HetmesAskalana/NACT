package com.unacas.nact.pki;

import com.unacas.nact.auth.AuthService;
import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.protocol.NactProtocolRegistry;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.beans.factory.annotation.Value;
import jakarta.annotation.PreDestroy;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import java.util.concurrent.Callable;

@org.springframework.stereotype.Service
public class PkiService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String UNINITIALIZED_RESPONSE_KEY = "UNINITIALIZED";
    private static final Set<String> OPEN_TASK_STATUSES =
            Set.of(
                    "CREATED",
                    "RUNNING",
                    "NEED_USER_ACTION",
                    "BLOCKED",
                    "PENDING_CONFIRMATION",
                    "FAILED");
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> PRIVATE_FILE_PERMISSIONS =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
    private static final Set<PosixFilePermission> PUBLIC_FILE_PERMISSIONS =
            EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.GROUP_READ,
                    PosixFilePermission.OTHERS_READ);

    private final JdbcTemplate jdbc;
    private final AuditService audit;
    private final NactProtocolRegistry protocols;
    private final TransactionTemplate transactions;
    private final TransactionTemplate responseKeyInitialization;
    private final int validityDays;
    private final int renewBeforeDays;
    private final int expiredGraceDays;
    private final String storagePath;
    private final String mode;
    private final String customCertPath;
    private final String customKeyPath;
    private final String customKeyPassword;
    private final String customChainPath;
    private final int caExpiryWarningDays;

    private final long issuerCheckMaxDelayMs;
    private final ScheduledExecutorService issuerScheduler =
            Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "nact-pki-issuer-scheduler");
                thread.setDaemon(true);
                return thread;
            });
    private volatile ScheduledFuture<?> issuerCheckFuture;
    private volatile int issuerCheckFailures;

    public PkiService(
            JdbcTemplate jdbc,
            AuditService audit,
            NactProtocolRegistry protocols,
            PlatformTransactionManager transactionManager,
            @Value("${nact.pki.client-validity-days}") int validityDays,
            @Value("${nact.pki.renew-before-days}") int renewBeforeDays,
            @Value("${nact.pki.expired-rotation-grace-days}") int expiredGraceDays,
            @Value("${nact.pki.self-managed-storage-path}") String storagePath,
            @Value("${nact.pki.mode}") String mode,
            @Value("${nact.pki.custom-cert-path:}") String customCertPath,
            @Value("${nact.pki.custom-key-path:}") String customKeyPath,
            @Value("${nact.pki.custom-key-password:}") String customKeyPassword,
            @Value("${nact.pki.custom-chain-path:}") String customChainPath,
            @Value("${nact.pki.ca-expiry-warning-days:30}") int caExpiryWarningDays,
            @Value("${nact.pki.issuer-check-max-delay-ms:21600000}") long issuerCheckMaxDelayMs) {
        this.issuerCheckMaxDelayMs = Math.max(60_000L, issuerCheckMaxDelayMs);
        this.jdbc = jdbc;
        this.audit = audit;
        this.protocols = protocols;
        this.transactions = new TransactionTemplate(transactionManager);
        this.responseKeyInitialization = new TransactionTemplate(transactionManager);
        this.responseKeyInitialization.setPropagationBehavior(
                org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.responseKeyInitialization.setIsolationLevel(
                org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
        this.validityDays = validityDays;
        this.renewBeforeDays = renewBeforeDays;
        this.expiredGraceDays = expiredGraceDays;
        this.storagePath = storagePath;
        this.mode = mode;
        this.customCertPath = customCertPath;
        this.customKeyPath = customKeyPath;
        this.customKeyPassword = customKeyPassword;
        this.customChainPath = customChainPath;
        this.caExpiryWarningDays = caExpiryWarningDays;
        validateConfiguration();
    }

    public Map<String, Object> ensureActiveIssuer() throws Exception {
        return issuerTransaction(this::ensureActiveIssuerLocked);
    }

    private <T> T issuerTransaction(Callable<T> action) {
        return transactions.execute(transaction -> {
            jdbc.queryForList("SELECT id FROM ca_issuers WHERE status='ACTIVE' ORDER BY id FOR UPDATE");
            try {
                return action.call();
            } catch (RuntimeException error) {
                throw error;
            } catch (Exception error) {
                throw new IllegalStateException("CA maintenance failed: " + safeError(error), error);
            }
        });
    }

    private Map<String, Object> ensureActiveIssuerLocked() throws Exception {
        PkiKeySupport.ensureProvider();
        validateConfiguredMode();
        Map<String, Object> custom = loadCustomIssuerIfConfigured();
        if (custom != null) return custom;

        Map<String, Object> issuer = activeIssuer();
        if (issuer != null && !Boolean.TRUE.equals(issuer.get("trusted"))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CA_ISSUER_UNTRUSTED",
                    "The active CA is marked untrusted and cannot issue task credentials.");
        }
        if (issuer != null
                && "SELF_MANAGED_CA".equals(String.valueOf(issuer.get("mode")))
                && issuerTimeValid(issuer, LocalDateTime.now())
                && !issuerExpiresWithin(issuer, caExpiryWarningDays, LocalDateTime.now())) {
            try {
                ensureSelfManagedIssuerKey(issuer);
                return issuer;
            } catch (Exception e) {
                System.err.println("NACT self-managed issuer material is unusable; rotating issuer: "
                        + safeError(e));
            }
        }
        return generateSelfManagedIssuer();
    }

    private void validateConfiguredMode() {
        if (!"AUTO".equalsIgnoreCase(mode)
                && !"CUSTOM_CA".equalsIgnoreCase(mode)
                && !"SELF_MANAGED_CA".equalsIgnoreCase(mode)) {
            throw new IllegalStateException(
                    "Invalid NACT_PKI_MODE. Supported values: AUTO, CUSTOM_CA, SELF_MANAGED_CA.");
        }
    }

    private Map<String, Object> generateSelfManagedIssuer() throws Exception {
        Map<String, Object> superseded = activeIssuer();
        ensureStorageDirectory();
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime notBefore = now.minusMinutes(1);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair rootKeyPair = generator.generateKeyPair();
        KeyPair issuerKeyPair = generator.generateKeyPair();
        String rootName = "CN=NACT Self Managed Root CA";
        X509Certificate rootCertificate = certificate(
                new X500Name(rootName),
                rootName,
                rootKeyPair.getPublic(),
                rootKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                notBefore,
                now.plusDays(3650),
                true,
                1,
                positiveSerial(128));
        X509Certificate issuerCertificate = certificate(
                subjectName(rootCertificate),
                "CN=NACT Self Managed Issuing CA",
                issuerKeyPair.getPublic(),
                rootKeyPair.getPublic(),
                rootKeyPair.getPrivate(),
                notBefore,
                now.plusDays(730),
                true,
                0,
                positiveSerial(128));
        PkiKeySupport.validateIssuer(issuerCertificate, issuerKeyPair.getPrivate());

        String rootPem = pem("CERTIFICATE", rootCertificate.getEncoded());
        String issuerPem = pem("CERTIFICATE", issuerCertificate.getEncoded());
        String chainPem = issuerPem + "\n" + rootPem;
        String fingerprint = PkiKeySupport.fingerprint(issuerCertificate);
        String issuerKeyId = "issuer_"
                + fingerprint.substring("sha256:".length(), "sha256:".length() + 16);
        Path issuerDirectory = selfManagedIssuerDirectory(issuerKeyId);
        ensurePrivateDirectory(issuerDirectory);
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    writeCurrentPublicCertificates(rootPem, issuerPem, chainPem);
                    removeLegacyPrivateKeys();
                    if (superseded != null) {
                        deleteSelfManagedIssuerKey(String.valueOf(superseded.get("issuer_key_id")));
                    }
                } catch (Exception error) {
                    System.err.println("NACT committed CA file cleanup failed: " + safeError(error));
                }
            }

            @Override
            public void afterCompletion(int status) {
                if (status != STATUS_ROLLED_BACK) return;
                try (var files = Files.list(issuerDirectory)) {
                    for (Path file : files.toList()) Files.deleteIfExists(file);
                    Files.deleteIfExists(issuerDirectory);
                } catch (Exception error) {
                    System.err.println("NACT rolled-back CA file cleanup failed: " + safeError(error));
                }
            }
        });
        writePrivateFile(
                issuerDirectory.resolve("issuing-ca.key"),
                pem("PRIVATE KEY", issuerKeyPair.getPrivate().getEncoded()));
        writePublicFile(issuerDirectory.resolve("issuing-ca.crt"), issuerPem);
        writePublicFile(issuerDirectory.resolve("ca-chain.crt"), chainPem);
        writePublicFile(issuerDirectory.resolve("root-ca.crt"), rootPem);

        activateIssuer(new IssuerMaterial(
                issuerKeyId,
                issuerCertificate,
                fingerprint,
                issuerPem,
                chainPem,
                "SELF_MANAGED_CA"));
        return activeIssuer();
    }

    public Map<String, Object> activeIssuer() {
        return jdbc.query(
                "SELECT * FROM ca_issuers WHERE status='ACTIVE' ORDER BY id DESC LIMIT 1"
                        + (TransactionSynchronizationManager.isActualTransactionActive() ? " FOR UPDATE" : ""),
                result -> result.next() ? AuthService.row(result) : null);
    }

    public List<Map<String, Object>> issuerRecords() {
        List<Map<String, Object>> rows = jdbc.queryForList("""
        SELECT ci.*,u.username untrusted_by_username,
            (SELECT COUNT(*) FROM task_certificates tc WHERE tc.issuer_id=ci.id) retained_credential_count,
            (SELECT COUNT(*) FROM task_certificates tc WHERE tc.issuer_id=ci.id AND tc.status='ACTIVE') active_credential_count
        FROM ca_issuers ci
        LEFT JOIN users u ON u.id=ci.untrusted_by
        ORDER BY ci.id DESC
        """);
        List<Map<String, Object>> result = new ArrayList<>(rows.size());
        for (Map<String, Object> row : rows) {
            Map<String, Object> item = new LinkedHashMap<>(row);
            String certificatePem = Objects.toString(item.remove("cert_pem"), "");
            String chainPem = Objects.toString(item.remove("chain_pem"), "");
            try {
                X509Certificate certificate = parseCertificate(certificatePem);
                PkiKeySupport.KeyDetails keyDetails =
                        PkiKeySupport.details(certificate.getPublicKey());
                item.put(
                        "certificate_issuer_dn",
                        certificate.getIssuerX500Principal().getName());
                item.put("key_algorithm", keyDetails.algorithm());
                item.put("key_size_bits", keyDetails.sizeBits());
                item.put("estimated_security_bits", keyDetails.estimatedSecurityBits());
                item.put("bundle_signature_algorithm", keyDetails.signatureAlgorithm());
                item.put("certificate_signature_algorithm", certificate.getSigAlgName());
                item.put("certificate_version", certificate.getVersion());
                List<X509Certificate> chain = chainPem.isBlank()
                        ? List.of(certificate)
                        : PkiKeySupport.parseCertificates(chainPem);
                item.put("chain_certificate_count", chain.size());
                item.put(
                        "chain_root_subject_dn",
                        chain.getLast().getSubjectX500Principal().getName());
                item.put("certificate_parse_error", false);
            } catch (Exception ignored) {
                item.put("certificate_parse_error", true);
            }
            result.add(item);
        }
        return result;
    }

    @Transactional
    public Map<String, Object> updateIssuerTrust(
            long issuerId, boolean trusted, long actorId) {
        Map<String, Object> issuer = jdbc.query(
                "SELECT * FROM ca_issuers WHERE id=? FOR UPDATE",
                result -> result.next() ? AuthService.row(result) : null,
                issuerId);
        if (issuer == null) {
            throw new ApiException(
                    HttpStatus.NOT_FOUND, "ISSUER_NOT_FOUND", "The CA issuer was not found.");
        }
        if (!"HISTORICAL".equals(String.valueOf(issuer.get("status")))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "ISSUER_NOT_HISTORICAL",
                    "Only a historical CA issuer can have its trust state changed.");
        }
        boolean current = Boolean.TRUE.equals(issuer.get("trusted"));
        if (current == trusted) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    trusted ? "ISSUER_ALREADY_TRUSTED" : "ISSUER_ALREADY_UNTRUSTED",
                    trusted
                            ? "The historical CA issuer is already trusted."
                            : "The historical CA issuer is already marked untrusted.");
        }

        LocalDateTime now = LocalDateTime.now();
        int invalidatedLinks = 0;
        if (trusted) {
            jdbc.update(
                    "UPDATE ca_issuers SET trusted=TRUE,untrusted_at=NULL,untrusted_by=NULL WHERE id=?",
                    issuerId);
        } else {
            jdbc.update(
                    "UPDATE ca_issuers SET trusted=FALSE,untrusted_at=?,untrusted_by=? WHERE id=?",
                    now,
                    actorId,
                    issuerId);
            invalidatedLinks = jdbc.update("""
            DELETE FROM task_package_links
            WHERE task_id IN (
                SELECT DISTINCT task_id FROM task_certificates WHERE issuer_id=?
            )
            """, issuerId);
        }
        List<Map<String, Object>> records = issuerRecords();
        Map<String, Object> updated = records.stream()
                .filter(record -> ((Number) record.get("id")).longValue() == issuerId)
                .findFirst()
                .orElseThrow();
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("issuer", updated);
        response.put("invalidated_package_links", invalidatedLinks);
        return response;
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> issue(long taskId) throws Exception {
        lockOpenTaskForCredentialMutation(taskId);
        normalizeDuplicateActiveCredentials(taskId);
        Integer activeCount = jdbc.queryForObject(
                "SELECT COUNT(*) FROM task_certificates WHERE task_id=? AND status='ACTIVE'",
                Integer.class,
                taskId);
        if (activeCount != null && activeCount > 0) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "ACTIVE_CREDENTIAL_EXISTS",
                    "The task already has an active credential.");
        }
        return issueLocked(taskId);
    }

    private Map<String, Object> issueLocked(long taskId) throws Exception {
        Map<String, Object> issuer = ensureActiveIssuer();
        LocalDateTime now = LocalDateTime.now();
        ensureIssuerCanSign(issuer, now);
        PrivateKey issuerPrivateKey = issuerPrivateKey(issuer);
        X509Certificate issuerCertificate = parseCertificate((String) issuer.get("cert_pem"));
        PkiKeySupport.assertPrivateKeyMatches(issuerCertificate.getPublicKey(), issuerPrivateKey);

        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair clientKeyPair = generator.generateKeyPair();
        LocalDateTime notBefore = now.minusMinutes(1);
        LocalDateTime notAfter = minTime(
                now.plusDays(validityDays), signingNotAfter(issuer).minusMinutes(1));
        if (!notAfter.isAfter(now)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CA_EXPIRES_TOO_SOON",
                    "The active CA expires too soon to issue a new task credential.");
        }
        BigInteger serialNumber = positiveSerial(96);
        X509Certificate clientCertificate = certificate(
                subjectName(issuerCertificate),
                "CN=NACT Task " + taskId + ",UID=" + taskId,
                clientKeyPair.getPublic(),
                issuerCertificate.getPublicKey(),
                issuerPrivateKey,
                notBefore,
                notAfter,
                false,
                null,
                serialNumber);
        clientCertificate.verify(issuerCertificate.getPublicKey());
        PkiKeySupport.validateCertificatePath(clientCertificate,
                PkiKeySupport.parseCertificates((String) issuer.get("chain_pem")), new Date());

        String certificatePem = pem("CERTIFICATE", clientCertificate.getEncoded());
        String publicKeyPem = pem("PUBLIC KEY", clientKeyPair.getPublic().getEncoded());
        String privateKeyPem = pem("PRIVATE KEY", clientKeyPair.getPrivate().getEncoded());
        String fingerprint = PkiKeySupport.fingerprint(clientCertificate);
        int bundleVersion = protocols.currentBundleVersion().number();
        jdbc.update(
                "INSERT INTO task_certificates(task_id,issuer_id,cert_serial,cert_fingerprint,cert_pem,public_key_pem,private_key_pem,not_before,not_after,status,bundle_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                taskId,
                issuer.get("id"),
                serialNumber.toString(16),
                fingerprint,
                certificatePem,
                publicKeyPem,
                privateKeyPem,
                notBefore,
                notAfter,
                "ACTIVE",
                bundleVersion,
                now);
        long certId = jdbc.queryForObject(
                "SELECT id FROM task_certificates WHERE cert_fingerprint=?",
                Long.class,
                fingerprint);
        audit.log(
                null,
                "CERT_ISSUE",
                "CERTIFICATE",
                String.valueOf(certId),
                true,
                null,
                "task_id=" + taskId + ",issuer_id=" + issuer.get("id"));

        Map<String, Object> issued = new LinkedHashMap<>();
        issued.put("cert_id", certId);
        issued.put("cert_fingerprint", fingerprint);
        issued.put("cert_pem", certificatePem);
        issued.put("public_key_pem", publicKeyPem);
        issued.put("private_key_pem", privateKeyPem);
        issued.put("issuer_id", ((Number) issuer.get("id")).longValue());
        issued.put("issuer_fingerprint", issuer.get("cert_fingerprint"));
        issued.put("ca_chain", issuer.get("chain_pem"));
        issued.put("not_before", notBefore);
        issued.put("not_after", notAfter);
        issued.put("bundle_version", bundleVersion);
        return issued;
    }

    @Transactional(rollbackFor = Exception.class)
    public CredentialMutation packageCredential(long taskId) throws Exception {
        lockOpenTaskForCredentialMutation(taskId);
        normalizeDuplicateActiveCredentials(taskId);
        Map<String, Object> candidate = activeCredentialForUpdate(taskId);
        if (reusablePackageCredential(candidate)) {
            return new CredentialMutation(
                    packageCredentialPayload(candidate), CredentialMutationOutcome.REUSED);
        }
        return new CredentialMutation(
                replaceActiveCredentialLocked(taskId, candidate),
                CredentialMutationOutcome.ROTATED);
    }

    private Map<String, Object> activeCredentialForUpdate(long taskId) {
        return jdbc.query("""
        SELECT tc.id,tc.task_id,tc.issuer_id,tc.cert_fingerprint,tc.cert_pem,
            tc.public_key_pem,tc.private_key_pem,tc.not_before,tc.not_after,
            tc.bundle_version,tc.status,tc.created_at,
            ci.status issuer_status,ci.trusted issuer_trusted,
            ci.cert_fingerprint issuer_fingerprint,ci.cert_pem issuer_cert_pem,
            ci.chain_pem ca_chain
        FROM task_certificates tc
        JOIN ca_issuers ci ON ci.id=tc.issuer_id
        WHERE tc.task_id=? AND tc.status='ACTIVE'
        ORDER BY tc.created_at DESC,tc.id DESC
        LIMIT 1
        FOR UPDATE
        """, result -> result.next() ? AuthService.row(result) : null, taskId);
    }

    private Map<String, Object> replaceActiveCredentialLocked(
            long taskId, Map<String, Object> candidate) throws Exception {
        Long replacedId = null;
        if (candidate != null) {
            replacedId = ((Number) candidate.get("id")).longValue();
            tombstoneActiveCredential(replacedId, null);
        }
        Map<String, Object> issued = issueLocked(taskId);
        if (replacedId != null) {
            jdbc.update(
                    "UPDATE task_certificates SET superseded_by=? WHERE task_id=? AND (id=? OR superseded_by=?) AND status IN ('SUPERSEDED','EXPIRED_SUPERSEDED')",
                    issued.get("cert_id"),
                    taskId,
                    replacedId,
                    replacedId);
        }
        return issued;
    }

    private boolean reusablePackageCredential(Map<String, Object> candidate) {
        if (candidate == null) return false;
        String privateKeyPem = Objects.toString(candidate.get("private_key_pem"), "").trim();
        if (privateKeyPem.isEmpty()
                || !supportedBundleVersion(candidate.get("bundle_version"))
                || !"ACTIVE".equals(String.valueOf(candidate.get("issuer_status")))
                || !Boolean.TRUE.equals(candidate.get("issuer_trusted"))) {
            return false;
        }
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime notBefore = toLocalDateTime(candidate.get("not_before"));
        LocalDateTime notAfter = toLocalDateTime(candidate.get("not_after"));
        if (notBefore.isAfter(now)
                || !notAfter.isAfter(now)
                || Duration.between(now, notAfter).toDays() <= renewBeforeDays) {
            return false;
        }
        try {
            X509Certificate certificate = parseCertificate(
                    String.valueOf(candidate.get("cert_pem")));
            X509Certificate issuerCertificate = parseCertificate(
                    String.valueOf(candidate.get("issuer_cert_pem")));
            if (!MessageDigest.isEqual(certificate.getPublicKey().getEncoded(),
                    readPem(Objects.toString(candidate.get("public_key_pem"), "")))
                    || Duration.between(notBefore, certificateTime(certificate.getNotBefore())).abs().compareTo(Duration.ofSeconds(2)) > 0
                    || Duration.between(notAfter, certificateTime(certificate.getNotAfter())).abs().compareTo(Duration.ofSeconds(2)) > 0
                    || !PkiKeySupport.fingerprint(issuerCertificate).equals(candidate.get("issuer_fingerprint"))) {
                return false;
            }
            PrivateKey privateKey = PkiKeySupport.readPrivateKey(privateKeyPem, new char[0]);
            PkiKeySupport.assertPrivateKeyMatches(certificate.getPublicKey(), privateKey);
            certificate.verify(issuerCertificate.getPublicKey());
            return Objects.equals(
                    candidate.get("cert_fingerprint"),
                    PkiKeySupport.fingerprint(certificate));
        } catch (Exception error) {
            System.err.println(
                    "NACT stored task credential is unusable; issuing a replacement: "
                            + safeError(error));
            return false;
        }
    }

    private void lockOpenTaskForCredentialMutation(long taskId) {
        Map<String, Object> lockedTask = jdbc.query(
                "SELECT id,status FROM tasks WHERE id=? FOR UPDATE",
                result -> result.next() ? AuthService.row(result) : null,
                taskId);
        if (lockedTask == null) {
            throw new ApiException(HttpStatus.NOT_FOUND, "TASK_NOT_FOUND", "Task not found.");
        }
        String status = String.valueOf(lockedTask.get("status"));
        if ("CONFIRMED_DONE".equals(status)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CONFIRMED_DONE",
                    "The task was confirmed complete by the user and its credentials were revoked.");
        }
        if (!OPEN_TASK_STATUSES.contains(status)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "TASK_CLOSED",
                    "The task is closed and cannot receive a task credential.");
        }
    }

    void normalizeDuplicateActiveCredentials(long taskId) {
        List<Map<String, Object>> active = jdbc.queryForList(
                """
                SELECT tc.id,tc.task_id,tc.issuer_id,tc.cert_fingerprint,tc.cert_pem,
                    tc.public_key_pem,tc.private_key_pem,tc.not_before,tc.not_after,
                    tc.bundle_version,tc.status,tc.created_at,
                    ci.status issuer_status,ci.trusted issuer_trusted,
                    ci.cert_fingerprint issuer_fingerprint,ci.cert_pem issuer_cert_pem,
                    ci.chain_pem ca_chain
                FROM task_certificates tc
                JOIN ca_issuers ci ON ci.id=tc.issuer_id
                WHERE tc.task_id=? AND tc.status='ACTIVE'
                ORDER BY tc.created_at DESC,tc.id DESC
                FOR UPDATE
                """,
                taskId);
        if (active.size() <= 1) return;
        Map<String, Object> canonical = selectCanonicalActiveCredential(
                active, this::reusablePackageCredential);
        long canonicalId = ((Number) canonical.get("id")).longValue();
        for (Map<String, Object> duplicate : active) {
            long duplicateId = ((Number) duplicate.get("id")).longValue();
            if (duplicateId != canonicalId) {
                tombstoneActiveCredential(duplicateId, canonicalId);
            }
        }
    }

    static Map<String, Object> selectCanonicalActiveCredential(
            List<Map<String, Object>> active,
            Predicate<Map<String, Object>> reusable) {
        if (active == null || active.isEmpty()) {
            throw new IllegalArgumentException("At least one active credential is required.");
        }
        List<Map<String, Object>> newestFirst = new ArrayList<>(active);
        newestFirst.sort(PkiService::compareCredentialRecency);
        return newestFirst.stream()
                .filter(PkiService::hasCompleteCredentialMaterial)
                .filter(reusable)
                .findFirst()
                .or(() -> newestFirst.stream()
                        .filter(PkiService::hasCompleteCredentialMaterial)
                        .findFirst())
                .orElse(newestFirst.getFirst());
    }

    private static int compareCredentialRecency(
            Map<String, Object> left, Map<String, Object> right) {
        LocalDateTime leftCreated = nullableLocalDateTime(left.get("created_at"));
        LocalDateTime rightCreated = nullableLocalDateTime(right.get("created_at"));
        if (leftCreated != null && rightCreated != null) {
            int createdComparison = rightCreated.compareTo(leftCreated);
            if (createdComparison != 0) return createdComparison;
        } else if (leftCreated == null && rightCreated != null) {
            return 1;
        } else if (leftCreated != null) {
            return -1;
        }
        long leftId = ((Number) left.get("id")).longValue();
        long rightId = ((Number) right.get("id")).longValue();
        return Long.compare(rightId, leftId);
    }

    private static LocalDateTime nullableLocalDateTime(Object value) {
        return value == null ? null : toLocalDateTime(value);
    }

    private static boolean hasCompleteCredentialMaterial(Map<String, Object> credential) {
        return !Objects.toString(credential.get("cert_pem"), "").isBlank()
                && !Objects.toString(credential.get("public_key_pem"), "").isBlank()
                && !Objects.toString(credential.get("private_key_pem"), "").isBlank()
                && !Objects.toString(credential.get("cert_fingerprint"), "").isBlank()
                && !Objects.toString(credential.get("issuer_cert_pem"), "").isBlank()
                && !Objects.toString(credential.get("ca_chain"), "").isBlank();
    }

    private void tombstoneActiveCredential(long certId, Long supersededBy) {
        int updated = jdbc.update(
                "UPDATE task_certificates SET status=CASE WHEN not_after < ? THEN 'EXPIRED_SUPERSEDED' ELSE 'SUPERSEDED' END,superseded_by=?,private_key_pem=NULL,cert_pem='' WHERE id=? AND status='ACTIVE'",
                LocalDateTime.now(),
                supersededBy,
                certId);
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CERT_NOT_ACTIVE",
                    "The task credential changed concurrently; retry the credential operation.");
        }
    }

    private Map<String, Object> packageCredentialPayload(Map<String, Object> candidate) {
        Map<String, Object> credential = new LinkedHashMap<>();
        credential.put("cert_id", candidate.get("id"));
        credential.put("cert_fingerprint", candidate.get("cert_fingerprint"));
        credential.put("cert_pem", candidate.get("cert_pem"));
        credential.put("public_key_pem", candidate.get("public_key_pem"));
        credential.put("private_key_pem", candidate.get("private_key_pem"));
        credential.put("issuer_id", candidate.get("issuer_id"));
        credential.put("issuer_fingerprint", candidate.get("issuer_fingerprint"));
        credential.put("ca_chain", candidate.get("ca_chain"));
        credential.put("not_before", candidate.get("not_before"));
        credential.put("not_after", candidate.get("not_after"));
        credential.put("bundle_version", candidate.get("bundle_version"));
        return credential;
    }

    private boolean supportedBundleVersion(Object value) {
        return value instanceof Number number
                && protocols.supportsBundleVersion(number.intValue());
    }

    @Transactional(rollbackFor = Exception.class)
    public CredentialMutation rotate(long oldCertificateId, long taskId)
            throws Exception {
        lockOpenTaskForCredentialMutation(taskId);
        normalizeDuplicateActiveCredentials(taskId);
        validateRotationCredentialLocked(oldCertificateId, taskId);
        Map<String, Object> current = activeCredentialForUpdate(taskId);
        if (current != null
                && ((Number) current.get("id")).longValue() != oldCertificateId
                && reusablePackageCredential(current)) {
            return new CredentialMutation(
                    packageCredentialPayload(current), CredentialMutationOutcome.CONVERGED);
        }
        Map<String, Object> next = replaceActiveCredentialLocked(taskId, current);
        audit.log(
                null,
                "CERT_ROTATE",
                "CERTIFICATE",
                String.valueOf(next.get("cert_id")),
                true,
                null,
                "task_id=" + taskId + ",old_cert_id=" + oldCertificateId);
        return new CredentialMutation(next, CredentialMutationOutcome.ROTATED);
    }

    private void validateRotationCredentialLocked(long certId, long taskId) {
        Map<String, Object> credential = jdbc.query("""
        SELECT tc.status,tc.not_after,ci.status issuer_status,ci.trusted issuer_trusted
        FROM task_certificates tc
        JOIN ca_issuers ci ON ci.id=tc.issuer_id
        WHERE tc.id=? AND tc.task_id=?
        FOR UPDATE
        """, result -> result.next() ? AuthService.row(result) : null, certId, taskId);
        if (credential == null) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED,
                    "BAD_CERTIFICATE",
                    "The task credential no longer exists.");
        }
        String status = String.valueOf(credential.get("status"));
        if ("REVOKED".equals(status)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CERT_REVOKED",
                    "This task credential was revoked and cannot be rotated.",
                    Map.of(
                            "action", "REPLACE_TASK_PACKAGE",
                            "replacement_scope", ".nact",
                            "retry_original_request", false,
                            "rotate_available", false,
                            "reason", "TASK_CREDENTIAL_REVOKED"));
        }
        if (!Set.of("ACTIVE", "SUPERSEDED", "EXPIRED_SUPERSEDED").contains(status)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CERT_NOT_ACTIVE",
                    "The task credential lifecycle state does not allow rotation.");
        }
        if (!Boolean.TRUE.equals(credential.get("issuer_trusted"))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "ISSUER_NOT_TRUSTED",
                    "The task credential issuer is marked untrusted and cannot rotate credentials.",
                    Map.of(
                            "action", "REPLACE_TASK_PACKAGE",
                            "replacement_scope", ".nact",
                            "retry_original_request", false,
                            "rotate_available", false,
                            "reason", "ISSUER_MARKED_UNTRUSTED"));
        }
        if (!Set.of("ACTIVE", "HISTORICAL")
                .contains(String.valueOf(credential.get("issuer_status")))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "ISSUER_NOT_ACTIVE",
                    "The credential issuer lifecycle state does not allow rotation.");
        }
        LocalDateTime notAfter = toLocalDateTime(credential.get("not_after"));
        if (notAfter.plusDays(expiredGraceDays).isBefore(LocalDateTime.now())) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CERT_EXPIRED",
                    "The credential is beyond its rotation grace period.");
        }
    }

    public void revokeTask(long taskId) {
        int revoked = jdbc.update(
                "UPDATE task_certificates SET status='REVOKED',revoked_at=?,private_key_pem=NULL,cert_pem='' WHERE task_id=? AND status<>'REVOKED'",
                LocalDateTime.now(),
                taskId);
        if (revoked > 0) {
            audit.log(
                    null,
                    "CERT_REVOKE",
                    "TASK",
                    String.valueOf(taskId),
                    true,
                    null,
                    "revoked_certificates=" + revoked);
        }
    }

    @Transactional(rollbackFor = Exception.class)
    public CredentialReset revokeAndReissueTask(long taskId) throws Exception {
        lockOpenTaskForCredentialMutation(taskId);
        int revoked = jdbc.update(
                "UPDATE task_certificates SET status='REVOKED',revoked_at=?,superseded_by=NULL,private_key_pem=NULL,cert_pem='' WHERE task_id=? AND status<>'REVOKED'",
                LocalDateTime.now(),
                taskId);
        Map<String, Object> next = issueLocked(taskId);
        audit.log(
                null,
                "CERT_REVOKE_ALL_AND_REISSUE",
                "TASK",
                String.valueOf(taskId),
                true,
                null,
                "revoked_certificates=" + revoked + ",new_cert_id=" + next.get("cert_id"));
        return new CredentialReset(
                revoked,
                ((Number) next.get("cert_id")).longValue(),
                String.valueOf(next.get("cert_fingerprint")));
    }

    @Transactional(rollbackFor = Exception.class)
    public String signBundle(long issuerId, int bundleVersion, String bundleJson)
            throws Exception {
        NactProtocolRegistry.BundleVersion protocol = protocols.bundleVersion(bundleVersion)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Unsupported bundle version: " + bundleVersion));
        Map<String, Object> issuer = jdbc.query(
                "SELECT * FROM ca_issuers WHERE id=? FOR UPDATE",
                result -> result.next() ? AuthService.row(result) : null,
                issuerId);
        if (issuer == null) {
            throw new IllegalStateException("Bundle issuer does not exist.");
        }
        PrivateKey privateKey = issuerPrivateKey(issuer);
        X509Certificate certificate = parseCertificate((String) issuer.get("cert_pem"));
        PkiKeySupport.assertPrivateKeyMatches(certificate.getPublicKey(), privateKey);
        String algorithm = PkiKeySupport.signatureAlgorithm(privateKey);
        byte[] payload = protocol.signingPayload(bundleJson);
        String signature = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(PkiKeySupport.sign(privateKey, payload));
        return protocol.signatureEnvelope(algorithm, signature);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> signAgentMessages(String payload) throws Exception {
        PrivateKey key = agentResponseKey().getPrivate();
        return Map.of(
                "version", 1,
                "payload", Base64.getUrlEncoder().withoutPadding().encodeToString(
                        payload.getBytes(StandardCharsets.UTF_8)),
                "algorithm", PkiKeySupport.signatureAlgorithm(key),
                "signature", Base64.getUrlEncoder().withoutPadding().encodeToString(
                        PkiKeySupport.sign(key, ("NACT-AGENT-MESSAGES-V1\n" + payload)
                                .getBytes(StandardCharsets.UTF_8))));
    }

    @Transactional(rollbackFor = Exception.class)
    public String agentMessagePublicKey() throws Exception {
        return pem("PUBLIC KEY", agentResponseKey().getPublic().getEncoded());
    }

    @Transactional(rollbackFor = Exception.class)
    public String signServerIdentity(String payload) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(PkiKeySupport.sign(
                agentResponseKey().getPrivate(), ("NACT-SERVER-IDENTITY-V1\n" + payload)
                        .getBytes(StandardCharsets.UTF_8)));
    }

    public ServerCertificate issueServerInteractionCertificate(PublicKey publicKey,
            String apiBase, int days) {
        return issuerTransaction(() -> {
            Map<String, Object> issuer = ensureActiveIssuerLocked();
            LocalDateTime now = LocalDateTime.now();
            ensureIssuerCanSign(issuer, now);
            PrivateKey key = issuerPrivateKey(issuer);
            X509Certificate parent = parseCertificate((String) issuer.get("cert_pem"));
            PkiKeySupport.assertPrivateKeyMatches(parent.getPublicKey(), key);
            LocalDateTime until = minTime(now.plusDays(days), signingNotAfter(issuer).minusMinutes(1));
            if (!until.isAfter(now.plusMinutes(1))) {
                throw new IllegalStateException("The active CA expires too soon for a server interaction certificate.");
            }
            X509Certificate certificate = certificate(subjectName(parent),
                    "CN=NACT Server Interaction,OU=NACT Application Response", publicKey,
                    parent.getPublicKey(), key, now.minusMinutes(1), until, false, null,
                    positiveSerial(128), apiBase);
            PkiKeySupport.validateCertificatePath(certificate,
                    PkiKeySupport.parseCertificates((String) issuer.get("chain_pem")), new Date());
            return new ServerCertificate(pem("CERTIFICATE", certificate.getEncoded()),
                    (String) issuer.get("chain_pem"), ((Number) issuer.get("id")).longValue());
        });
    }

    public record ServerCertificate(String certificate, String chain, long issuerId) {}

    private KeyPair agentResponseKey() throws Exception {
        String setting = "pki.agent-response-signing-key";
        List<Map<String, Object>> records = jdbc.queryForList(
                "SELECT setting_value FROM system_settings WHERE setting_key=?", setting);
        if (records.size() != 1) throw new IllegalStateException("Response signing key record is missing.");
        String encoded = (String) records.getFirst().get("setting_value");
        if (UNINITIALIZED_RESPONSE_KEY.equals(encoded)) {
            encoded = responseKeyInitialization.execute(transaction -> {
                String current = jdbc.queryForObject(
                        "SELECT setting_value FROM system_settings WHERE setting_key=? FOR UPDATE",
                        String.class, setting);
                if (!UNINITIALIZED_RESPONSE_KEY.equals(current)) return current;
                try {
                    KeyPair generated = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                    String value = Base64.getEncoder().encodeToString(generated.getPrivate().getEncoded()) + "."
                            + Base64.getEncoder().encodeToString(generated.getPublic().getEncoded());
                    jdbc.update("UPDATE system_settings SET setting_value=?,updated_at=? WHERE setting_key=?",
                            value, LocalDateTime.now(), setting);
                    return value;
                } catch (java.security.GeneralSecurityException error) {
                    throw new IllegalStateException("Response signing key initialization failed.", error);
                }
            });
        }
        if (encoded == null || encoded.length() > 2048) throw new IllegalStateException("Invalid response signing key.");
        String[] parts = encoded.split("\\.", -1);
        if (parts.length != 2) throw new IllegalStateException("Invalid response signing key.");
        var factory = java.security.KeyFactory.getInstance("Ed25519");
        PrivateKey privateKey = factory.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(
                Base64.getDecoder().decode(parts[0])));
        PublicKey publicKey = factory.generatePublic(new java.security.spec.X509EncodedKeySpec(
                Base64.getDecoder().decode(parts[1])));
        PkiKeySupport.assertPrivateKeyMatches(publicKey, privateKey);
        return new KeyPair(publicKey, privateKey);
    }

    public Map<String, Object> reloadCustomIssuer() throws Exception {
        return issuerTransaction(this::reloadCustomIssuerLocked);
    }

    private Map<String, Object> reloadCustomIssuerLocked() throws Exception {
        if (!customIssuerConfigured()) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CUSTOM_CA_NOT_CONFIGURED",
                    "A custom CA is not configured, so it cannot be reloaded.");
        }
        Map<String, Object> before = activeIssuer();
        Map<String, Object> after = loadCustomIssuerIfConfigured();
        if (after == null) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CUSTOM_CA_NOT_CONFIGURED",
                    "A custom CA is not configured, so it cannot be reloaded.");
        }
        return Map.of(
                "issuer",
                after,
                "rotated",
                before == null
                        || !Objects.equals(
                                before.get("cert_fingerprint"),
                                after.get("cert_fingerprint")));
    }

    public Map<String, Object> resetSelfManagedIssuer() throws Exception {
        return issuerTransaction(this::resetSelfManagedIssuerLocked);
    }

    private Map<String, Object> resetSelfManagedIssuerLocked() throws Exception {
        Map<String, Object> issuer = activeIssuer();
        if (issuer == null
                || !"SELF_MANAGED_CA".equals(String.valueOf(issuer.get("mode")))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "SELF_MANAGED_CA_REQUIRED",
                    "Only a self-managed CA can be rotated through this operation.");
        }
        return generateSelfManagedIssuer();
    }

    @Scheduled(
            fixedDelayString = "${nact.pki.issuer-check-max-delay-ms:21600000}",
            initialDelayString = "${nact.pki.issuer-check-initial-delay-ms:30000}")
    public void verifyIssuerScheduleAlive() {
        ScheduledFuture<?> future = issuerCheckFuture;
        if (future == null || future.isDone() || future.isCancelled()) {
            scheduleNextIssuerCheck();
        }
    }

    private synchronized void scheduleNextIssuerCheck() {
        if (issuerScheduler.isShutdown()) return;
        ScheduledFuture<?> existing = issuerCheckFuture;
        if (existing != null) existing.cancel(false);
        issuerCheckFuture = issuerScheduler.schedule(
                this::runScheduledIssuerCheck, nextIssuerCheckDelayMs(), TimeUnit.MILLISECONDS);
    }

    private long nextIssuerCheckDelayMs() {
        if (issuerCheckFailures > 0) {
            return Math.min(60_000L << Math.min(issuerCheckFailures - 1, 9), issuerCheckMaxDelayMs);
        }
        try {
            Map<String, Object> active = activeIssuer();
            if (active == null) return 60_000L;
            if ("CUSTOM_CA".equalsIgnoreCase(mode) || customIssuerConfigured()) {
                return issuerCheckMaxDelayMs;
            }
            LocalDateTime target = issuerNotAfter(active).minusDays(caExpiryWarningDays);
            long untilTarget = Duration.between(LocalDateTime.now(), target).toMillis();
            return Math.min(Math.max(60_000L, untilTarget), issuerCheckMaxDelayMs);
        } catch (RuntimeException error) {
            System.err.println(
                    "NACT PKI schedule computation failed; retrying soon: " + safeError(error));
            return Math.min(60_000L, issuerCheckMaxDelayMs);
        }
    }

    private void runScheduledIssuerCheck() {
        try {
            ensureActiveIssuer();
            issuerCheckFailures = 0;
        } catch (Exception e) {
            issuerCheckFailures = Math.min(issuerCheckFailures + 1, 10);
            System.err.println("NACT PKI maintenance failed: " + safeError(e));
        } finally {
            scheduleNextIssuerCheck();
        }
    }

    @PreDestroy
    public synchronized void shutdownIssuerScheduler() {
        issuerScheduler.shutdownNow();
    }

    public Map<String, Object> status() {
        Map<String, Object> active = activeIssuer();
        List<Map<String, Object>> warnings = new ArrayList<>();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "OK");
        body.put("warning_days", caExpiryWarningDays);
        body.put("warnings", warnings);
        body.put("custom_ca_configured", customIssuerConfigured());
        body.put("mode", null);
        body.put("default_algorithm", "Ed25519");
        body.put(
                "supported_algorithms",
                List.of("Ed25519", "RSA >= 2048", "ECDSA (EC) >= 256"));
        if (active == null) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            body.put("can_reload_custom_ca", false);
            body.put("can_reset_self_managed_ca", false);
            warnings.add(warning(
                    "error", "NO_ACTIVE_CA", "No active CA is available to issue task credentials."));
            return body;
        }

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime notAfter = issuerNotAfter(active);
        long seconds = Duration.between(now, notAfter).getSeconds();
        long days = (long) Math.floor(seconds / 86400.0);
        Map<String, Object> issuer = new LinkedHashMap<>();
        issuer.put("id", active.get("id"));
        issuer.put("mode", active.get("mode"));
        issuer.put("status", active.get("status"));
        issuer.put("trusted", active.get("trusted"));
        issuer.put("subject_dn", active.get("subject_dn"));
        issuer.put("cert_fingerprint", active.get("cert_fingerprint"));
        issuer.put("not_before", active.get("not_before"));
        issuer.put("not_after", active.get("not_after"));
        issuer.put("expires_in_days", days);
        try {
            X509Certificate certificate = parseCertificate((String) active.get("cert_pem"));
            PkiKeySupport.KeyDetails keyDetails = PkiKeySupport.details(certificate.getPublicKey());
            issuer.put("key_algorithm", keyDetails.algorithm());
            issuer.put("key_size_bits", keyDetails.sizeBits());
            issuer.put("estimated_security_bits", keyDetails.estimatedSecurityBits());
            issuer.put("bundle_signature_algorithm", keyDetails.signatureAlgorithm());
            issuer.put("uses_ecdsa", "EC".equals(keyDetails.algorithm()));
            issuer.put("certificate_signature_algorithm", certificate.getSigAlgName());
        } catch (Exception e) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            warnings.add(warning(
                    "error", "CA_CERTIFICATE_INVALID", "The active CA certificate cannot be parsed, so task credentials cannot be issued."));
        }

        String activeMode = String.valueOf(active.get("mode"));
        if ("CUSTOM_CA".equals(activeMode)) {
            issuer.put("private_key_encrypted", null);
            try {
                Path keyPath = Path.of(customKeyPath);
                String keyPem = Files.readString(keyPath);
                boolean encrypted = PkiKeySupport.isEncryptedPrivateKey(keyPem);
                Boolean securePermissions = privateKeyPermissionsSecure(keyPath);
                issuer.put("private_key_permissions_secure", securePermissions);
                if (Boolean.FALSE.equals(securePermissions)) {
                    if (!"ERROR".equals(body.get("status"))) body.put("status", "WARNING");
                    warnings.add(warning(
                            "warning",
                            "CUSTOM_CA_KEY_PERMISSIONS",
                            "The custom CA private key is readable by accounts other than its owner. Restrict it to mode 0600."));
                }
                try {
                    PkiKeySupport.validateIssuer(parseCertificate((String) active.get("cert_pem")),
                            readCustomPrivateKey(keyPem));
                    issuer.put("private_key_encrypted", encrypted);
                } catch (Exception e) {
                    body.put("status", "ERROR");
                    body.put("can_issue", false);
                    warnings.add(warning(
                            "error",
                            "CUSTOM_CA_KEY_UNUSABLE",
                            "The custom CA private key cannot be decrypted, parsed, or matched to the active CA certificate."));
                }
            } catch (IOException e) {
                body.put("status", "ERROR");
                body.put("can_issue", false);
                warnings.add(warning(
                        "error", "CUSTOM_CA_KEY_UNREADABLE", "The custom CA private key file cannot be read."));
            } catch (RuntimeException e) {
                body.put("status", "ERROR");
                body.put("can_issue", false);
                warnings.add(warning(
                        "error", "CUSTOM_CA_KEY_UNREADABLE", "The custom CA private key file cannot be read."));
            }
        } else if ("SELF_MANAGED_CA".equals(activeMode)) {
            issuer.put("private_key_encrypted", null);
            try {
                String keyPem = Files.readString(selfManagedKeyPath(active));
                PkiKeySupport.validateIssuer(parseCertificate((String) active.get("cert_pem")),
                        PkiKeySupport.readPrivateKey(keyPem, new char[0]));
                validateTaskSigningProfile(parseCertificate((String) active.get("cert_pem")),
                        PkiKeySupport.readPrivateKey(keyPem, new char[0]), (String) active.get("chain_pem"));
                issuer.put("private_key_encrypted", PkiKeySupport.isEncryptedPrivateKey(keyPem));
                Boolean securePermissions = privateKeyPermissionsSecure(selfManagedKeyPath(active));
                issuer.put("private_key_permissions_secure", securePermissions);
                if (Boolean.FALSE.equals(securePermissions)) {
                    if (!"ERROR".equals(body.get("status"))) body.put("status", "WARNING");
                    warnings.add(warning(
                            "warning",
                            "SELF_MANAGED_CA_KEY_PERMISSIONS",
                            "The self-managed CA private key is readable by accounts other than the service account. NACT will restrict its permissions on the next use."));
                }
            } catch (IOException e) {
                body.put("status", "ERROR");
                body.put("can_issue", false);
                warnings.add(warning(
                        "error", "SELF_MANAGED_CA_KEY_UNREADABLE", "The self-managed CA private key file cannot be read."));
            } catch (Exception e) {
                body.put("status", "ERROR");
                body.put("can_issue", false);
                warnings.add(warning(
                        "error",
                        "SELF_MANAGED_CA_KEY_UNUSABLE",
                        "The self-managed CA private key cannot be parsed or matched to the active CA certificate."));
            }
        }

        try {
            validateConfiguredMode();
            CustomIssuerMaterial configured = readCustomIssuerMaterial();
            if (configured != null) {
                requireMatchingCustomIssuer(active, configured);
            } else if ("CUSTOM_CA".equals(activeMode)) {
                throw new IllegalStateException("The configured mode does not match the active CA.");
            }
            validateSigningCertificate(active);
            LocalDateTime chainEnd = signingNotAfter(active);
            if ("CUSTOM_CA".equals(activeMode) && chainEnd.isBefore(notAfter)
                    && !chainEnd.isAfter(now.plusDays(caExpiryWarningDays))
                    && !"ERROR".equals(body.get("status"))) {
                body.put("status", "WARNING");
                warnings.add(warning("warning", "CA_CHAIN_EXPIRING_SOON",
                        "A parent CA certificate expires soon. Replace the configured CA chain and reload it before expiration."));
            }
        } catch (ApiException error) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            warnings.add(warning("error", error.code(), error.getMessage()));
        } catch (Exception error) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            warnings.add(warning("error", "CA_SIGNING_MATERIAL_INVALID",
                    "CA certificate, chain, or configured files are invalid or differ from the active CA. Check the configuration and reload."));
        }

        body.put("active_issuer", issuer);
        body.put("mode", activeMode);
        body.put(
                "can_reload_custom_ca",
                "CUSTOM_CA".equals(activeMode) && customIssuerConfigured());
        body.put("can_reset_self_managed_ca", "SELF_MANAGED_CA".equals(activeMode));
        if (!Boolean.TRUE.equals(active.get("trusted"))) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            warnings.add(warning(
                    "error",
                    "CA_ISSUER_UNTRUSTED",
                    "The active CA is marked untrusted and cannot issue task credentials."));
            return body;
        }
        if (!notAfter.isAfter(now)) {
            body.put("status", "ERROR");
            body.put("can_issue", false);
            if ("CUSTOM_CA".equals(activeMode)) {
                warnings.add(warning(
                        "error",
                        "CUSTOM_CA_EXPIRED",
                        "The custom CA has expired. Replace its certificate and reload the CA before creating tasks."));
            } else {
                warnings.add(warning(
                        "error",
                        "SELF_MANAGED_CA_EXPIRED",
                        "The self-managed CA has expired. NACT will rotate it before issuing credentials."));
            }
            return body;
        }
        if (!body.containsKey("can_issue")) body.put("can_issue", true);
        if ("CUSTOM_CA".equals(activeMode)
                && seconds <= (long) caExpiryWarningDays * 86400L
                && !"ERROR".equals(body.get("status"))) {
            body.put("status", "WARNING");
            warnings.add(warning(
                    "warning",
                    "CUSTOM_CA_EXPIRING_SOON",
                    "The custom CA expires in " + Math.max(days, 0)
                            + " day(s). Replace its certificate and reload the CA before expiration."));
        }
        return body;
    }

    public int renewBeforeDays() {
        return renewBeforeDays;
    }

    public int validityDays() {
        return validityDays;
    }

    public int expiredGraceDays() {
        return expiredGraceDays;
    }

    public static String pem(String type, byte[] der) {
        return PkiKeySupport.pem(type, der);
    }

    public static byte[] readPem(String pem) {
        String base64 = pem.replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }

    public static String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder value = new StringBuilder(digest.length * 2);
        for (byte current : digest) value.append(String.format("%02x", current));
        return value.toString();
    }

    private CustomIssuerMaterial readCustomIssuerMaterial() throws Exception {
        if ("SELF_MANAGED_CA".equalsIgnoreCase(mode)) return null;
        boolean certConfigured = customCertPath != null && !customCertPath.isBlank();
        boolean keyConfigured = customKeyPath != null && !customKeyPath.isBlank();
        if (!certConfigured || !keyConfigured) {
            if (certConfigured || keyConfigured || "CUSTOM_CA".equalsIgnoreCase(mode)) {
                throw new IllegalStateException(
                        "CUSTOM_CA requires NACT_CUSTOM_ISSUER_CERT and NACT_CUSTOM_ISSUER_KEY.");
            }
            return null;
        }

        Path certificatePath = Path.of(customCertPath);
        Path keyPath = Path.of(customKeyPath);
        if (!Files.isRegularFile(certificatePath) || !Files.isRegularFile(keyPath)) {
            throw new IllegalStateException(
                    "CUSTOM_CA configured but certificate or private key file is missing.");
        }
        if (customChainPath != null
                && !customChainPath.isBlank()
                && !Files.isRegularFile(Path.of(customChainPath))) {
            throw new IllegalStateException(
                    "NACT_CUSTOM_CA_CHAIN is configured but the chain file is missing.");
        }

        String certificateFile = Files.readString(certificatePath);
        String privateKeyPem = Files.readString(keyPath);
        String chainFile = customChainPath != null && !customChainPath.isBlank()
                ? Files.readString(Path.of(customChainPath))
                : "";
        X509Certificate certificate = parseCertificate(certificateFile);
        PrivateKey privateKey = readCustomPrivateKey(privateKeyPem);
        PkiKeySupport.validateIssuer(certificate, privateKey);
        String certificatePem = pem("CERTIFICATE", certificate.getEncoded());
        String chainPem = PkiKeySupport.normalizeAndValidateIssuerChain(
                certificate, certificateFile + "\n" + chainFile);
        validateTaskSigningProfile(certificate, privateKey, chainPem);
        String fingerprint = PkiKeySupport.fingerprint(certificate);
        String issuerKeyId = "custom_"
                + fingerprint.substring("sha256:".length(), "sha256:".length() + 16);
        validateSigningWindow(certificate);
        return new CustomIssuerMaterial(new IssuerMaterial(issuerKeyId, certificate,
                fingerprint, certificatePem, chainPem, "CUSTOM_CA"), privateKey);
    }

    private Map<String, Object> loadCustomIssuerIfConfigured() throws Exception {
        CustomIssuerMaterial configured = readCustomIssuerMaterial();
        if (configured == null) return null;
        IssuerMaterial material = configured.material();
        Map<String, Object> active = activeIssuer();
        if (active != null
                && material.fingerprint().equals(active.get("cert_fingerprint"))
                && "CUSTOM_CA".equals(active.get("mode"))) {
            if (!Boolean.TRUE.equals(active.get("trusted"))) {
                throw new ApiException(
                        HttpStatus.CONFLICT,
                        "CA_ISSUER_UNTRUSTED",
                        "This CA issuer is marked untrusted and cannot be reloaded until trust is restored explicitly.");
            }
            if (material.chainPem().equals(active.get("chain_pem"))) return active;
            X509Certificate certificate = material.certificate();
            transactions.executeWithoutResult(transaction -> jdbc.update(
                    "UPDATE ca_issuers SET cert_pem=?,chain_pem=?,subject_dn=?,serial_number=?,not_before=?,not_after=? WHERE id=?",
                    material.certificatePem(),
                    material.chainPem(),
                    certificate.getSubjectX500Principal().getName(),
                    certificate.getSerialNumber().toString(16),
                    certificateTime(certificate.getNotBefore()),
                    certificateTime(certificate.getNotAfter()),
                    active.get("id")));
            return activeIssuer();
        }

        activateIssuer(material);
        return activeIssuer();
    }

    private void requireMatchingCustomIssuer(Map<String, Object> active, CustomIssuerMaterial configured) {
        if (!"CUSTOM_CA".equals(active.get("mode"))
                || !configured.material().fingerprint().equals(active.get("cert_fingerprint"))
                || !configured.material().chainPem().equals(active.get("chain_pem"))) {
            throw new IllegalStateException("Configured CA files differ from the active CA; reload is required.");
        }
    }

    private void validateSigningWindow(X509Certificate certificate) throws Exception {
        certificate.checkValidity();
        if (!certificate.getNotAfter().toInstant().isAfter(java.time.Instant.now().plusSeconds(60))) {
            throw new ApiException(HttpStatus.CONFLICT, "CA_EXPIRES_TOO_SOON",
                    "The active CA expires too soon to issue a new task credential.");
        }
    }

    private void validateSigningCertificate(Map<String, Object> issuer) throws Exception {
        ensureIssuerCanSign(issuer, LocalDateTime.now());
        X509Certificate certificate = parseCertificate((String) issuer.get("cert_pem"));
        if (!PkiKeySupport.fingerprint(certificate).equals(issuer.get("cert_fingerprint"))) {
            throw new IllegalStateException("The CA fingerprint does not match its certificate.");
        }
        validateSigningWindow(certificate);
        PkiKeySupport.normalizeAndValidateIssuerChain(certificate, (String) issuer.get("chain_pem"));
        if (!signingNotAfter(issuer).isAfter(LocalDateTime.now().plusMinutes(1))) {
            throw new ApiException(HttpStatus.CONFLICT, "CA_EXPIRES_TOO_SOON",
                    "The CA chain expires too soon to issue a new task credential.");
        }
    }

    private LocalDateTime signingNotAfter(Map<String, Object> issuer) throws Exception {
        LocalDateTime end = issuerNotAfter(issuer);
        for (X509Certificate certificate : PkiKeySupport.parseCertificates((String) issuer.get("chain_pem"))) {
            end = minTime(end, certificateTime(certificate.getNotAfter()));
        }
        return end;
    }

    private void validateTaskSigningProfile(X509Certificate issuer, PrivateKey privateKey, String chainPem)
            throws Exception {
        List<X509Certificate> chain = PkiKeySupport.parseCertificates(chainPem);
        for (X509Certificate certificate : chain) validateSigningWindow(certificate);
        LocalDateTime now = LocalDateTime.now();
        X509Certificate probe = certificate(subjectName(issuer),
                "CN=NACT Task 0,UID=0", issuer.getPublicKey(), issuer.getPublicKey(), privateKey,
                now.minusMinutes(1), now.plusSeconds(30), false, null, positiveSerial(96));
        PkiKeySupport.validateCertificatePath(probe, chain, new Date());
    }

    private boolean customIssuerConfigured() {
        return ("AUTO".equalsIgnoreCase(mode) || "CUSTOM_CA".equalsIgnoreCase(mode))
                && customCertPath != null
                && !customCertPath.isBlank()
                && customKeyPath != null
                && !customKeyPath.isBlank()
                && Files.isRegularFile(Path.of(customCertPath))
                && Files.isRegularFile(Path.of(customKeyPath));
    }

    private void activateIssuer(IssuerMaterial material) {
        LocalDateTime now = LocalDateTime.now();
        transactions.executeWithoutResult(transaction -> {
            Map<String, Object> existing = jdbc.query(
                    "SELECT id,status,trusted FROM ca_issuers WHERE cert_fingerprint=?",
                    result -> result.next() ? AuthService.row(result) : null,
                    material.fingerprint());
            if (existing != null && !Boolean.TRUE.equals(existing.get("trusted"))) {
                throw new ApiException(
                        HttpStatus.CONFLICT,
                        "CA_ISSUER_UNTRUSTED",
                        "This CA issuer is marked untrusted and cannot be activated. Restore trust explicitly before reusing it.");
            }
            jdbc.update(
                    "UPDATE ca_issuers SET status='HISTORICAL',deactivated_at=? WHERE status='ACTIVE'",
                    now);
            if (existing == null) {
                jdbc.update(
                        "INSERT INTO ca_issuers(issuer_key_id,subject_dn,serial_number,cert_fingerprint,cert_pem,chain_pem,mode,status,not_before,not_after,created_at,activated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        material.issuerKeyId(),
                        material.certificate().getSubjectX500Principal().getName(),
                        material.certificate().getSerialNumber().toString(16),
                        material.fingerprint(),
                        material.certificatePem(),
                        material.chainPem(),
                        material.mode(),
                        "ACTIVE",
                        certificateTime(material.certificate().getNotBefore()),
                        certificateTime(material.certificate().getNotAfter()),
                        now,
                        now);
            } else {
                jdbc.update(
                        "UPDATE ca_issuers SET issuer_key_id=?,subject_dn=?,serial_number=?,cert_pem=?,chain_pem=?,mode=?,status='ACTIVE',not_before=?,not_after=?,activated_at=?,deactivated_at=NULL WHERE id=?",
                        material.issuerKeyId(),
                        material.certificate().getSubjectX500Principal().getName(),
                        material.certificate().getSerialNumber().toString(16),
                        material.certificatePem(),
                        material.chainPem(),
                        material.mode(),
                        certificateTime(material.certificate().getNotBefore()),
                        certificateTime(material.certificate().getNotAfter()),
                        now,
                        existing.get("id"));
            }
            audit.log(
                    null,
                    "CA_ACTIVATE",
                    "PKI",
                    material.issuerKeyId(),
                    true,
                    null,
                    "mode=" + material.mode() + ",fingerprint=" + material.fingerprint());
        });
    }

    private void ensureIssuerCanSign(Map<String, Object> issuer, LocalDateTime now) {
        if (!Boolean.TRUE.equals(issuer.get("trusted"))) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CA_ISSUER_UNTRUSTED",
                    "The active CA is marked untrusted and cannot issue task credentials.");
        }
        if (!issuerTimeValid(issuer, now)) {
            String issuerMode = String.valueOf(issuer.get("mode"));
            String code = "CUSTOM_CA".equals(issuerMode) ? "CUSTOM_CA_EXPIRED" : "CA_EXPIRED";
            String message = "CUSTOM_CA".equals(issuerMode)
                    ? "The custom CA has expired. Replace its certificate and reload the CA before creating tasks."
                    : "The active CA has expired and cannot issue task credentials.";
            throw new ApiException(HttpStatus.CONFLICT, code, message);
        }
    }

    private boolean issuerTimeValid(Map<String, Object> issuer, LocalDateTime now) {
        try {
            LocalDateTime notBefore = issuerNotBefore(issuer);
            LocalDateTime notAfter = issuerNotAfter(issuer);
            return !notBefore.isAfter(now) && notAfter.isAfter(now);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private boolean issuerExpiresWithin(
            Map<String, Object> issuer, int days, LocalDateTime now) {
        return !issuerNotAfter(issuer).isAfter(now.plusDays(days));
    }

    private LocalDateTime issuerNotBefore(Map<String, Object> issuer) {
        return toLocalDateTime(issuer.get("not_before"));
    }

    private LocalDateTime issuerNotAfter(Map<String, Object> issuer) {
        LocalDateTime fromDatabase = toLocalDateTime(issuer.get("not_after"));
        try {
            X509Certificate certificate = parseCertificate((String) issuer.get("cert_pem"));
            return minTime(
                    fromDatabase,
                    LocalDateTime.ofInstant(
                            certificate.getNotAfter().toInstant(), ZoneId.systemDefault()));
        } catch (Exception e) {
            return fromDatabase;
        }
    }

    private static LocalDateTime toLocalDateTime(Object value) {
        if (value instanceof LocalDateTime time) return time;
        if (value instanceof java.sql.Timestamp timestamp) return timestamp.toLocalDateTime();
        return LocalDateTime.parse(String.valueOf(value).replace(" ", "T"));
    }

    private static LocalDateTime minTime(
            LocalDateTime first, LocalDateTime second) {
        return first.isBefore(second) ? first : second;
    }

    private Map<String, Object> warning(
            String severity, String code, String message) {
        return Map.of("severity", severity, "code", code, "message", message);
    }

    private PrivateKey issuerPrivateKey(Map<String, Object> issuer) throws Exception {
        if ("CUSTOM_CA".equals(String.valueOf(issuer.get("mode")))) {
            CustomIssuerMaterial configured = readCustomIssuerMaterial();
            if (configured == null) throw new IllegalStateException("Custom CA is not configured.");
            requireMatchingCustomIssuer(issuer, configured);
            return configured.privateKey();
        }
        validateSigningCertificate(issuer);
        return ensureSelfManagedIssuerKey(issuer);
    }

    private PrivateKey readCustomPrivateKey(String privateKeyPem) throws Exception {
        char[] password = Optional.ofNullable(customKeyPassword).orElse("").toCharArray();
        try {
            return PkiKeySupport.readPrivateKey(privateKeyPem, password);
        } catch (Exception e) {
            throw new IllegalStateException("CUSTOM CA private key could not be loaded: " + safeError(e), e);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private PrivateKey ensureSelfManagedIssuerKey(Map<String, Object> issuer) throws Exception {
        ensureStorageDirectory();
        Path versionedKey = selfManagedKeyPath(issuer);
        if (!Files.isRegularFile(versionedKey)) {
            Path legacyKey = Path.of(storagePath, "issuing-ca.key");
            if (!Files.isRegularFile(legacyKey)) {
                throw new IllegalStateException("Self-managed issuing CA private key is missing.");
            }
            String legacyPem = Files.readString(legacyKey);
            PrivateKey migrated = PkiKeySupport.readPrivateKey(legacyPem, new char[0]);
            PkiKeySupport.validateIssuer(
                    parseCertificate((String) issuer.get("cert_pem")), migrated);
            ensurePrivateDirectory(versionedKey.getParent());
            writePrivateFile(versionedKey, legacyPem);
            Files.deleteIfExists(legacyKey);
        } else {
            setPermissions(versionedKey, PRIVATE_FILE_PERMISSIONS);
        }
        Files.deleteIfExists(Path.of(storagePath, "root-ca.key"));
        PrivateKey privateKey = PkiKeySupport.readPrivateKey(
                Files.readString(versionedKey), new char[0]);
        PkiKeySupport.validateIssuer(
                parseCertificate((String) issuer.get("cert_pem")), privateKey);
        return privateKey;
    }

    private Path selfManagedKeyPath(Map<String, Object> issuer) {
        return selfManagedIssuerDirectory(String.valueOf(issuer.get("issuer_key_id")))
                .resolve("issuing-ca.key");
    }

    private Path selfManagedIssuerDirectory(String issuerKeyId) {
        if (!issuerKeyId.matches("[A-Za-z0-9_-]{1,128}")) {
            throw new IllegalStateException("Invalid self-managed issuer key identifier.");
        }
        return Path.of(storagePath, "issuers", issuerKeyId);
    }

    private void ensureStorageDirectory() throws IOException {
        ensurePrivateDirectory(Path.of(storagePath));
        ensurePrivateDirectory(Path.of(storagePath, "issuers"));
    }

    private void ensurePrivateDirectory(Path directory) throws IOException {
        Files.createDirectories(directory);
        setPermissions(directory, DIRECTORY_PERMISSIONS);
    }

    private void writeCurrentPublicCertificates(
            String rootPem, String issuerPem, String chainPem) throws IOException {
        writePublicFile(Path.of(storagePath, "root-ca.crt"), rootPem);
        writePublicFile(Path.of(storagePath, "issuing-ca.crt"), issuerPem);
        writePublicFile(Path.of(storagePath, "ca-chain.crt"), chainPem);
    }

    private void removeLegacyPrivateKeys() throws IOException {
        Files.deleteIfExists(Path.of(storagePath, "root-ca.key"));
        Files.deleteIfExists(Path.of(storagePath, "issuing-ca.key"));
    }

    private void deleteSelfManagedIssuerKey(String issuerKeyId) {
        if (issuerKeyId == null || !issuerKeyId.startsWith("issuer_")) return;
        try {
            Files.deleteIfExists(selfManagedIssuerDirectory(issuerKeyId).resolve("issuing-ca.key"));
        } catch (RuntimeException | IOException error) {
            System.err.println(
                    "NACT could not remove a superseded issuer private key: " + safeError(error));
        }
    }

    private void writePrivateFile(Path path, String content) throws IOException {
        atomicWrite(path, content, PRIVATE_FILE_PERMISSIONS);
    }

    private void writePublicFile(Path path, String content) throws IOException {
        atomicWrite(path, content, PUBLIC_FILE_PERMISSIONS);
    }

    private void atomicWrite(
            Path path, String content, Set<PosixFilePermission> permissions)
            throws IOException {
        ensurePrivateDirectory(path.getParent());
        Path temporary = Files.createTempFile(path.getParent(), "." + path.getFileName(), ".tmp");
        try {
            setPermissions(temporary, permissions);
            Files.writeString(
                    temporary,
                    content,
                    StandardCharsets.US_ASCII,
                    StandardOpenOption.TRUNCATE_EXISTING);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            try {
                Files.move(
                        temporary,
                        path,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
            }
            setPermissions(path, permissions);
            forceDirectory(path.getParent());
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void setPermissions(
            Path path, Set<PosixFilePermission> permissions) throws IOException {
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class) != null) {
            Files.setPosixFilePermissions(path, permissions);
        }
    }

    private static Boolean privateKeyPermissionsSecure(Path path) throws IOException {
        if (Files.getFileAttributeView(path, PosixFileAttributeView.class) == null) return null;
        Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
        return permissions.stream().noneMatch(permission -> switch (permission) {
            case GROUP_READ,
                    GROUP_WRITE,
                    GROUP_EXECUTE,
                    OTHERS_READ,
                    OTHERS_WRITE,
                    OTHERS_EXECUTE -> true;
            default -> false;
        });
    }

    private void validateConfiguration() {
        if (validityDays < 1
                || renewBeforeDays < 0
                || expiredGraceDays < 0
                || caExpiryWarningDays < 1) {
            throw new IllegalStateException("NACT PKI validity and warning settings are invalid.");
        }
        if (storagePath == null || storagePath.isBlank()) {
            throw new IllegalStateException("NACT_PKI_PATH cannot be empty.");
        }
    }

    private static void forceDirectory(Path directory) throws IOException {
        if (directory == null
                || System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) {
            return;
        }
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    static X500Name subjectName(X509Certificate parent) {
        return X500Name.getInstance(parent.getSubjectX500Principal().getEncoded());
    }

    static X509Certificate certificate(
            X500Name issuer,
            String subjectDistinguishedName,
            PublicKey subjectPublicKey,
            PublicKey issuerPublicKey,
            PrivateKey issuerPrivateKey,
            LocalDateTime notBefore,
            LocalDateTime notAfter,
            boolean certificateAuthority,
            Integer pathLenConstraint,
            BigInteger serialNumber)
            throws Exception {
        return certificate(issuer, subjectDistinguishedName, subjectPublicKey,
                issuerPublicKey, issuerPrivateKey, notBefore, notAfter, certificateAuthority,
                pathLenConstraint, serialNumber, null);
    }

    private static X509Certificate certificate(
            X500Name issuer, String subjectDistinguishedName,
            PublicKey subjectPublicKey, PublicKey issuerPublicKey, PrivateKey issuerPrivateKey,
            LocalDateTime notBefore, LocalDateTime notAfter, boolean certificateAuthority,
            Integer pathLenConstraint, BigInteger serialNumber, String serverApi) throws Exception {
        X500Name subject = new X500Name(subjectDistinguishedName);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer,
                serialNumber,
                Date.from(notBefore.atZone(ZoneId.systemDefault()).toInstant()),
                Date.from(notAfter.atZone(ZoneId.systemDefault()).toInstant()),
                subject,
                subjectPublicKey);
        org.bouncycastle.asn1.x509.BasicConstraints basicConstraints = certificateAuthority
                ? (pathLenConstraint != null
                        ? new org.bouncycastle.asn1.x509.BasicConstraints(pathLenConstraint)
                        : new org.bouncycastle.asn1.x509.BasicConstraints(true))
                : new org.bouncycastle.asn1.x509.BasicConstraints(false);
        builder.addExtension(
                org.bouncycastle.asn1.x509.Extension.basicConstraints, true, basicConstraints);
        builder.addExtension(
                org.bouncycastle.asn1.x509.Extension.keyUsage,
                true,
                new org.bouncycastle.asn1.x509.KeyUsage(
                        certificateAuthority
                                ? org.bouncycastle.asn1.x509.KeyUsage.keyCertSign
                                        | org.bouncycastle.asn1.x509.KeyUsage.cRLSign
                                : org.bouncycastle.asn1.x509.KeyUsage.digitalSignature));
        org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils extensionUtils =
                new org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils();
        builder.addExtension(
                org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier,
                false,
                extensionUtils.createSubjectKeyIdentifier(
                        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(
                                subjectPublicKey.getEncoded())));
        builder.addExtension(
                org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier,
                false,
                extensionUtils.createAuthorityKeyIdentifier(
                        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(
                                issuerPublicKey.getEncoded())));
        if (serverApi != null) {
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName,
                    false, new org.bouncycastle.asn1.x509.GeneralNames(
                            new org.bouncycastle.asn1.x509.GeneralName(
                                    org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier,
                                    serverApi)));
        }
        ContentSigner signer = new JcaContentSignerBuilder(
                        PkiKeySupport.signatureAlgorithm(issuerPrivateKey))
                .setProvider(PkiKeySupport.PROVIDER)
                .build(issuerPrivateKey);
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter()
                .setProvider(PkiKeySupport.PROVIDER)
                .getCertificate(holder);
    }

    private X509Certificate parseCertificate(String pem) throws Exception {
        return PkiKeySupport.parseCertificate(pem);
    }

    private static BigInteger positiveSerial(int bits) {
        return new BigInteger(bits, RANDOM).setBit(bits - 1);
    }

    private static LocalDateTime certificateTime(Date date) {
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault());
    }

    private static String safeError(Throwable error) {
        String message = error.getMessage();
        return error.getClass().getSimpleName()
                + (message == null || message.isBlank() ? "" : ": " + message);
    }

    private record CustomIssuerMaterial(IssuerMaterial material, PrivateKey privateKey) {}

    private record IssuerMaterial(
            String issuerKeyId,
            X509Certificate certificate,
            String fingerprint,
            String certificatePem,
            String chainPem,
            String mode) {}

    public enum CredentialMutationOutcome {
        REUSED,
        ROTATED,
        CONVERGED
    }

    public record CredentialMutation(
            Map<String, Object> credential, CredentialMutationOutcome outcome) {}

    public record CredentialReset(
            int revokedCount, long certId, String certificateFingerprint) {}
}
