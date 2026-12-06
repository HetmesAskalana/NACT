package com.unacas.nact.pki;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.auth.BrowserOriginPolicy;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ServerInteractionService {
    private static final String SETTING = "pki.server-interaction-certificate";
    private static final String INITIAL = "UNINITIALIZED";
    private final JdbcTemplate jdbc;
    private final PkiService pki;
    private final ObjectMapper json;
    private final TransactionTemplate transactions;
    private final String api;
    private final int validityDays;
    private final int renewDays;
    private final Clock clock;

    @org.springframework.beans.factory.annotation.Autowired
    public ServerInteractionService(JdbcTemplate jdbc, PkiService pki, ObjectMapper json,
            PlatformTransactionManager manager,
            @Value("${nact.public-base-url}") String publicBaseUrl,
            @Value("${nact.pki.server-response-validity-days:30}") int validityDays,
            @Value("${nact.pki.server-response-renew-before-days:7}") int renewDays) {
        this(jdbc, pki, json, manager, publicBaseUrl, validityDays, renewDays, Clock.systemUTC());
    }

    ServerInteractionService(JdbcTemplate jdbc, PkiService pki, ObjectMapper json,
            PlatformTransactionManager manager, String publicBaseUrl, int validityDays,
            int renewDays, Clock clock) {
        if (validityDays < 1 || renewDays < 0 || renewDays >= validityDays) {
            throw new IllegalArgumentException("Invalid server interaction certificate lifetime.");
        }
        this.jdbc = jdbc;
        this.pki = pki;
        this.json = json;
        this.transactions = new TransactionTemplate(manager);
        this.api = BrowserOriginPolicy.normalizePublicBaseUrl(publicBaseUrl) + "/api";
        this.validityDays = validityDays;
        this.renewDays = renewDays;
        this.clock = clock;
    }

    public void ensureCurrent() {
        current();
    }

    public Map<String, Object> status() {
        try {
            Material material = read(false);
            if (material == null) return Map.of("initialized", false, "valid", false);
            validate(material);
            var cert = material.certificate();
            return Map.of("initialized", true, "valid", true,
                    "issuer_id", material.state().issuerId(), "api_base", material.state().api(),
                    "serial", cert.getSerialNumber().toString(16),
                    "fingerprint", PkiKeySupport.fingerprint(cert),
                    "not_before", cert.getNotBefore().toInstant().toString(),
                    "not_after", cert.getNotAfter().toInstant().toString(),
                    "renewal_due", due(material, pki.activeIssuer()), "algorithm", "Ed25519");
        } catch (Exception error) {
            return Map.of("initialized", true, "valid", false,
                    "error", "SERVER_INTERACTION_IDENTITY_UNAVAILABLE");
        }
    }

    @Scheduled(fixedDelayString = "${nact.pki.server-response-check-delay-ms:21600000}",
            initialDelayString = "${nact.pki.server-response-check-initial-delay-ms:30000}")
    public void maintain() {
        try {
            ensureCurrent();
        } catch (Exception error) {
            System.err.println("NACT server interaction certificate maintenance failed: "
                    + error.getClass().getSimpleName());
        }
    }

    public Map<String, Object> sign(String payload) throws Exception {
        Material material = current();
        State state = material.state();
        String identity = json.writeValueAsString(Map.of(
                "version", 1, "api_base", api,
                "certificate_sha256", hash(material.certificate().getEncoded()),
                "chain_sha256", hash(state.chain().getBytes(StandardCharsets.UTF_8)),
                "payload_sha256", hash(payload.getBytes(StandardCharsets.UTF_8))));
        return Map.of("version", 2, "algorithm", "Ed25519",
                "payload", encode(payload.getBytes(StandardCharsets.UTF_8)),
                "signature", encode(PkiKeySupport.sign(material.privateKey(),
                        ("NACT-AGENT-MESSAGES-V1\n" + payload).getBytes(StandardCharsets.UTF_8))),
                "server_certificate", state.certificate(), "server_chain", state.chain(),
                "identity", Map.of("payload", encode(identity.getBytes(StandardCharsets.UTF_8)),
                        "signature", pki.signServerIdentity(identity)));
    }

    private Material current() {
        Material stored = read(false);
        if (stored != null && !due(stored, pki.activeIssuer())) return validate(stored);
        return transactions.execute(transaction -> {
            Map<String, Object> active;
            try {
                active = pki.ensureActiveIssuer();
            } catch (Exception error) {
                throw new IllegalStateException("The active issuer is unavailable for server interaction.");
            }
            jdbc.update("INSERT IGNORE INTO system_settings(setting_key,setting_value,updated_at) VALUES(?,?,?)",
                    SETTING, INITIAL, LocalDateTime.now());
            Material latest = read(true);
            if (latest != null && !due(latest, active)) return validate(latest);
            try {
                var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                var issued = pki.issueServerInteractionCertificate(keys.getPublic(), api, validityDays);
                State state = new State(issued.certificate(), issued.chain(),
                        PkiKeySupport.pem("PRIVATE KEY", keys.getPrivate().getEncoded()),
                        issued.issuerId(), api);
                Material next = validate(material(state));
                jdbc.update("UPDATE system_settings SET setting_value=?,updated_at=? WHERE setting_key=?",
                        json.writeValueAsString(state), LocalDateTime.now(), SETTING);
                return next;
            } catch (Exception error) {
                throw new IllegalStateException("Server interaction certificate issuance failed.");
            }
        });
    }

    private Material read(boolean locked) {
        var rows = jdbc.queryForList("SELECT setting_value FROM system_settings WHERE setting_key=?"
                + (locked ? " FOR UPDATE" : ""), SETTING);
        if (rows.isEmpty()) return null;
        String raw = (String) rows.getFirst().get("setting_value");
        if (INITIAL.equals(raw)) return null;
        if (raw == null || raw.isBlank() || raw.length() > 65535) {
            throw new IllegalStateException("Stored server interaction identity is invalid.");
        }
        try {
            return material(json.readValue(raw, State.class));
        } catch (Exception error) {
            throw new IllegalStateException("Stored server interaction identity is invalid.");
        }
    }

    private Material material(State state) throws Exception {
        if (state.issuerId() < 1 || state.api() == null || state.chain() == null
                || state.chain().isBlank()) throw new IllegalArgumentException();
        X509Certificate certificate = PkiKeySupport.parseCertificate(state.certificate());
        PrivateKey key = PkiKeySupport.readPrivateKey(state.privateKey(), new char[0]);
        PkiKeySupport.assertPrivateKeyMatches(certificate.getPublicKey(), key);
        return new Material(state, certificate, key);
    }

    private boolean due(Material material, Map<String, Object> active) {
        if (active == null) return true;
        if (!Boolean.TRUE.equals(active.get("trusted"))) {
            throw new IllegalStateException("The active issuer is not trusted.");
        }
        State state = material.state();
        X509Certificate certificate = material.certificate();
        Duration lifetime = Duration.between(certificate.getNotBefore().toInstant(),
                certificate.getNotAfter().toInstant());
        Duration renewal = Duration.ofDays(renewDays);
        if (renewal.compareTo(lifetime.dividedBy(4)) > 0) renewal = lifetime.dividedBy(4);
        return !api.equals(state.api()) || !sameChain(state.chain(), (String) active.get("chain_pem"))
                || state.issuerId() != ((Number) active.get("id")).longValue()
                || !certificate.getNotAfter().toInstant().isAfter(clock.instant().plus(renewal));
    }

    private static boolean sameChain(String stored, String active) {
        return active != null && (stored.equals(active)
                || stored.replaceAll("\\s+", "").equals(active.replaceAll("\\s+", "")));
    }

    private Material validate(Material material) {
        try {
            var cert = material.certificate();
            cert.checkValidity(Date.from(clock.instant()));
            var subject = org.bouncycastle.asn1.x500.X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
            var commonName = subject.getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN);
            var purpose = subject.getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.OU);
            boolean[] usage = cert.getKeyUsage();
            if (cert.getBasicConstraints() >= 0 || usage == null || !usage[0]
                    || java.util.stream.IntStream.range(1, usage.length).anyMatch(index -> usage[index])
                    || cert.getExtendedKeyUsage() != null
                    || !(cert.getPublicKey() instanceof java.security.interfaces.EdECPublicKey publicKey)
                    || !"Ed25519".equals(publicKey.getParams().getName())
                    || !api.equals(material.state().api()) || commonName.length != 1 || purpose.length != 1
                    || !"NACT Server Interaction".equals(commonName[0].getFirst().getValue().toString())
                    || !"NACT Application Response".equals(purpose[0].getFirst().getValue().toString())) {
                throw new IllegalArgumentException();
            }
            var names = cert.getSubjectAlternativeNames();
            if (names == null || names.size() != 1 || names.stream().noneMatch(
                    name -> Integer.valueOf(6).equals(name.getFirst()) && api.equals(name.get(1)))) {
                throw new IllegalArgumentException();
            }
            PkiKeySupport.validateCertificatePath(cert,
                    PkiKeySupport.parseCertificates(material.state().chain()), Date.from(clock.instant()));
            return material;
        } catch (Exception error) {
            throw new IllegalStateException("Server interaction certificate validation failed.");
        }
    }

    private static String hash(byte[] data) throws Exception {
        return encode(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static String encode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private record State(String certificate, String chain, String privateKey, long issuerId, String api) {}
    private record Material(State state, X509Certificate certificate, PrivateKey privateKey) {}
}
