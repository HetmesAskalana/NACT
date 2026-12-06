package com.unacas.nact.packagegen;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.auth.BrowserOriginPolicy;
import com.unacas.nact.pki.PkiService;
import com.unacas.nact.protocol.NactProtocolRegistry;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;

@org.springframework.stereotype.Service
public class BundleService {
    private final ObjectMapper om;
    private final String publicBaseUrl;
    private final PkiService pki;
    private final NactProtocolRegistry protocols;

    public BundleService(
            ObjectMapper om,
            @Value("${nact.public-base-url}") String publicBaseUrl,
            PkiService pki,
            NactProtocolRegistry protocols) {
        this.om = om;
        this.publicBaseUrl = BrowserOriginPolicy.normalizePublicBaseUrl(publicBaseUrl);
        this.pki = pki;
        this.protocols = protocols;
    }

    public Map<String, String> bundle(long taskId, String taskKey, Map<String, Object> cert)
            throws Exception {
        int bundleVersion = bundleVersion(cert);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("task_id", taskKey);
        data.put("api_base_path", publicBaseUrl + "/api");
        data.put("client_cert", cert.get("cert_pem"));
        data.put("client_private_key", cert.get("private_key_pem"));
        data.put("client_cert_fingerprint", cert.get("cert_fingerprint"));
        data.put("issuer_fingerprint", cert.get("issuer_fingerprint"));
        data.put("ca_chain", cert.get("ca_chain"));
        data.put("bundle_version", bundleVersion);
        data.put("cert_not_before", timestamp(cert.get("not_before")));
        data.put("cert_not_after", timestamp(cert.get("not_after")));
        data.put("cert_validity_days", pki.validityDays());
        data.put("server_renew_before_days", pki.renewBeforeDays());
        data.put("signature_algorithm", "Ed25519");
        data.put("server_response_public_key", pki.agentMessagePublicKey());
        String json = om.writeValueAsString(data);
        String signature = pki.signBundle(
                ((Number) cert.get("issuer_id")).longValue(), bundleVersion, json);
        return Map.of("bundle", json, "signature", signature);
    }

    private int bundleVersion(Map<String, Object> certificate) {
        Object value = certificate.get("bundle_version");
        if (!(value instanceof Number number)
                || protocols.bundleVersion(number.intValue()).isEmpty()) {
            throw new IllegalArgumentException(
                    "The task credential has an unsupported bundle version.");
        }
        return number.intValue();
    }

    private static String timestamp(Object value) {
        if (value instanceof OffsetDateTime time) return time.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        if (value instanceof LocalDateTime time) {
            return time.atZone(ZoneId.systemDefault()).toOffsetDateTime().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        }
        if (value instanceof java.sql.Timestamp time) {
            return time.toLocalDateTime()
                    .atZone(ZoneId.systemDefault())
                    .toOffsetDateTime()
                    .format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        }
        throw new IllegalArgumentException("Certificate time is missing or invalid.");
    }

}
