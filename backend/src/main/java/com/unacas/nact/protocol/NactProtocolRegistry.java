package com.unacas.nact.protocol;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.TreeMap;
import org.springframework.stereotype.Component;

@Component
public final class NactProtocolRegistry {
    private final NavigableMap<Integer, BundleVersion> bundleVersions;
    private final NavigableMap<Integer, AgentVersion> agentVersions;

    public NactProtocolRegistry() {
        this(
                List.of(new BundleVersion(
                        1, "NACT-BUNDLE-SIGN-V1", "NACT-BUNDLE-SIG-V1")),
                List.of(new AgentVersion(1, "NACT-SIGN-V1"),
                        new AgentVersion(2, "NACT-SIGN-V2", true),
                        new AgentVersion(3, "NACT-SIGN-V3", true, true)));
    }

    NactProtocolRegistry(
            Collection<BundleVersion> bundleVersions,
            Collection<AgentVersion> agentVersions) {
        this.bundleVersions = indexed(bundleVersions, BundleVersion::number, "bundle");
        this.agentVersions = indexed(agentVersions, AgentVersion::number, "agent");
    }

    public BundleVersion currentBundleVersion() {
        return bundleVersions.lastEntry().getValue();
    }

    public Optional<BundleVersion> bundleVersion(int number) {
        return Optional.ofNullable(bundleVersions.get(number));
    }

    public boolean supportsBundleVersion(int number) {
        return bundleVersions.containsKey(number);
    }

    public AgentVersion currentAgentVersion() {
        return agentVersions.lastEntry().getValue();
    }

    public Optional<AgentVersion> agentVersion(int number) {
        return Optional.ofNullable(agentVersions.get(number));
    }

    private static <T> NavigableMap<Integer, T> indexed(
            Collection<T> values,
            java.util.function.ToIntFunction<T> number,
            String kind) {
        if (values == null || values.isEmpty()) {
            throw new IllegalArgumentException("At least one " + kind + " protocol version is required.");
        }
        TreeMap<Integer, T> indexed = new TreeMap<>();
        for (T value : values) {
            int version = number.applyAsInt(value);
            if (version <= 0 || indexed.put(version, value) != null) {
                throw new IllegalArgumentException(
                        "Each " + kind + " protocol version must have a unique positive number.");
            }
        }
        return Collections.unmodifiableNavigableMap(indexed);
    }

    public record BundleVersion(int number, String signingDomain, String signaturePrefix) {
        public byte[] signingPayload(String bundleJson) {
            return (signingDomain + "\n" + bundleJson).getBytes(StandardCharsets.UTF_8);
        }

        public String signatureEnvelope(String algorithm, String encodedSignature) {
            return signaturePrefix + ":" + algorithm + ":" + encodedSignature;
        }
    }

    public record AgentVersion(int number, String signingDomain, boolean messageReceipts,
            boolean certifiedResponses) {
        public AgentVersion(int number, String signingDomain) {
            this(number, signingDomain, false, false);
        }

        public AgentVersion(int number, String signingDomain, boolean messageReceipts) {
            this(number, signingDomain, messageReceipts, false);
        }

        public String canonical(List<String> requestFields) {
            List<String> fields = new ArrayList<>(requestFields.size() + 2);
            fields.add(signingDomain);
            fields.add(String.valueOf(number));
            fields.addAll(requestFields);
            return String.join("\n", fields);
        }
    }
}
