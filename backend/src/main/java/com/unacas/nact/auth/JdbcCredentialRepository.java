package com.unacas.nact.auth;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class JdbcCredentialRepository implements CredentialRepository {
    private final JdbcTemplate jdbc;

    public JdbcCredentialRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return jdbc.query(
                "SELECT wc.credential_id,wc.transports FROM webauthn_credentials wc JOIN users u ON u.id=wc.user_id WHERE u.username=? AND u.status='ACTIVE' AND wc.status='ACTIVE' ORDER BY wc.id",
                (result, rowNumber) -> PublicKeyCredentialDescriptor.builder()
                        .id(new ByteArray(result.getBytes("credential_id")))
                        .transports(transports(result.getString("transports")))
                        .build(),
                username)
                .stream()
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return Optional.ofNullable(jdbc.query(
                        "SELECT webauthn_user_handle FROM users WHERE username=? AND status='ACTIVE'",
                        result -> result.next()
                                ? new ByteArray(result.getBytes("webauthn_user_handle"))
                                : null,
                        username));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return Optional.ofNullable(jdbc.query(
                "SELECT username FROM users WHERE webauthn_user_handle=? AND status='ACTIVE'",
                result -> result.next() ? result.getString("username") : null,
                userHandle.getBytes()));
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return Optional.ofNullable(jdbc.query(
                "SELECT wc.*,u.webauthn_user_handle FROM webauthn_credentials wc JOIN users u ON u.id=wc.user_id WHERE wc.credential_id=? AND u.webauthn_user_handle=? AND wc.status='ACTIVE' AND u.status='ACTIVE'",
                result -> result.next() ? registered(result) : null,
                credentialId.getBytes(),
                userHandle.getBytes()));
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return jdbc.query(
                "SELECT wc.*,u.webauthn_user_handle FROM webauthn_credentials wc JOIN users u ON u.id=wc.user_id WHERE wc.credential_id=? AND wc.status='ACTIVE' AND u.status='ACTIVE'",
                (result, rowNumber) -> registered(result),
                credentialId.getBytes())
                .stream()
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static RegisteredCredential registered(java.sql.ResultSet result)
            throws java.sql.SQLException {
        return RegisteredCredential.builder()
                .credentialId(new ByteArray(result.getBytes("credential_id")))
                .userHandle(new ByteArray(result.getBytes("webauthn_user_handle")))
                .publicKeyCose(new ByteArray(result.getBytes("public_key_cose")))
                .signatureCount(result.getLong("signature_count"))
                .transports(transports(result.getString("transports")))
                .backupEligible(result.getBoolean("backup_eligible"))
                .backupState(result.getBoolean("backup_state"))
                .build();
    }

    private static Set<AuthenticatorTransport> transports(String value) {
        if (value == null || value.isBlank()) return Set.of();
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(item -> !item.isEmpty())
                .map(AuthenticatorTransport::of)
                .collect(Collectors.toUnmodifiableSet());
    }
}
