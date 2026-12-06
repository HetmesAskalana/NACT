package com.unacas.nact.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.common.ApiException;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AttestationConveyancePreference;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.COSEAlgorithmIdentifier;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.PublicKeyCredentialParameters;
import com.yubico.webauthn.data.RegistrationExtensionInputs;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public final class WebAuthnService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Set<Long> ALLOWED_ALGORITHMS = Set.of(
            COSEAlgorithmIdentifier.ES256.getId(),
            COSEAlgorithmIdentifier.RS256.getId(),
            COSEAlgorithmIdentifier.EdDSA.getId());
    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;
    private final WebAuthnConfiguration configuration;
    private final WebAuthnAuthorizationService authorizations;
    private final AuthService auth;
    private final RelyingParty relyingParty;
    private final TransactionTemplate operationTransactions;
    private final TransactionTemplate claimTransactions;
    private final TransactionTemplate challengeInvalidationTransactions;
    private final Object challengeCreationMonitor = new Object();

    public WebAuthnService(
            JdbcTemplate jdbc,
            ObjectMapper objectMapper,
            JdbcCredentialRepository credentials,
            WebAuthnConfiguration configuration,
            WebAuthnAuthorizationService authorizations,
            AuthService auth,
            org.springframework.transaction.PlatformTransactionManager transactionManager) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
        this.configuration = configuration;
        this.authorizations = authorizations;
        this.auth = auth;
        this.operationTransactions = new TransactionTemplate(transactionManager);
        this.claimTransactions = new TransactionTemplate(transactionManager);
        this.claimTransactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.challengeInvalidationTransactions = new TransactionTemplate(transactionManager);
        this.challengeInvalidationTransactions.setPropagationBehavior(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.relyingParty = configuration.enabled()
                ? RelyingParty.builder()
                        .identity(RelyingPartyIdentity.builder()
                                .id(configuration.rpId())
                                .name(configuration.rpName())
                                .build())
                        .credentialRepository(credentials)
                        .origins(configuration.origins())
                        .preferredPubkeyParams(List.of(
                                PublicKeyCredentialParameters.ES256,
                                PublicKeyCredentialParameters.RS256,
                                PublicKeyCredentialParameters.EdDSA))
                        .attestationConveyancePreference(AttestationConveyancePreference.NONE)
                        .allowOriginPort(false)
                        .allowOriginSubdomain(false)
                        .allowUntrustedAttestation(true)
                        .validateSignatureCounter(false)
                        .build()
                : null;
    }

    public Ceremony startDiscoverableLogin(String requesterScope) {
        configuration.requireEnabled();
        return createChallenge(() -> {
            AssertionRequest request = relyingParty.startAssertion(StartAssertionOptions.builder()
                    .userVerification(UserVerificationRequirement.REQUIRED)
                    .timeout(configuration.challengeExpiresMinutes() * 60_000L)
                    .build());
            if (request.getUsername().isPresent()
                    || request.getPublicKeyCredentialRequestOptions()
                            .getAllowCredentials()
                            .isPresent()) {
                throw new IllegalStateException(
                        "Public passkey options must remain discoverable.");
            }
            return saveAssertionChallenge(
                    "LOGIN", null, request, scopeHash(requesterScope));
        });
    }

    public Ceremony startReauthentication(long userId, String currentSessionHash) {
        configuration.requireEnabled();
        return createChallenge(() -> {
            UserAccount user = user(userId, true);
            requireSessionForChallenge(userId, currentSessionHash);
            AssertionRequest request = relyingParty.startAssertion(StartAssertionOptions.builder()
                    .username(user.username())
                    .userVerification(UserVerificationRequirement.REQUIRED)
                    .timeout(configuration.challengeExpiresMinutes() * 60_000L)
                    .build());
            return saveAssertionChallenge("REAUTHENTICATE", userId, request, null);
        });
    }

    public Ceremony startRegistration(
            String restrictedToken,
            String continuationToken,
            WebAuthnAuthorizationService.Purpose expectedPurpose,
            Long currentUserId,
            String currentSessionHash,
            PasskeyRequestMetadata.Snapshot registrationMetadata) {
        configuration.requireEnabled();
        if (!expectedPurpose.usesRegistration()) {
            throw WebAuthnAuthorizationService.invalidAuthorization();
        }
        return createChallenge(() -> {
            WebAuthnAuthorizationService.AuthorizedOperation operation =
                    authorizations.lockRestrictedForOperation(
                            restrictedToken,
                            continuationToken,
                            expectedPurpose,
                            currentUserId,
                            currentSessionHash);
            authorizations.bindRegistrationDeviceIdentifier(operation, registrationMetadata);
            UserAccount user = user(operation.userId(), false);
            int activeCount = activeCredentialCount(operation.userId());
            if (activeCount >= configuration.maxCredentials()) {
                throw passkeyLimitReached();
            }
            PublicKeyCredentialCreationOptions request = relyingParty.startRegistration(
                    StartRegistrationOptions.builder()
                            .user(UserIdentity.builder()
                                    .name(user.username())
                                    .displayName(user.displayName())
                                    .id(new ByteArray(user.userHandle()))
                                    .build())
                            .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                                    .residentKey(ResidentKeyRequirement.REQUIRED)
                                    .userVerification(UserVerificationRequirement.REQUIRED)
                                    .build())
                            .extensions(RegistrationExtensionInputs.builder()
                                    .credProps()
                                    .build())
                            .timeout(configuration.challengeExpiresMinutes() * 60_000L)
                            .build());
            return saveRegistrationChallenge(operation, request);
        });
    }

    public AssertionCompletion finishAssertion(
            String ceremonyId,
            String credentialJson,
            String ceremonyType,
            Long expectedUserId,
            String expectedSessionHash) {
        configuration.requireEnabled();
        Challenge challenge = claim(ceremonyId, ceremonyType);
        if (!Objects.equals(challenge.userId(), expectedUserId)) {
            throw failure(FailureReason.CHALLENGE_BINDING_INVALID, null, false);
        }
        AssertionOutcome outcome = operationTransactions.execute(status ->
                finishAssertionInTransaction(
                        challenge, credentialJson, expectedUserId, expectedSessionHash));
        if (outcome == null) {
            throw new IllegalStateException("Passkey assertion transaction returned no outcome.");
        }
        if (outcome.failure() != null) throw outcome.failure();
        return outcome.completion();
    }

    private AssertionOutcome finishAssertionInTransaction(
            Challenge challenge,
            String credentialJson,
            Long expectedUserId,
            String expectedSessionHash) {
        LockedCredential locked = null;
        try {
            AssertionRequest request = AssertionRequest.fromJson(challenge.requestJson());
            requireChallengeHash(
                    challenge,
                    request.getPublicKeyCredentialRequestOptions().getChallenge().getBytes());
            UserAccount lockedUser = null;
            if (expectedUserId != null) {
                lockedUser = user(expectedUserId, true);
                lockExpectedSession(expectedUserId, expectedSessionHash);
            }
            var response = PublicKeyCredential.parseAssertionResponseJson(credentialJson);
            long resolvedUserId = expectedUserId == null
                    ? resolveCredentialOwner(response.getId().getBytes())
                    : expectedUserId;
            if (lockedUser == null) lockedUser = user(resolvedUserId, true);
            locked = lockCredential(
                    response.getId().getBytes(), resolvedUserId, lockedUser.userHandle());
            validateCredentialOwnership(locked, challenge, response, resolvedUserId);
            validateCredentialIntegrity(locked);

            AssertionResult result;
            try {
                result = relyingParty.finishAssertion(FinishAssertionOptions.builder()
                        .request(request)
                        .response(response)
                        .build());
            } catch (DataAccessException error) {
                throw error;
            } catch (Exception error) {
                throw failure(
                        classifyLibraryAssertionRejection(request, response), locked, false);
            }
            if (!result.isSuccess() || !result.isUserVerified()) {
                throw failure(FailureReason.ASSERTION_REJECTED, locked, false);
            }
            if (!MessageDigest.isEqual(
                            result.getCredentialId().getBytes(), locked.credentialId())
                    || !MessageDigest.isEqual(
                            result.getUserHandle().getBytes(), locked.userHandle())) {
                throw failure(FailureReason.OWNERSHIP_MISMATCH, locked, false);
            }
            BackupStateDecision backup = backupStateDecision(
                    locked.backupEligible(),
                    result.isBackupEligible(),
                    result.isBackedUp());
            if (!backup.accepted()) {
                throw failure(backup.failureReason(), locked, true);
            }
            CounterDecision counter = counterDecision(
                    locked.signatureCount(),
                    result.getSignatureCount(),
                    locked.backupEligible(),
                    result.isSignatureCounterValid());
            if (!counter.accepted()) {
                throw failure(FailureReason.SIGNATURE_COUNTER_ANOMALY, locked, true);
            }
            LocalDateTime now = LocalDateTime.now();
            if (jdbc.update(
                            "UPDATE webauthn_credentials SET signature_count=?,backup_state=?,last_used_at=?,updated_at=? WHERE id=? AND user_id=? AND status='ACTIVE' AND signature_count=? AND backup_eligible=? AND backup_state=?",
                            counter.nextStoredCount(),
                            backup.nextBackupState(),
                            now,
                            now,
                            locked.id(),
                            locked.userId(),
                            locked.signatureCount(),
                            locked.backupEligible(),
                            locked.backupState())
                    != 1) {
                throw failure(FailureReason.CREDENTIAL_CHANGED_CONCURRENTLY, locked, false);
            }
            return AssertionOutcome.success(new AssertionCompletion(
                    locked.userId(), locked.id(), now, counter.securityRisk()));
        } catch (VerificationFailure error) {
            return AssertionOutcome.failure(error);
        } catch (DataAccessException error) {
            throw error;
        } catch (Exception error) {
            return AssertionOutcome.failure(
                    failure(FailureReason.ASSERTION_REJECTED, locked, false));
        }
    }

    public MutationCompletion finishRegistration(
            String ceremonyId,
            String credentialJson,
            String restrictedToken,
            String continuationToken,
            Long currentUserId,
            String currentSessionHash) {
        configuration.requireEnabled();
        Challenge challenge = claim(ceremonyId, "REGISTER");
        if (challenge.userId() == null || challenge.authorizationId() == null) {
            throw failure(FailureReason.CHALLENGE_BINDING_INVALID, null, false);
        }
        MutationCompletion completion = operationTransactions.execute(status ->
                finishRegistrationInTransaction(
                        challenge,
                        credentialJson,
                        restrictedToken,
                        continuationToken,
                        currentUserId,
                        currentSessionHash));
        if (completion == null) {
            throw new IllegalStateException("Passkey registration transaction returned no result.");
        }
        return completion;
    }

    private MutationCompletion finishRegistrationInTransaction(
            Challenge challenge,
            String credentialJson,
            String restrictedToken,
            String continuationToken,
            Long currentUserId,
            String currentSessionHash) {
        try {
            WebAuthnAuthorizationService.AuthorizedOperation authorization =
                    authorizations.lockRestrictedForCompletion(
                            challenge.authorizationId(),
                            restrictedToken,
                            continuationToken,
                            Set.of(WebAuthnAuthorizationService.Purpose.ADD),
                            currentUserId,
                            currentSessionHash);
            if (authorization.userId() != challenge.userId()) {
                throw failure(FailureReason.AUTHORIZATION_BINDING_INVALID, null, false);
            }
            UserAccount user = user(authorization.userId(), false);
            int activeCount = activeCredentialCount(authorization.userId());
            if (activeCount >= configuration.maxCredentials()) {
                throw passkeyLimitReached();
            }

            PublicKeyCredentialCreationOptions request =
                    PublicKeyCredentialCreationOptions.fromJson(challenge.requestJson());
            requireChallengeHash(challenge, request.getChallenge().getBytes());
            if (!MessageDigest.isEqual(request.getUser().getId().getBytes(), user.userHandle())) {
                throw failure(FailureReason.CHALLENGE_BINDING_INVALID, null, false);
            }
            var response = PublicKeyCredential.parseRegistrationResponseJson(credentialJson);
            RegistrationResult result = relyingParty.finishRegistration(
                    FinishRegistrationOptions.builder()
                            .request(request)
                            .response(response)
                            .build());
            if (!result.isUserVerified()
                    || !satisfiesDiscoverableRequirement(result.isDiscoverable())
                    || result.isBackedUp() && !result.isBackupEligible()) {
                throw failure(FailureReason.REGISTRATION_REJECTED, null, false);
            }
            result.getParsedPublicKey();
            long algorithm = COSEAlgorithmIdentifier.fromPublicKey(result.getPublicKeyCose())
                    .map(COSEAlgorithmIdentifier::getId)
                    .filter(ALLOWED_ALGORITHMS::contains)
                    .orElseThrow(() ->
                            failure(FailureReason.UNSUPPORTED_CREDENTIAL_ALGORITHM, null, false));
            LocalDateTime now = LocalDateTime.now();
            CredentialMaterial material = new CredentialMaterial(
                    result.getKeyId().getId().getBytes(),
                    result.getPublicKeyCose().getBytes(),
                    algorithm,
                    result.getSignatureCount(),
                    normalizedTransports(result),
                    result.getAaguid().getBytes(),
                    result.getAuthenticatorAttachment()
                            .map(attachment -> attachment.getValue())
                            .orElse(null),
                    result.isBackupEligible(),
                    result.isBackedUp());
            long newCredentialRowId = persistCredential(
                    authorization,
                    material,
                    now);
            challengeInvalidationTransactions.executeWithoutResult(status ->
                    authorizations.invalidateOtherChallengesAfterClaim(
                            authorization.userId(), challenge.id(), now));
            authorizations.completeAndInvalidate(authorization, now, challenge.id());
            return new MutationCompletion(
                    authorization.userId(),
                    List.of(newCredentialRowId),
                    authorization.purpose(),
                    authorization.emailSnapshot(),
                    authorization.requestedLocale(),
                    false,
                    false,
                    new CredentialNotice(
                            authorization.newDeviceIdentifier(),
                            material.authenticatorAttachment(),
                            material.transports(),
                            material.backupEligible(),
                            material.backupState(),
                            now));
        } catch (ApiException | VerificationFailure | DataAccessException error) {
            throw error;
        } catch (Exception error) {
            throw failure(FailureReason.REGISTRATION_REJECTED, null, false);
        }
    }

    public MutationCompletion revokeCredentials(
            String restrictedToken,
            String continuationToken,
            long currentUserId,
            String currentSessionHash) {
        configuration.requireEnabled();
        MutationCompletion completion = operationTransactions.execute(status ->
                revokeCredentialsInTransaction(
                        restrictedToken,
                        continuationToken,
                        currentUserId,
                        currentSessionHash));
        if (completion == null) {
            throw new IllegalStateException("Passkey revocation transaction returned no result.");
        }
        return completion;
    }

    private MutationCompletion revokeCredentialsInTransaction(
            String restrictedToken,
            String continuationToken,
            long currentUserId,
            String currentSessionHash) {
        WebAuthnAuthorizationService.AuthorizedOperation authorization =
                authorizations.lockRestrictedForOperation(
                        restrictedToken,
                        continuationToken,
                        WebAuthnAuthorizationService.Purpose.DELETE,
                        currentUserId,
                        currentSessionHash);
        user(authorization.userId(), false);
        List<WebAuthnAuthorizationService.TargetCredential> targets =
                authorizations.lockTargets(authorization);
        if (targets.isEmpty()) throw WebAuthnAuthorizationService.invalidAuthorization();
        LocalDateTime now = LocalDateTime.now();
        for (WebAuthnAuthorizationService.TargetCredential target : targets) {
            if (jdbc.update(
                            "UPDATE webauthn_credentials SET status='REVOKED',revoked_at=?,updated_at=? WHERE id=? AND user_id=? AND status='ACTIVE'",
                            now,
                            now,
                            target.id(),
                            authorization.userId())
                    != 1) {
                throw WebAuthnAuthorizationService.invalidAuthorization();
            }
        }
        List<Long> targetIds = targets.stream()
                .map(WebAuthnAuthorizationService.TargetCredential::id)
                .toList();
        AuthService.PasskeySessionInvalidation sessionInvalidation =
                auth.invalidatePasskeySessions(targetIds, currentSessionHash);
        authorizations.completeAndInvalidate(authorization, now, null);
        return new MutationCompletion(
                authorization.userId(),
                targetIds,
                authorization.purpose(),
                authorization.emailSnapshot(),
                authorization.requestedLocale(),
                sessionInvalidation.sessionsInvalidated(),
                sessionInvalidation.currentSessionInvalidated(),
                null);
    }

    public List<Map<String, Object>> credentials(long userId) {
        configuration.requireEnabled();
        LocalDateTime now = LocalDateTime.now();
        return jdbc.query(
                "SELECT id,device_identifier,note,transports,authenticator_attachment,backup_eligible,backup_state,discoverable,status,created_at,last_used_at FROM webauthn_credentials WHERE user_id=? AND status='ACTIVE' ORDER BY id",
                (result, row) -> {
                    LocalDateTime createdAt =
                            result.getObject("created_at", LocalDateTime.class);
                    LocalDateTime lastUsedAt =
                            result.getObject("last_used_at", LocalDateTime.class);
                    LocalDateTime activity = lastUsedAt == null ? createdAt : lastUsedAt;
                    Map<String, Object> credential = new java.util.LinkedHashMap<>();
                    credential.put("id", result.getLong("id"));
                    credential.put("device_identifier", result.getString("device_identifier"));
                    credential.put("note", result.getString("note"));
                    credential.put("transports", result.getString("transports"));
                    credential.put(
                            "authenticator_attachment",
                            result.getString("authenticator_attachment"));
                    credential.put("backup_eligible", result.getBoolean("backup_eligible"));
                    credential.put("backup_state", result.getBoolean("backup_state"));
                    credential.put("discoverable", result.getBoolean("discoverable"));
                    credential.put("status", result.getString("status"));
                    credential.put("created_at", createdAt);
                    credential.put("last_used_at", lastUsedAt);
                    credential.put("last_activity_at", activity);
                    credential.put("inactive_180_days", inactiveFor180Days(activity, now));
                    return credential;
                },
                userId);
    }

    public String updateCredentialNote(long userId, long credentialRowId, Object value) {
        configuration.requireEnabled();
        String note = credentialNote(value);
        int updated = jdbc.update(
                "UPDATE webauthn_credentials SET note=?,updated_at=? WHERE id=? AND user_id=? AND status='ACTIVE'",
                note,
                LocalDateTime.now(),
                credentialRowId,
                userId);
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.NOT_FOUND,
                    "PASSKEY_NOT_FOUND",
                    "The active passkey was not found.");
        }
        return note;
    }

    long persistCredential(
            WebAuthnAuthorizationService.AuthorizedOperation authorization,
            CredentialMaterial material,
            LocalDateTime now) {
        try {
            if (!WebAuthnAuthorizationService.validDeviceIdentifier(
                    authorization.newDeviceIdentifier())) {
                throw WebAuthnAuthorizationService.invalidAuthorization();
            }
            jdbc.update(
                    "INSERT INTO webauthn_credentials(user_id,credential_id,public_key_cose,public_key_cose_sha256,cose_algorithm,signature_count,transports,aaguid,authenticator_attachment,backup_eligible,backup_state,discoverable,device_identifier,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    authorization.userId(),
                    material.credentialId(),
                    material.publicKeyCose(),
                    hashBytes(material.publicKeyCose()),
                    material.algorithm(),
                    material.signatureCount(),
                    material.transports(),
                    material.aaguid(),
                    material.authenticatorAttachment(),
                    material.backupEligible(),
                    material.backupState(),
                    true,
                    authorization.newDeviceIdentifier(),
                    "ACTIVE",
                    now,
                    now);
        } catch (DuplicateKeyException error) {
            throw failure(FailureReason.CREDENTIAL_ALREADY_REGISTERED, null, false);
        }
        Long newCredentialRowId = jdbc.queryForObject("SELECT LAST_INSERT_ID()", Long.class);
        if (newCredentialRowId == null || newCredentialRowId <= 0) {
            throw new IllegalStateException("Credential insert did not return an identifier.");
        }
        return newCredentialRowId;
    }

    private Ceremony createChallenge(Supplier<Ceremony> operation) {
        synchronized (challengeCreationMonitor) {
            Ceremony ceremony = claimTransactions.execute(status -> operation.get());
            if (ceremony == null) {
                throw new IllegalStateException(
                        "WebAuthn challenge transaction returned no result.");
            }
            return ceremony;
        }
    }

    private Ceremony saveAssertionChallenge(
            String type, Long userId, AssertionRequest request, String requesterHash) {
        try {
            return saveChallenge(
                    type,
                    userId,
                    null,
                    requesterHash,
                    request.toJson(),
                    request.toCredentialsGetJson(),
                    request.getPublicKeyCredentialRequestOptions().getChallenge().getBytes());
        } catch (Exception error) {
            throw new IllegalStateException("Failed to serialize WebAuthn assertion options.", error);
        }
    }

    private Ceremony saveRegistrationChallenge(
            WebAuthnAuthorizationService.AuthorizedOperation operation,
            PublicKeyCredentialCreationOptions request) {
        try {
            return saveChallenge(
                    "REGISTER",
                    operation.userId(),
                    operation.id(),
                    null,
                    request.toJson(),
                    request.toCredentialsCreateJson(),
                    request.getChallenge().getBytes());
        } catch (Exception error) {
            throw new IllegalStateException("Failed to serialize WebAuthn registration options.", error);
        }
    }

    private Ceremony saveChallenge(
            String type,
            Long userId,
            Long authorizationId,
            String requesterHash,
            String requestJson,
            String browserOptionsJson,
            byte[] signedChallenge) {
        LocalDateTime now = LocalDateTime.now();
        expireExcessChallenges(type, userId, authorizationId, requesterHash, now);
        String ceremonyToken = randomToken();
        jdbc.update(
                "INSERT INTO webauthn_challenges(ceremony_token_hash,challenge_hash,ceremony_type,user_id,authorization_id,requester_hash,request_json,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                hashText(ceremonyToken),
                hashBytes(signedChallenge),
                type,
                userId,
                authorizationId,
                requesterHash,
                requestJson,
                now.plusMinutes(configuration.challengeExpiresMinutes()),
                now);
        return new Ceremony(ceremonyToken, browserPublicKeyOptions(objectMapper, browserOptionsJson));
    }

    private void expireExcessChallenges(
            String type,
            Long userId,
            Long authorizationId,
            String requesterHash,
            LocalDateTime now) {
        String binding;
        Object bindingValue;
        if (authorizationId != null) {
            binding = "authorization_id=?";
            bindingValue = authorizationId;
        } else if (userId != null) {
            binding = "user_id=?";
            bindingValue = userId;
        } else {
            binding = "requester_hash=?";
            bindingValue = requesterHash;
        }
        List<Long> active = jdbc.queryForList(
                "SELECT id FROM webauthn_challenges WHERE ceremony_type=? AND " + binding
                        + " AND consumed_at IS NULL AND expires_at>? ORDER BY created_at DESC,id DESC FOR UPDATE",
                Long.class,
                type,
                bindingValue,
                now);
        int keep = configuration.maxPendingCeremonies() - 1;
        for (int index = keep; index < active.size(); index++) {
            jdbc.update(
                    "UPDATE webauthn_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
                    now,
                    active.get(index));
        }
    }

    private Challenge claim(String ceremonyToken, String type) {
        if (!WebAuthnAuthorizationService.validToken(ceremonyToken)) {
            throw failure(FailureReason.CHALLENGE_UNKNOWN, null, false);
        }
        return claimTransactions.execute(status -> {
            LocalDateTime now = LocalDateTime.now();
            Challenge challenge = jdbc.query(
                    "SELECT id,user_id,authorization_id,request_json,challenge_hash,expires_at,consumed_at FROM webauthn_challenges WHERE ceremony_token_hash=? AND ceremony_type=? FOR UPDATE",
                    result -> result.next()
                            ? new Challenge(
                                    result.getLong("id"),
                                    result.getObject("user_id", Long.class),
                                    result.getObject("authorization_id", Long.class),
                                    result.getString("request_json"),
                                    result.getString("challenge_hash"),
                                    result.getObject("expires_at", LocalDateTime.class),
                                    result.getObject("consumed_at", LocalDateTime.class))
                            : null,
                    hashText(ceremonyToken),
                    type);
            if (challenge == null) {
                throw failure(FailureReason.CHALLENGE_UNKNOWN, null, false);
            }
            if (challenge.consumedAt() != null) {
                throw failure(FailureReason.CHALLENGE_REPLAYED, null, false);
            }
            if (challenge.expiresAt() == null || !challenge.expiresAt().isAfter(now)) {
                throw failure(FailureReason.CHALLENGE_EXPIRED, null, false);
            }
            if (jdbc.update(
                            "UPDATE webauthn_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>?",
                            now,
                            challenge.id(),
                            now)
                    != 1) {
                throw failure(FailureReason.CHALLENGE_REPLAYED, null, false);
            }
            return challenge;
        });
    }

    private long resolveCredentialOwner(byte[] credentialId) {
        if (credentialId == null || credentialId.length == 0 || credentialId.length > 1024) {
            throw failure(FailureReason.UNKNOWN_CREDENTIAL, null, false);
        }
        Long userId = jdbc.query(
                "SELECT user_id FROM webauthn_credentials WHERE credential_id=?",
                result -> result.next() ? result.getLong(1) : null,
                credentialId);
        if (userId == null) {
            throw failure(FailureReason.UNKNOWN_CREDENTIAL, null, false);
        }
        return userId;
    }

    private LockedCredential lockCredential(
            byte[] credentialId, long expectedUserId, byte[] expectedUserHandle) {
        if (credentialId == null || credentialId.length == 0 || credentialId.length > 1024) {
            throw failure(FailureReason.UNKNOWN_CREDENTIAL, null, false);
        }
        LockedCredential credential = jdbc.query(
                "SELECT id,user_id,credential_id,public_key_cose,public_key_cose_sha256,cose_algorithm,signature_count,backup_eligible,backup_state,status FROM webauthn_credentials WHERE credential_id=? FOR UPDATE",
                result -> result.next()
                        ? new LockedCredential(
                                result.getLong("id"),
                                result.getLong("user_id"),
                                result.getBytes("credential_id"),
                                result.getBytes("public_key_cose"),
                                result.getString("public_key_cose_sha256"),
                                result.getLong("cose_algorithm"),
                                result.getLong("signature_count"),
                                result.getBoolean("backup_eligible"),
                                result.getBoolean("backup_state"),
                                result.getString("status"),
                                expectedUserHandle)
                        : null,
                credentialId);
        if (credential == null) {
            throw failure(FailureReason.UNKNOWN_CREDENTIAL, null, false);
        }
        return credential;
    }

    private void validateCredentialOwnership(
            LockedCredential credential,
            Challenge challenge,
            PublicKeyCredential<
                            com.yubico.webauthn.data.AuthenticatorAssertionResponse,
                            com.yubico.webauthn.data.ClientAssertionExtensionOutputs>
                    response,
            long expectedUserId) {
        if (!"ACTIVE".equals(credential.status())) {
            throw failure(FailureReason.CREDENTIAL_NOT_ACTIVE, credential, false);
        }
        if ((challenge.userId() != null && challenge.userId() != credential.userId())
                || expectedUserId != credential.userId()) {
            throw failure(FailureReason.OWNERSHIP_MISMATCH, credential, false);
        }
        byte[] responseHandle = response.getResponse().getUserHandle()
                .map(ByteArray::getBytes)
                .orElse(null);
        if (credential.userHandle() == null
                || credential.userHandle().length != 32
                || (responseHandle == null && challenge.userId() == null)
                || (responseHandle != null
                        && !MessageDigest.isEqual(responseHandle, credential.userHandle()))) {
            throw failure(FailureReason.OWNERSHIP_MISMATCH, credential, false);
        }
    }

    private void validateCredentialIntegrity(LockedCredential credential) {
        try {
            if (credential.publicKeyCose() == null
                    || credential.publicKeyCose().length == 0
                    || credential.publicKeyCoseSha256() == null) {
                markCredentialCorrupt(credential);
                throw failure(
                        FailureReason.CREDENTIAL_PUBLIC_KEY_CORRUPT, credential, true);
            }
            String expectedHash = hashBytes(credential.publicKeyCose());
            if (!MessageDigest.isEqual(
                            expectedHash.getBytes(StandardCharsets.US_ASCII),
                            credential.publicKeyCoseSha256()
                                    .getBytes(StandardCharsets.US_ASCII))) {
                markCredentialCorrupt(credential);
                throw failure(
                        FailureReason.CREDENTIAL_PUBLIC_KEY_CORRUPT, credential, true);
            }
            long actualAlgorithm = COSEAlgorithmIdentifier.fromPublicKey(
                            new ByteArray(credential.publicKeyCose()))
                    .map(COSEAlgorithmIdentifier::getId)
                    .orElse(Long.MIN_VALUE);
            if (!ALLOWED_ALGORITHMS.contains(actualAlgorithm)
                    || actualAlgorithm != credential.coseAlgorithm()) {
                markCredentialCorrupt(credential);
                throw failure(
                        FailureReason.CREDENTIAL_PUBLIC_KEY_CORRUPT, credential, true);
            }
        } catch (VerificationFailure error) {
            throw error;
        } catch (Exception error) {
            markCredentialCorrupt(credential);
            throw failure(FailureReason.CREDENTIAL_PUBLIC_KEY_CORRUPT, credential, true);
        }
    }

    private FailureReason classifyLibraryAssertionRejection(
            AssertionRequest request,
            PublicKeyCredential<
                            com.yubico.webauthn.data.AuthenticatorAssertionResponse,
                            com.yubico.webauthn.data.ClientAssertionExtensionOutputs>
                    response) {
        var clientData = response.getResponse().getClientData();
        if (!configuration.origin().equals(clientData.getOrigin())) {
            return FailureReason.CLIENT_DATA_ORIGIN_MISMATCH;
        }
        if (!"webauthn.get".equals(clientData.getType())) {
            return FailureReason.CLIENT_DATA_TYPE_INVALID;
        }
        if (!MessageDigest.isEqual(
                request.getPublicKeyCredentialRequestOptions().getChallenge().getBytes(),
                clientData.getChallenge().getBytes())) {
            return FailureReason.SIGNED_CHALLENGE_MISMATCH;
        }
        var flags = response.getResponse().getParsedAuthenticatorData().getFlags();
        if (!flags.UP) return FailureReason.USER_PRESENCE_REQUIRED;
        if (!flags.UV) return FailureReason.USER_VERIFICATION_REQUIRED;
        return FailureReason.CRYPTOGRAPHIC_ASSERTION_REJECTED;
    }

    private boolean lockSession(long expectedUserId, String expectedSessionHash) {
        Long sessionUserId = expectedSessionHash == null
                ? null
                : jdbc.query(
                        "SELECT user_id FROM sessions WHERE token=? AND user_id=? AND expires_at>? FOR UPDATE",
                        result -> result.next() ? result.getLong(1) : null,
                        expectedSessionHash,
                        expectedUserId,
                        LocalDateTime.now());
        return sessionUserId != null && sessionUserId == expectedUserId;
    }

    private void lockExpectedSession(long expectedUserId, String expectedSessionHash) {
        if (!lockSession(expectedUserId, expectedSessionHash)) {
            throw failure(FailureReason.SESSION_BINDING_INVALID, null, false);
        }
    }

    private void requireSessionForChallenge(long expectedUserId, String expectedSessionHash) {
        if (!lockSession(expectedUserId, expectedSessionHash)) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "Authentication is required.");
        }
    }

    private void markCredentialCorrupt(LockedCredential credential) {
        LocalDateTime now = LocalDateTime.now();
        int updated = jdbc.update(
                "UPDATE webauthn_credentials SET status='CORRUPT',corrupted_at=?,updated_at=? WHERE id=? AND status='ACTIVE'",
                now,
                now,
                credential.id());
        if (updated == 1) {
            auth.invalidatePasskeySessions(List.of(credential.id()), null);
        }
    }

    private UserAccount user(long userId, boolean lock) {
        UserAccount user = jdbc.query(
                "SELECT username,display_name,webauthn_user_handle FROM users WHERE id=? AND status='ACTIVE'"
                        + (lock ? " FOR UPDATE" : ""),
                result -> result.next()
                        ? new UserAccount(
                                result.getString("username"),
                                Objects.toString(
                                        result.getString("display_name"),
                                        result.getString("username")),
                                result.getBytes("webauthn_user_handle"))
                        : null,
                userId);
        if (user == null || user.userHandle() == null || user.userHandle().length != 32) {
            throw failure(FailureReason.USER_NOT_ACTIVE, null, false);
        }
        return user;
    }

    private int activeCredentialCount(long userId) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=? AND status='ACTIVE' FOR UPDATE",
                Integer.class,
                userId);
        return count == null ? 0 : count;
    }

    private void requireChallengeHash(Challenge challenge, byte[] signedChallenge) {
        String actual = hashBytes(signedChallenge);
        if (challenge.challengeHash() == null
                || !MessageDigest.isEqual(
                        challenge.challengeHash().getBytes(StandardCharsets.US_ASCII),
                        actual.getBytes(StandardCharsets.US_ASCII))) {
            throw failure(FailureReason.CHALLENGE_DATA_CORRUPT, null, false);
        }
    }

    static JsonNode browserPublicKeyOptions(ObjectMapper mapper, String browserOptionsJson) {
        try {
            JsonNode wrapper = mapper.readTree(browserOptionsJson);
            if (!wrapper.isObject()
                    || wrapper.size() != 1
                    || !wrapper.has("publicKey")
                    || !wrapper.get("publicKey").isObject()
                    || wrapper.get("publicKey").has("publicKey")) {
                throw new IllegalStateException(
                        "The WebAuthn library returned malformed browser options JSON.");
            }
            return wrapper.get("publicKey");
        } catch (IllegalStateException error) {
            throw error;
        } catch (Exception error) {
            throw new IllegalStateException(
                    "The WebAuthn library returned invalid browser options JSON.", error);
        }
    }

    static CounterDecision counterDecision(
            long storedCount,
            long presentedCount,
            boolean backupEligible,
            boolean libraryCounterValid) {
        if (storedCount < 0 || presentedCount < 0) {
            return new CounterDecision(false, storedCount, false);
        }
        boolean monotonic = (storedCount == 0 && presentedCount == 0)
                || presentedCount > storedCount;
        if (monotonic && libraryCounterValid) {
            return new CounterDecision(
                    true, Math.max(storedCount, presentedCount), false);
        }
        if (!monotonic && backupEligible) {
            return new CounterDecision(
                    true, Math.max(storedCount, presentedCount), true);
        }
        return new CounterDecision(false, storedCount, false);
    }

    static BackupStateDecision backupStateDecision(
            boolean storedBackupEligible,
            boolean presentedBackupEligible,
            boolean presentedBackupState) {
        if (storedBackupEligible != presentedBackupEligible) {
            return new BackupStateDecision(
                    false, false, FailureReason.BACKUP_ELIGIBILITY_CHANGED);
        }
        if (presentedBackupState && !presentedBackupEligible) {
            return new BackupStateDecision(
                    false, false, FailureReason.INVALID_BACKUP_STATE);
        }
        return new BackupStateDecision(true, presentedBackupState, null);
    }

    static boolean inactiveFor180Days(LocalDateTime activity, LocalDateTime now) {
        return activity != null && activity.isBefore(now.minusDays(180));
    }

    static boolean satisfiesDiscoverableRequirement(Optional<Boolean> reportedDiscoverable) {
        return reportedDiscoverable.orElse(true);
    }

    static String credentialNote(Object value) {
        if (value == null) return null;
        if (!(value instanceof String text)) {
            throw invalidPasskeyNote();
        }
        if (text.chars().anyMatch(Character::isISOControl)) {
            throw invalidPasskeyNote();
        }
        String note = text.trim();
        if (note.isBlank()) return null;
        if (note.length() > 128) {
            throw invalidPasskeyNote();
        }
        return note;
    }

    private static ApiException invalidPasskeyNote() {
        return new ApiException(
                HttpStatus.BAD_REQUEST,
                "INVALID_PASSKEY_NOTE",
                "Passkey notes must not exceed 128 characters or contain control characters.");
    }

    private static String normalizedTransports(RegistrationResult result) {
        return result.getKeyId()
                .getTransports()
                .map(value -> value.stream()
                        .map(transport -> transport.getId().toLowerCase(java.util.Locale.ROOT))
                        .distinct()
                        .sorted()
                        .reduce((left, right) -> left + "," + right)
                        .orElse(""))
                .filter(value -> !value.isBlank())
                .orElse(null);
    }

    private static ApiException passkeyLimitReached() {
        return new ApiException(
                HttpStatus.CONFLICT,
                "PASSKEY_LIMIT_REACHED",
                "The account has reached its passkey limit.");
    }

    private static VerificationFailure failure(
            FailureReason reason, LockedCredential credential, boolean notifyOwner) {
        return new VerificationFailure(
                reason, credential == null ? null : credential.userId(), notifyOwner);
    }

    private static String randomToken() {
        byte[] token = new byte[32];
        RANDOM.nextBytes(token);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(token);
    }

    private static String scopeHash(String value) {
        return hashText(Objects.toString(value, ""));
    }

    private static String hashText(String value) {
        return hashBytes(Objects.toString(value, "").getBytes(StandardCharsets.UTF_8));
    }

    private static String hashBytes(byte[] value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value));
        } catch (Exception error) {
            throw new IllegalStateException("SHA-256 is unavailable.", error);
        }
    }

    public record Ceremony(String ceremonyId, JsonNode publicKey) {}

    public record AssertionCompletion(
            long userId,
            long credentialRowId,
            LocalDateTime verifiedAt,
            boolean counterSecurityRisk) {
        public AssertionCompletion(
                long userId, long credentialRowId, LocalDateTime verifiedAt) {
            this(userId, credentialRowId, verifiedAt, false);
        }
    }

    public record MutationCompletion(
            long userId,
            List<Long> credentialRowIds,
            WebAuthnAuthorizationService.Purpose purpose,
            String recipient,
            String locale,
            boolean sessionsInvalidated,
            boolean currentSessionInvalidated,
            CredentialNotice credentialNotice) {
        public MutationCompletion(
                long userId,
                List<Long> credentialRowIds,
                WebAuthnAuthorizationService.Purpose purpose,
                String recipient,
                String locale) {
            this(
                    userId,
                    List.copyOf(credentialRowIds),
                    purpose,
                    recipient,
                    locale,
                    false,
                    false,
                    null);
        }

        public MutationCompletion(
                long userId,
                List<Long> credentialRowIds,
                WebAuthnAuthorizationService.Purpose purpose,
                String recipient,
                String locale,
                CredentialNotice credentialNotice) {
            this(
                    userId,
                    List.copyOf(credentialRowIds),
                    purpose,
                    recipient,
                    locale,
                    false,
                    false,
                    credentialNotice);
        }

        public MutationCompletion {
            credentialRowIds = List.copyOf(credentialRowIds);
            if (currentSessionInvalidated && !sessionsInvalidated) {
                throw new IllegalArgumentException(
                        "The current session cannot be invalidated without a session change.");
            }
            if (purpose == WebAuthnAuthorizationService.Purpose.ADD && sessionsInvalidated) {
                throw new IllegalArgumentException("Adding a passkey cannot invalidate sessions.");
            }
        }
    }

    public record CredentialNotice(
            String deviceIdentifier,
            String authenticatorAttachment,
            String transports,
            boolean backupEligible,
            boolean backupState,
            LocalDateTime createdAt) {}

    record CounterDecision(boolean accepted, long nextStoredCount, boolean securityRisk) {}

    record BackupStateDecision(
            boolean accepted, boolean nextBackupState, FailureReason failureReason) {}

    private record AssertionOutcome(
            AssertionCompletion completion, VerificationFailure failure) {
        private static AssertionOutcome success(AssertionCompletion completion) {
            return new AssertionOutcome(completion, null);
        }

        private static AssertionOutcome failure(VerificationFailure failure) {
            return new AssertionOutcome(null, failure);
        }
    }

    record CredentialMaterial(
            byte[] credentialId,
            byte[] publicKeyCose,
            long algorithm,
            long signatureCount,
            String transports,
            byte[] aaguid,
            String authenticatorAttachment,
            boolean backupEligible,
            boolean backupState) {}

    public enum FailureReason {
        CHALLENGE_UNKNOWN,
        CHALLENGE_REPLAYED,
        CHALLENGE_EXPIRED,
        CHALLENGE_DATA_CORRUPT,
        CHALLENGE_BINDING_INVALID,
        AUTHORIZATION_BINDING_INVALID,
        SESSION_BINDING_INVALID,
        UNKNOWN_CREDENTIAL,
        CREDENTIAL_NOT_ACTIVE,
        CREDENTIAL_PUBLIC_KEY_CORRUPT,
        USER_NOT_ACTIVE,
        OWNERSHIP_MISMATCH,
        ASSERTION_REJECTED,
        CLIENT_DATA_ORIGIN_MISMATCH,
        CLIENT_DATA_TYPE_INVALID,
        SIGNED_CHALLENGE_MISMATCH,
        USER_PRESENCE_REQUIRED,
        USER_VERIFICATION_REQUIRED,
        CRYPTOGRAPHIC_ASSERTION_REJECTED,
        BACKUP_ELIGIBILITY_CHANGED,
        INVALID_BACKUP_STATE,
        SIGNATURE_COUNTER_ANOMALY,
        CREDENTIAL_CHANGED_CONCURRENTLY,
        REGISTRATION_REJECTED,
        UNSUPPORTED_CREDENTIAL_ALGORITHM,
        CREDENTIAL_ALREADY_REGISTERED
    }

    public static final class VerificationFailure extends RuntimeException {
        private final FailureReason reason;
        private final Long userId;
        private final boolean notifyOwner;

        private VerificationFailure(FailureReason reason, Long userId, boolean notifyOwner) {
            super("Passkey verification failed.");
            this.reason = reason;
            this.userId = userId;
            this.notifyOwner = notifyOwner;
        }

        public FailureReason reason() {
            return reason;
        }

        public Long userId() {
            return userId;
        }

        public boolean notifyOwner() {
            return notifyOwner;
        }
    }

    private record Challenge(
            long id,
            Long userId,
            Long authorizationId,
            String requestJson,
            String challengeHash,
            LocalDateTime expiresAt,
            LocalDateTime consumedAt) {}

    private record UserAccount(String username, String displayName, byte[] userHandle) {}

    private record LockedCredential(
            long id,
            long userId,
            byte[] credentialId,
            byte[] publicKeyCose,
            String publicKeyCoseSha256,
            long coseAlgorithm,
            long signatureCount,
            boolean backupEligible,
            boolean backupState,
            String status,
            byte[] userHandle) {}
}
