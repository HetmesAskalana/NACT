package com.unacas.nact.auth;

import com.unacas.nact.common.ApiException;
import com.unacas.nact.realtime.SseHub;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.dao.DataAccessException;
import com.unacas.nact.common.DatabaseConflicts;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class WebAuthnAuthorizationService {
    static final String CONTINUATION_OWNER_INITIATOR = "INITIATOR";
    static final String CONTINUATION_OWNER_LINK_BROWSER = "LINK_BROWSER";
    private static final String AUTHORIZATION_EVENT = "passkey-authorization-updated";
    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final WebAuthnConfiguration configuration;
    private final SseHub sse;

    public WebAuthnAuthorizationService(
            JdbcTemplate jdbc,
            WebAuthnConfiguration configuration,
            SseHub sse) {
        this.jdbc = jdbc;
        this.configuration = configuration;
        this.sse = sse;
    }

    @Transactional
    public IssuedEmailAuthorization issueNormal(
            long userId,
            long requestedBy,
            Purpose purpose,
            List<Long> targetCredentialRowIds,
            String locale,
            String currentSessionHash,
            PasskeyRequestMetadata.Snapshot requestMetadata) {
        configuration.requireEnabled();
        if (purpose == null || requestedBy != userId) throw invalidAuthorization();
        LocalDateTime now = LocalDateTime.now();
        UserEmail user = requireVerifiedUser(userId, true);
        requireRecentCurrentSession(userId, currentSessionHash);
        List<TargetCredential> targets =
                requireRequestedTargetBindings(userId, purpose, targetCredentialRowIds, true);
        if (purpose == Purpose.ADD
                && activeCredentialCount(userId) >= configuration.maxCredentials()) {
            throw passkeyLimitReached();
        }
        requireRequestMetadata(requestMetadata);
        String newDeviceIdentifier = purpose.usesRegistration()
                ? requestMetadata.identifier()
                : null;
        supersedeOutstanding(userId, now);
        return insert(
                user,
                requestedBy,
                purpose,
                targets,
                newDeviceIdentifier,
                locale,
                currentSessionHash,
                requestMetadata);
    }

    public AuthorizationView inspectEmail(String emailToken, Purpose expectedPurpose) {
        return inspectEmail(emailToken, expectedPurpose, null, null).view();
    }

    public EmailInspection inspectEmail(
            String emailToken,
            Purpose expectedPurpose,
            String currentSessionHash,
            String browserBinding) {
        configuration.requireEnabled();
        if (!validToken(emailToken)) throw invalidAuthorization();
        AuthorizedOperation operation = findByEmailToken(emailToken, false);
        UserEmail currentUser = currentAccount(operation, false);
        validatePendingEmail(operation, currentUser, expectedPurpose);
        List<TargetCredential> targets = requireStoredTargetBindings(operation, false);
        return new EmailInspection(
                operation.view(operation.emailExpiresAt(), targetViews(targets)),
                operation.purpose().usesRegistration()
                        && initiatingContextMatches(
                                operation,
                                currentSessionHash,
                                browserBinding,
                                LocalDateTime.now(),
                                false));
    }

    @Transactional
    public EmailVerificationResult verifyEmail(
            String emailToken,
            Purpose expectedPurpose,
            CompletionTarget completionTarget,
            Long linkBrowserUserId) {
        return verifyEmail(
                emailToken,
                expectedPurpose,
                completionTarget,
                linkBrowserUserId,
                null,
                null);
    }

    @Transactional
    public EmailVerificationResult verifyEmail(
            String emailToken,
            Purpose expectedPurpose,
            CompletionTarget completionTarget,
            Long linkBrowserUserId,
            String currentSessionHash,
            String browserBinding) {
        configuration.requireEnabled();
        if (!validToken(emailToken) || completionTarget == null) throw invalidAuthorization();
        LocalDateTime now = LocalDateTime.now();
        AuthorizedOperation operation = findByEmailToken(emailToken, true);
        UserEmail currentUser = currentAccount(operation, true);
        validatePendingEmail(operation, currentUser, expectedPurpose);
        if (completionTarget.continuesOnLinkPage()
                && linkBrowserUserId != null
                && linkBrowserUserId != operation.userId()) {
            throw invalidAuthorization();
        }

        List<TargetCredential> targets = requireStoredTargetBindings(operation, true);
        if (completionTarget == CompletionTarget.INITIATING_BROWSER) {
            if (!activeInitiatingSessionExists(operation, now, true)) {
                throw invalidAuthorization();
            }
            int updated = jdbc.update(
                    "UPDATE webauthn_authorizations SET status='EMAIL_VERIFIED',email_verified_at=? WHERE id=? AND status='EMAIL_PENDING' AND email_verified_at IS NULL AND consumed_at IS NULL AND email_expires_at>?",
                    now,
                    operation.id(),
                    now);
            if (updated != 1) throw invalidAuthorization();
            AuthorizationView view = operation.view(
                    operation.emailExpiresAt(), targetViews(targets));
            publishAfterCommit(operation.userId());
            return new EmailVerificationResult(
                    operation.userId(), false, null, null, view);
        }
        if (!completionTarget.continuesOnLinkPage()
                || !operation.purpose().usesRegistration()) {
            throw invalidAuthorization();
        }
        if (completionTarget == CompletionTarget.LINK_PAGE_FOR_INITIATING_BROWSER
                && !initiatingContextMatches(
                        operation,
                        currentSessionHash,
                        browserBinding,
                        now,
                        true)) {
            throw invalidAuthorization();
        }
        AuthorizedTokens authorized = authorize(
                operation,
                "EMAIL_PENDING",
                CONTINUATION_OWNER_LINK_BROWSER,
                now,
                true);
        AuthorizationView view = operation.view(
                authorized.expiresAt(), targetViews(targets));
        publishCancellationAfterCommit(operation.userId());
        return new EmailVerificationResult(
                operation.userId(),
                true,
                authorized.restrictedToken(),
                authorized.continuationToken(),
                view);
    }

    public AuthorizationStatus authorizationStatus(
            String flowToken, String currentSessionHash, String browserBinding) {
        configuration.requireEnabled();
        if (!validToken(flowToken)) throw invalidAuthorization();
        AuthorizedOperation operation = findByFlowToken(flowToken, false);
        UserEmail currentUser = currentAccount(operation, false);
        LocalDateTime now = LocalDateTime.now();
        if (operation != null && "COMPLETED".equals(operation.status())) {
            validateCompletedFlow(operation, browserBinding);
        } else if (operation != null
                && CONTINUATION_OWNER_LINK_BROWSER.equals(operation.continuationOwner())) {
            validateTransferredFlow(operation, currentUser, browserBinding);
        } else {
            validateFlowRequester(
                    operation,
                    currentUser,
                    currentSessionHash,
                    browserBinding,
                    now,
                    false);
        }
        boolean continueHere = "EMAIL_VERIFIED".equals(operation.status())
                && CONTINUATION_OWNER_INITIATOR.equals(operation.continuationOwner())
                && operation.emailExpiresAt().isAfter(now);
        boolean cancelHere =
                CONTINUATION_OWNER_LINK_BROWSER.equals(operation.continuationOwner());
        return new AuthorizationStatus(
                operation.status(),
                operation.purpose(),
                continueHere,
                cancelHere,
                operation.effectiveExpiresAt());
    }

    @Transactional
    public ContinuedAuthorization continueAuthorization(
            String flowToken,
            String continuationToken,
            String currentSessionHash,
            String browserBinding) {
        configuration.requireEnabled();
        if (!validToken(flowToken) || !validToken(continuationToken)) {
            throw invalidAuthorization();
        }
        LocalDateTime now = LocalDateTime.now();
        AuthorizedOperation operation = findByFlowToken(flowToken, true);
        UserEmail currentUser = currentAccount(operation, true);
        validateFlowRequester(
                operation,
                currentUser,
                currentSessionHash,
                browserBinding,
                now,
                true);
        if (!"EMAIL_VERIFIED".equals(operation.status())
                || !CONTINUATION_OWNER_INITIATOR.equals(operation.continuationOwner())
                || operation.emailVerifiedAt() == null
                || operation.authorizationIssuedAt() != null
                || operation.authorizationConsumedAt() != null
                || operation.consumedAt() != null
                || !operation.emailExpiresAt().isAfter(now)
                || !tokenHashMatches(
                        continuationToken, operation.continuationTokenHash())) {
            throw invalidAuthorization();
        }
        List<TargetCredential> targets = requireStoredTargetBindings(operation, true);
        AuthorizedTokens authorized = authorize(
                operation,
                "EMAIL_VERIFIED",
                CONTINUATION_OWNER_INITIATOR,
                now,
                false);
        AuthorizationView view = operation.view(
                authorized.expiresAt(), targetViews(targets));
        publishAfterCommit(operation.userId());
        return new ContinuedAuthorization(
                operation.userId(),
                authorized.restrictedToken(),
                authorized.continuationToken(),
                view);
    }

    AuthorizedOperation lockRestrictedForOperation(
            String restrictedToken,
            String continuationToken,
            Purpose expectedPurpose,
            Long currentUserId,
            String currentSessionHash) {
        return lockRestricted(
                null,
                restrictedToken,
                continuationToken,
                Set.of(expectedPurpose),
                currentUserId,
                currentSessionHash);
    }

    AuthorizedOperation lockRestrictedForCompletion(
            long authorizationId,
            String restrictedToken,
            String continuationToken,
            Set<Purpose> allowedPurposes,
            Long currentUserId,
            String currentSessionHash) {
        return lockRestricted(
                authorizationId,
                restrictedToken,
                continuationToken,
                allowedPurposes,
                currentUserId,
                currentSessionHash);
    }

    private AuthorizedOperation lockRestricted(
            Long authorizationId,
            String restrictedToken,
            String continuationToken,
            Set<Purpose> allowedPurposes,
            Long currentUserId,
            String currentSessionHash) {
        if (!validToken(restrictedToken) || !validToken(continuationToken)) {
            throw invalidAuthorization();
        }
        AuthorizedOperation operation =
                findByRestrictedToken(authorizationId, restrictedToken, true);
        UserEmail currentUser = currentAccount(operation, true);
        validateRestricted(
                operation,
                currentUser,
                continuationToken,
                allowedPurposes,
                currentUserId,
                currentSessionHash,
                LocalDateTime.now());
        return operation;
    }

    List<TargetCredential> lockTargets(AuthorizedOperation operation) {
        return requireStoredTargetBindings(operation, true);
    }

    void completeAndInvalidate(
            AuthorizedOperation operation, LocalDateTime now, Long claimedChallengeId) {
        if (jdbc.update(
                        "UPDATE webauthn_authorizations SET status='COMPLETED',authorization_consumed_at=?,completed_at=?,consumed_at=? WHERE id=? AND status='AUTHORIZED' AND authorization_issued_at IS NOT NULL AND authorization_consumed_at IS NULL AND authorization_expires_at>?",
                        now,
                        now,
                        now,
                        operation.id(),
                        now)
                != 1) {
            throw invalidAuthorization();
        }
        if (claimedChallengeId == null) invalidateChallenges(operation.userId(), now);
        supersedeOthers(operation.userId(), operation.id(), now);
        publishAfterCommit(operation.userId());
    }

    @Transactional
    public void invalidatePendingWhenDisabled() {
        if (configuration.enabled()) return;
        LocalDateTime now = LocalDateTime.now();
        jdbc.update(
                "UPDATE webauthn_challenges SET consumed_at=? WHERE consumed_at IS NULL",
                now);
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='FEATURE_DISABLED',consumed_at=? WHERE status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now);
    }

    private AuthorizedTokens authorize(
            AuthorizedOperation operation,
            String expectedStatus,
            String continuationOwner,
            LocalDateTime now,
            boolean markEmailVerified) {
        String restrictedToken = token();
        String continuationToken = token();
        LocalDateTime authorizationExpiresAt =
                now.plusMinutes(configuration.restrictedAuthorizationExpiresMinutes());
        String sql = markEmailVerified
                ? "UPDATE webauthn_authorizations SET authorization_token_hash=?,continuation_token_hash=?,continuation_owner=?,status='AUTHORIZED',email_verified_at=?,authorization_issued_at=?,authorization_expires_at=? WHERE id=? AND status=? AND email_verified_at IS NULL AND authorization_issued_at IS NULL AND consumed_at IS NULL AND email_expires_at>?"
                : "UPDATE webauthn_authorizations SET authorization_token_hash=?,continuation_token_hash=?,continuation_owner=?,status='AUTHORIZED',authorization_issued_at=?,authorization_expires_at=? WHERE id=? AND status=? AND email_verified_at IS NOT NULL AND authorization_issued_at IS NULL AND consumed_at IS NULL AND email_expires_at>?";
        int updated = markEmailVerified
                ? jdbc.update(
                        sql,
                        hash(restrictedToken),
                        hash(continuationToken),
                        continuationOwner,
                        now,
                        now,
                        authorizationExpiresAt,
                        operation.id(),
                        expectedStatus,
                        now)
                : jdbc.update(
                        sql,
                        hash(restrictedToken),
                        hash(continuationToken),
                        continuationOwner,
                        now,
                        authorizationExpiresAt,
                        operation.id(),
                        expectedStatus,
                        now);
        if (updated != 1) throw invalidAuthorization();
        return new AuthorizedTokens(
                restrictedToken, continuationToken, authorizationExpiresAt);
    }

    private IssuedEmailAuthorization insert(
            UserEmail user,
            long requestedBy,
            Purpose purpose,
            List<TargetCredential> targets,
            String newDeviceIdentifier,
            String locale,
            String initiatingSessionHash,
            PasskeyRequestMetadata.Snapshot requestMetadata) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime emailExpiresAt =
                now.plusMinutes(configuration.emailLinkExpiresMinutes());
        String emailToken = token();
        String flowToken = token();
        String continuationToken = token();
        String browserBinding = token();
        String emailTokenHash = hash(emailToken);
        String accountLocale = user.locale() == null
                ? UserLocale.orDefault(locale)
                : UserLocale.orDefault(user.locale());
        jdbc.update(
                "INSERT INTO webauthn_authorizations(email_token_hash,flow_token_hash,continuation_token_hash,browser_binding_hash,initiating_session_hash,user_id,requested_by,purpose,email_snapshot,new_device_identifier,request_device,request_browser,request_platform,request_ip,continuation_owner,requested_locale,status,email_expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                emailTokenHash,
                hash(flowToken),
                hash(continuationToken),
                hash(browserBinding),
                initiatingSessionHash,
                user.id(),
                requestedBy,
                purpose.name(),
                user.email(),
                newDeviceIdentifier,
                requestMetadata.device(),
                requestMetadata.browser(),
                requestMetadata.platform(),
                requestMetadata.requestIp(),
                CONTINUATION_OWNER_INITIATOR,
                accountLocale,
                "EMAIL_PENDING",
                emailExpiresAt,
                now);
        Long authorizationId = jdbc.query(
                "SELECT id FROM webauthn_authorizations WHERE email_token_hash=?",
                result -> result.next() ? result.getLong(1) : null,
                emailTokenHash);
        if (authorizationId == null || authorizationId <= 0) {
            throw new IllegalStateException("Passkey authorization insert returned no identifier.");
        }
        for (TargetCredential target : targets) {
            jdbc.update(
                    "INSERT INTO webauthn_authorization_targets(authorization_id,credential_row_id,device_identifier) VALUES(?,?,?)",
                    authorizationId,
                    target.id(),
                    target.deviceIdentifier());
        }
        return new IssuedEmailAuthorization(
                emailToken,
                flowToken,
                continuationToken,
                browserBinding,
                user.email(),
                accountLocale,
                purpose,
                configuration.emailLinkExpiresMinutes(),
                now,
                emailExpiresAt,
                requestMetadata.device(),
                requestMetadata.browser(),
                requestMetadata.platform(),
                requestMetadata.requestIp());
    }

    private AuthorizedOperation findByEmailToken(String value, boolean lock) {
        return find(
                "a.email_token_hash=?",
                new Object[] {hash(value)},
                lock);
    }

    private AuthorizedOperation findByFlowToken(String value, boolean lock) {
        return find(
                "a.flow_token_hash=?",
                new Object[] {hash(value)},
                lock);
    }

    private AuthorizedOperation findByRestrictedToken(
            Long authorizationId, String value, boolean lock) {
        String condition = authorizationId == null
                ? "a.authorization_token_hash=?"
                : "a.authorization_token_hash=? AND a.id=?";
        Object[] arguments = authorizationId == null
                ? new Object[] {hash(value)}
                : new Object[] {hash(value), authorizationId};
        return find(condition, arguments, lock);
    }

    private AuthorizedOperation find(String condition, Object[] arguments, boolean lock) {
        try {
            if (lock) {
                AuthorizedOperation snapshot = find(condition, arguments, false);
                if (snapshot == null) return null;
                currentAccount(snapshot, true);
            }
            String sql = "SELECT a.* FROM webauthn_authorizations a WHERE " + condition
                    + " AND a.purpose IN ('ADD','DELETE')" + (lock ? " FOR UPDATE" : "");
            return jdbc.query(
                    sql, result -> result.next() ? operation(result) : null, arguments);
        } catch (DataAccessException error) {
            if (lock && DatabaseConflicts.isConflict(error)) throw invalidAuthorization();
            throw error;
        }
    }

    private void validatePendingEmail(
            AuthorizedOperation operation,
            UserEmail currentUser,
            Purpose expectedPurpose) {
        LocalDateTime now = LocalDateTime.now();
        validateCurrentAccount(operation, currentUser);
        if (operation.purpose() != expectedPurpose
                || !"EMAIL_PENDING".equals(operation.status())
                || operation.emailExpiresAt() == null
                || !operation.emailExpiresAt().isAfter(now)
                || operation.emailVerifiedAt() != null
                || operation.authorizationIssuedAt() != null
                || operation.authorizationConsumedAt() != null
                || operation.consumedAt() != null) {
            throw invalidAuthorization();
        }
        validatePurposeBinding(operation);
    }

    private void validateFlowRequester(
            AuthorizedOperation operation,
            UserEmail currentUser,
            String currentSessionHash,
            String browserBinding,
            LocalDateTime now,
            boolean lockSession) {
        validateCurrentAccount(operation, currentUser);
        if (!initiatingContextMatches(
                operation,
                currentSessionHash,
                browserBinding,
                now,
                lockSession)) {
            throw invalidAuthorization();
        }
    }

    private void validateTransferredFlow(
            AuthorizedOperation operation,
            UserEmail currentUser,
            String browserBinding) {
        validateCurrentAccount(operation, currentUser);
        if (operation.browserBindingHash() == null
                || !tokenHashMatches(browserBinding, operation.browserBindingHash())) {
            throw invalidAuthorization();
        }
    }

    private void validateCompletedFlow(
            AuthorizedOperation operation, String browserBinding) {
        if (operation.flowTokenHash() == null
                || operation.browserBindingHash() == null
                || operation.completedAt() == null
                || operation.authorizationConsumedAt() == null
                || operation.consumedAt() == null
                || !tokenHashMatches(browserBinding, operation.browserBindingHash())) {
            throw invalidAuthorization();
        }
    }

    private void validateRestricted(
            AuthorizedOperation operation,
            UserEmail currentUser,
            String continuationToken,
            Set<Purpose> allowedPurposes,
            Long currentUserId,
            String currentSessionHash,
            LocalDateTime now) {
        validateCurrentAccount(operation, currentUser);
        if (!allowedPurposes.contains(operation.purpose())
                || !"AUTHORIZED".equals(operation.status())
                || operation.emailVerifiedAt() == null
                || operation.authorizationIssuedAt() == null
                || operation.authorizationExpiresAt() == null
                || !operation.authorizationExpiresAt().isAfter(now)
                || operation.authorizationConsumedAt() != null
                || operation.consumedAt() != null
                || !tokenHashMatches(
                        continuationToken, operation.continuationTokenHash())) {
            throw invalidAuthorization();
        }
        validatePurposeBinding(operation);
        if (CONTINUATION_OWNER_INITIATOR.equals(operation.continuationOwner())) {
            if (currentUserId == null
                    || currentUserId != operation.userId()
                    || !activeInitiatingSessionMatches(
                            operation, currentSessionHash, now, true)) {
                throw invalidAuthorization();
            }
        } else if (!CONTINUATION_OWNER_LINK_BROWSER.equals(operation.continuationOwner())
                || (currentUserId != null && currentUserId != operation.userId())) {
            throw invalidAuthorization();
        }
    }

    private void validateCurrentAccount(
            AuthorizedOperation operation, UserEmail currentUser) {
        if (operation == null
                || currentUser == null
                || !"ACTIVE".equals(currentUser.status())
                || !currentUser.verified()
                || operation.emailSnapshot() == null
                || !operation.emailSnapshot().equalsIgnoreCase(currentUser.email())) {
            throw invalidAuthorization();
        }
    }

    private void validatePurposeBinding(AuthorizedOperation operation) {
        if (!validDeviceIdentifier(operation.requestDevice())
                || !validRequestMetadata(operation.requestBrowser(), 128)
                || !validRequestMetadata(operation.requestPlatform(), 128)
                || !validRequestMetadata(operation.requestIp(), 64)
                || operation.createdAt() == null) {
            throw invalidAuthorization();
        }
        if (operation.requestedBy() == null
                || operation.requestedBy() != operation.userId()
                || operation.initiatingSessionHash() == null
                || operation.browserBindingHash() == null
                || operation.flowTokenHash() == null) {
            throw invalidAuthorization();
        }
        if (operation.purpose().usesRegistration()) {
            if (!validDeviceIdentifier(operation.newDeviceIdentifier())) {
                throw invalidAuthorization();
            }
        } else if (operation.newDeviceIdentifier() != null) {
            throw invalidAuthorization();
        }
    }

    private UserEmail requireVerifiedUser(long userId, boolean lock) {
        UserEmail user = findUser(userId, lock);
        if (user == null
                || !user.verified()
                || !"ACTIVE".equals(user.status())
                || user.email() == null
                || user.email().isBlank()) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "VERIFIED_EMAIL_REQUIRED",
                    "A current verified email address is required.");
        }
        return user;
    }

    private UserEmail currentAccount(AuthorizedOperation operation, boolean lock) {
        return operation == null ? null : findUser(operation.userId(), lock);
    }

    private UserEmail findUser(long userId, boolean lock) {
        UserEmail user = jdbc.query(
                "SELECT id,username,email,email_verified,status,preferred_locale FROM users WHERE id=?"
                        + (lock ? " FOR UPDATE" : ""),
                result -> result.next()
                        ? new UserEmail(
                                result.getLong("id"),
                                result.getString("username"),
                                result.getString("email"),
                                result.getBoolean("email_verified"),
                                result.getString("status"),
                                result.getString("preferred_locale"))
                        : null,
                userId);
        return user;
    }

    private List<TargetCredential> requireRequestedTargetBindings(
            long userId, Purpose purpose, List<Long> requestedIds, boolean lock) {
        List<Long> targetIds = normalizedTargetIds(purpose, requestedIds);
        if (targetIds.isEmpty()) return List.of();
        return requireActiveCredentialRows(userId, targetIds, lock);
    }

    private List<TargetCredential> requireStoredTargetBindings(
            AuthorizedOperation operation, boolean lock) {
        if (operation == null) throw invalidAuthorization();
        List<TargetCredentialView> snapshots = jdbc.query(
                "SELECT credential_row_id,device_identifier FROM webauthn_authorization_targets WHERE authorization_id=? ORDER BY credential_row_id"
                        + (lock ? " FOR UPDATE" : ""),
                (result, row) -> new TargetCredentialView(
                        result.getLong("credential_row_id"),
                        result.getString("device_identifier")),
                operation.id());
        List<Long> targetIds = normalizedTargetIds(
                operation.purpose(),
                snapshots.stream().map(TargetCredentialView::credentialRowId).toList());
        List<TargetCredential> targets = targetIds.isEmpty()
                ? List.of()
                : requireActiveCredentialRows(operation.userId(), targetIds, lock);
        if (targets.size() != snapshots.size()) throw invalidAuthorization();
        for (int index = 0; index < targets.size(); index++) {
            TargetCredential target = targets.get(index);
            TargetCredentialView snapshot = snapshots.get(index);
            if (target.id() != snapshot.credentialRowId()
                    || !Objects.equals(target.deviceIdentifier(), snapshot.deviceIdentifier())) {
                throw invalidAuthorization();
            }
        }
        return targets;
    }

    private List<Long> normalizedTargetIds(Purpose purpose, List<Long> requestedIds) {
        List<Long> values = requestedIds == null ? List.of() : requestedIds;
        if (purpose != Purpose.DELETE) {
            if (!values.isEmpty()) throw invalidAuthorization();
            return List.of();
        }
        if (values.isEmpty() || values.size() > configuration.maxCredentials()) {
            throw invalidAuthorization();
        }
        List<Long> sorted = new ArrayList<>(values);
        if (sorted.stream().anyMatch(value -> value == null || value <= 0)) {
            throw invalidAuthorization();
        }
        Collections.sort(sorted);
        for (int index = 1; index < sorted.size(); index++) {
            if (Objects.equals(sorted.get(index - 1), sorted.get(index))) {
                throw invalidAuthorization();
            }
        }
        return List.copyOf(sorted);
    }

    private List<TargetCredential> requireActiveCredentialRows(
            long userId, List<Long> targetIds, boolean lock) {
        String placeholders = String.join(",", Collections.nCopies(targetIds.size(), "?"));
        List<Object> arguments = new ArrayList<>();
        arguments.add(userId);
        arguments.addAll(targetIds);
        List<TargetCredential> targets = jdbc.query(
                "SELECT id,user_id,device_identifier,status FROM webauthn_credentials WHERE user_id=? AND id IN ("
                        + placeholders + ") ORDER BY id" + (lock ? " FOR UPDATE" : ""),
                (result, row) -> new TargetCredential(
                        result.getLong("id"),
                        result.getLong("user_id"),
                        result.getString("device_identifier"),
                        result.getString("status")),
                arguments.toArray());
        if (targets.size() != targetIds.size()) throw invalidAuthorization();
        for (int index = 0; index < targets.size(); index++) {
            TargetCredential target = targets.get(index);
            if (target.id() != targetIds.get(index)
                    || target.userId() != userId
                    || !validDeviceIdentifier(target.deviceIdentifier())
                    || !"ACTIVE".equals(target.status())) {
                throw invalidAuthorization();
            }
        }
        return List.copyOf(targets);
    }

    private static List<TargetCredentialView> targetViews(List<TargetCredential> targets) {
        return targets.stream()
                .map(target -> new TargetCredentialView(
                        target.id(), target.deviceIdentifier()))
                .toList();
    }

    private int activeCredentialCount(long userId) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=? AND status='ACTIVE' FOR UPDATE",
                Integer.class,
                userId);
        return count == null ? 0 : count;
    }

    private void requireRecentCurrentSession(long userId, String sessionHash) {
        if (!validHash(sessionHash)) throw recentAuthenticationRequired();
        LocalDateTime now = LocalDateTime.now();
        Long sessionUserId = jdbc.query(
                "SELECT user_id FROM sessions WHERE token=? AND user_id=? AND security_verified_at>=? AND expires_at>? FOR UPDATE",
                result -> result.next() ? result.getLong(1) : null,
                sessionHash,
                userId,
                now.minusMinutes(configuration.recentAuthenticationMinutes()),
                now);
        if (sessionUserId == null || sessionUserId != userId) {
            throw recentAuthenticationRequired();
        }
    }

    private boolean activeInitiatingSessionMatches(
            AuthorizedOperation operation,
            String currentSessionHash,
            LocalDateTime now,
            boolean lock) {
        if (!validHash(currentSessionHash)
                || !secureEquals(
                        currentSessionHash, operation.initiatingSessionHash())) {
            return false;
        }
        return activeInitiatingSessionExists(operation, now, lock);
    }

    private boolean activeInitiatingSessionExists(
            AuthorizedOperation operation,
            LocalDateTime now,
            boolean lock) {
        if (operation == null || !validHash(operation.initiatingSessionHash())) {
            return false;
        }
        String sql = "SELECT user_id FROM sessions WHERE token=? AND user_id=? AND expires_at>?"
                + (lock ? " FOR UPDATE" : "");
        Long userId = jdbc.query(
                sql,
                result -> result.next() ? result.getLong(1) : null,
                operation.initiatingSessionHash(),
                operation.userId(),
                now);
        return userId != null && userId == operation.userId();
    }

    private boolean initiatingContextMatches(
            AuthorizedOperation operation,
            String currentSessionHash,
            String browserBinding,
            LocalDateTime now,
            boolean lockSession) {
        return operation != null
                && operation.requestedBy() != null
                && operation.requestedBy() == operation.userId()
                && operation.initiatingSessionHash() != null
                && operation.browserBindingHash() != null
                && tokenHashMatches(browserBinding, operation.browserBindingHash())
                && activeInitiatingSessionMatches(
                        operation, currentSessionHash, now, lockSession);
    }

    void bindRegistrationDeviceIdentifier(
            AuthorizedOperation operation,
            PasskeyRequestMetadata.Snapshot registrationMetadata) {
        requireRequestMetadata(registrationMetadata);
        if (operation == null || !operation.purpose().usesRegistration()) {
            throw invalidAuthorization();
        }
        int updated = jdbc.update(
                "UPDATE webauthn_authorizations SET new_device_identifier=? WHERE id=? AND status='AUTHORIZED' AND authorization_consumed_at IS NULL AND consumed_at IS NULL",
                registrationMetadata.identifier(),
                operation.id());
        if (updated != 1) throw invalidAuthorization();
    }

    void invalidateOtherChallengesAfterClaim(
            long userId, long claimedChallengeId, LocalDateTime now) {
        jdbc.update(
                "UPDATE webauthn_challenges SET consumed_at=? WHERE consumed_at IS NULL AND user_id=? AND id<>?",
                now,
                userId,
                claimedChallengeId);
    }

    private void invalidateChallenges(long userId, LocalDateTime now) {
        jdbc.update(
                "UPDATE webauthn_challenges SET consumed_at=? WHERE consumed_at IS NULL AND user_id=?",
                now,
                userId);
    }

    private void supersedeOutstanding(long userId, LocalDateTime now) {
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND purpose IN ('ADD','DELETE') AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                userId);
    }

    private void supersedeOthers(long userId, long authorizationId, LocalDateTime now) {
        jdbc.update(
                "UPDATE webauthn_authorizations SET status='SUPERSEDED',consumed_at=? WHERE user_id=? AND id<>? AND status IN ('EMAIL_PENDING','EMAIL_VERIFIED','AUTHORIZED') AND consumed_at IS NULL",
                now,
                userId,
                authorizationId);
    }

    private void publishAfterCommit(long userId) {
        sse.publishAfterCommit(userId, AUTHORIZATION_EVENT, java.util.Map.of("changed", true));
    }

    private void publishCancellationAfterCommit(long userId) {
        sse.publishAfterCommit(
                userId,
                AUTHORIZATION_EVENT,
                java.util.Map.of("changed", true, "cancel_here", true));
    }

    private static AuthorizedOperation operation(java.sql.ResultSet result)
            throws java.sql.SQLException {
        return new AuthorizedOperation(
                result.getLong("id"),
                result.getLong("user_id"),
                result.getObject("requested_by", Long.class),
                Purpose.valueOf(result.getString("purpose")),
                result.getString("new_device_identifier"),
                result.getString("request_device"),
                result.getString("request_browser"),
                result.getString("request_platform"),
                result.getString("request_ip"),
                result.getString("requested_locale"),
                result.getString("email_snapshot"),
                result.getString("status"),
                result.getObject("email_expires_at", LocalDateTime.class),
                result.getObject("authorization_expires_at", LocalDateTime.class),
                result.getObject("email_verified_at", LocalDateTime.class),
                result.getObject("authorization_issued_at", LocalDateTime.class),
                result.getObject("authorization_consumed_at", LocalDateTime.class),
                result.getObject("completed_at", LocalDateTime.class),
                result.getObject("consumed_at", LocalDateTime.class),
                result.getObject("created_at", LocalDateTime.class),
                result.getString("flow_token_hash"),
                result.getString("continuation_token_hash"),
                result.getString("browser_binding_hash"),
                result.getString("initiating_session_hash"),
                result.getString("continuation_owner"));
    }

    static boolean validDeviceIdentifier(String value) {
        return validRequestMetadata(value, 160);
    }

    private static boolean validRequestMetadata(String value, int maxLength) {
        return value != null
                && !value.isBlank()
                && value.length() <= maxLength
                && value.equals(value.trim())
                && value.codePoints().noneMatch(Character::isISOControl);
    }

    private static void requireRequestMetadata(PasskeyRequestMetadata.Snapshot metadata) {
        if (metadata == null
                || !validDeviceIdentifier(metadata.identifier())
                || !validDeviceIdentifier(metadata.device())
                || !validRequestMetadata(metadata.browser(), 128)
                || !validRequestMetadata(metadata.platform(), 128)
                || !validRequestMetadata(metadata.requestIp(), 64)) {
            throw invalidAuthorization();
        }
    }

    static ApiException invalidAuthorization() {
        return new ApiException(
                HttpStatus.BAD_REQUEST,
                "INVALID_PASSKEY_AUTHORIZATION",
                "The passkey authorization is invalid, expired, or already used.");
    }

    static ApiException recentAuthenticationRequired() {
        return new ApiException(
                HttpStatus.UNAUTHORIZED,
                "RECENT_AUTHENTICATION_REQUIRED",
                "Recent password or passkey user verification is required.");
    }

    private static ApiException passkeyLimitReached() {
        return new ApiException(
                HttpStatus.CONFLICT,
                "PASSKEY_LIMIT_REACHED",
                "The account has reached its passkey limit.");
    }

    static String token() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static boolean validToken(String value) {
        return value != null && value.matches("[A-Za-z0-9_-]{43}");
    }

    private static boolean validHash(String value) {
        return value != null && value.matches("[a-f0-9]{64}");
    }

    private static boolean tokenHashMatches(String token, String expectedHash) {
        return validToken(token) && secureEquals(hash(token), expectedHash);
    }

    private static boolean secureEquals(String left, String right) {
        return left != null
                && right != null
                && MessageDigest.isEqual(
                        left.getBytes(StandardCharsets.US_ASCII),
                        right.getBytes(StandardCharsets.US_ASCII));
    }

    static String hash(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(Objects.toString(value, "").getBytes(StandardCharsets.UTF_8)));
        } catch (Exception error) {
            throw new IllegalStateException("SHA-256 is unavailable.", error);
        }
    }

    public enum Purpose {
        ADD,
        DELETE;

        public boolean usesRegistration() {
            return this == ADD;
        }

    }

    public enum CompletionTarget {
        INITIATING_BROWSER,
        LINK_BROWSER,
        LINK_PAGE_FOR_INITIATING_BROWSER;

        boolean continuesOnLinkPage() {
            return this == LINK_BROWSER || this == LINK_PAGE_FOR_INITIATING_BROWSER;
        }
    }

    public record IssuedEmailAuthorization(
            String emailToken,
            String flowToken,
            String continuationToken,
            String browserBinding,
            String email,
            String locale,
            Purpose purpose,
            int expiresMinutes,
            LocalDateTime requestedAt,
            LocalDateTime expiresAt,
            String requestDevice,
            String requestBrowser,
            String requestPlatform,
            String requestIp) {}

    public record AuthorizationView(
            Purpose purpose,
            List<TargetCredentialView> targetCredentials,
            String newDeviceIdentifier,
            String requestDevice,
            String requestBrowser,
            String requestPlatform,
            String requestIp,
            LocalDateTime requestedAt,
            LocalDateTime expiresAt) {}

    public record EmailInspection(
            AuthorizationView view,
            boolean sameInitiatingContext) {}

    public record EmailVerificationResult(
            long userId,
            boolean continueHere,
            String restrictedToken,
            String continuationToken,
            AuthorizationView view) {}

    public record AuthorizationStatus(
            String status,
            Purpose purpose,
            boolean continueHere,
            boolean cancelHere,
            LocalDateTime expiresAt) {}

    public record ContinuedAuthorization(
            long userId,
            String restrictedToken,
            String continuationToken,
            AuthorizationView view) {}

    public record AuthorizedOperation(
            long id,
            long userId,
            Long requestedBy,
            Purpose purpose,
            String newDeviceIdentifier,
            String requestDevice,
            String requestBrowser,
            String requestPlatform,
            String requestIp,
            String requestedLocale,
            String emailSnapshot,
            String status,
            LocalDateTime emailExpiresAt,
            LocalDateTime authorizationExpiresAt,
            LocalDateTime emailVerifiedAt,
            LocalDateTime authorizationIssuedAt,
            LocalDateTime authorizationConsumedAt,
            LocalDateTime completedAt,
            LocalDateTime consumedAt,
            LocalDateTime createdAt,
            String flowTokenHash,
            String continuationTokenHash,
            String browserBindingHash,
            String initiatingSessionHash,
            String continuationOwner) {
        AuthorizationView view(
                LocalDateTime expiry, List<TargetCredentialView> targetCredentials) {
            return new AuthorizationView(
                    purpose,
                    List.copyOf(targetCredentials),
                    newDeviceIdentifier,
                    requestDevice,
                    requestBrowser,
                    requestPlatform,
                    requestIp,
                    createdAt,
                    expiry);
        }

        LocalDateTime effectiveExpiresAt() {
            return authorizationExpiresAt == null ? emailExpiresAt : authorizationExpiresAt;
        }
    }

    public record TargetCredentialView(long credentialRowId, String deviceIdentifier) {}

    record TargetCredential(long id, long userId, String deviceIdentifier, String status) {}

    private record AuthorizedTokens(
            String restrictedToken, String continuationToken, LocalDateTime expiresAt) {}

    private record UserEmail(
            long id,
            String username,
            String email,
            boolean verified,
            String status,
            String locale) {}
}
