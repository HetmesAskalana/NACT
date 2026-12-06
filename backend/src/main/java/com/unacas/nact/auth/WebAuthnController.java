package com.unacas.nact.auth;

import com.unacas.nact.audit.AuditService;
import com.unacas.nact.common.ApiException;
import com.unacas.nact.common.RequestRateLimiter;
import com.unacas.nact.notification.AccountEmailRenderer;
import com.unacas.nact.notification.NotificationService;
import com.unacas.nact.realtime.SseHub;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/auth/passkeys")
public class WebAuthnController {
    private static final int INACTIVITY_THRESHOLD_DAYS = 180;
    private final JdbcTemplate jdbc;
    private final AuthService auth;
    private final BCryptPasswordEncoder passwordEncoder;
    private final WebAuthnConfiguration configuration;
    private final WebAuthnService webAuthn;
    private final WebAuthnAuthorizationService authorizations;
    private final NotificationService notifications;
    private final RequestRateLimiter rateLimiter;
    private final PasskeyRequestMetadata requestMetadata;
    private final AuditService audit;
    private final SseHub sse;
    private final String publicBaseUrl;

    public WebAuthnController(
            JdbcTemplate jdbc,
            AuthService auth,
            BCryptPasswordEncoder passwordEncoder,
            WebAuthnConfiguration configuration,
            WebAuthnService webAuthn,
            WebAuthnAuthorizationService authorizations,
            NotificationService notifications,
            RequestRateLimiter rateLimiter,
            PasskeyRequestMetadata requestMetadata,
            AuditService audit,
            SseHub sse,
            @org.springframework.beans.factory.annotation.Value("${nact.public-base-url:}")
                    String publicBaseUrl) {
        this.jdbc = jdbc;
        this.auth = auth;
        this.passwordEncoder = passwordEncoder;
        this.configuration = configuration;
        this.webAuthn = webAuthn;
        this.authorizations = authorizations;
        this.notifications = notifications;
        this.rateLimiter = rateLimiter;
        this.requestMetadata = requestMetadata;
        this.audit = audit;
        this.sse = sse;
        this.publicBaseUrl = Objects.toString(publicBaseUrl, "").trim().replaceAll("/+$", "");
    }

    @PostMapping("/login/options")
    public Map<String, Object> loginOptions(
            HttpServletRequest request, HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        String address = rateLimiter.clientAddress(request);
        rateLimiter.check("passkey-login-options-ip", address, 30, Duration.ofMinutes(10));
        return ceremony(webAuthn.startDiscoverableLogin(address), response);
    }

    @PostMapping("/login/finish")
    public Map<String, Object> loginFinish(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireEnabled();
        String address = rateLimiter.clientAddress(request);
        rateLimiter.check("passkey-login-finish-ip", address, 30, Duration.ofMinutes(10));
        try {
            configuration.requireExactOrigin(request);
        } catch (ApiException error) {
            recordMalformedFailure(
                    "AUTH_PASSKEY_LOGIN_FAILURE",
                    null,
                    request,
                    "ORIGIN_HEADER_MISMATCH");
            throw verificationFailure();
        }
        String ceremonyId = text(body, "ceremony_id");
        rateLimiter.checkOpaque(
                "passkey-login-finish-ceremony", ceremonyId, 5, Duration.ofMinutes(10));
        try {
            WebAuthnService.AssertionCompletion completion = webAuthn.finishAssertion(
                    ceremonyId, credentialJson(body), "LOGIN", null, null);
            recordAssertionRisk(completion, request);
            auth.createAuthenticatedSession(
                    completion.userId(),
                    SessionService.AuthenticationMethod.PASSKEY,
                    true,
                    completion.credentialRowId(),
                    completion.verifiedAt(),
                    null,
                    response);
            audit.log(
                    completion.userId(),
                    "AUTH_PASSKEY_LOGIN",
                    "USER",
                    String.valueOf(completion.userId()),
                    true,
                    request,
                    "USER_VERIFIED");
            return Map.of("ok", true);
        } catch (WebAuthnService.VerificationFailure error) {
            recordAssertionFailure("AUTH_PASSKEY_LOGIN_FAILURE", null, error, request);
            throw verificationFailure();
        } catch (ApiException error) {
            recordMalformedFailure("AUTH_PASSKEY_LOGIN_FAILURE", null, request);
            throw verificationFailure();
        }
    }

    @PostMapping("/reauthenticate/options")
    public Map<String, Object> reauthenticationOptions(
            HttpServletRequest request, HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        rateLimiter.check(
                "passkey-reauth-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofHours(1));
        rateLimiter.check(
                "passkey-reauth-user", String.valueOf(user.id()), 20, Duration.ofHours(1));
        return ceremony(
                webAuthn.startReauthentication(user.id(), currentSessionHash(request)),
                response);
    }

    @PostMapping("/reauthenticate/finish")
    public Map<String, Object> reauthenticationFinish(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        String ceremonyId = text(body, "ceremony_id");
        rateLimiter.check(
                "passkey-reauth-finish-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofHours(1));
        rateLimiter.check(
                "passkey-reauth-finish-user",
                String.valueOf(user.id()),
                20,
                Duration.ofHours(1));
        rateLimiter.checkOpaque(
                "passkey-reauth-finish-ceremony",
                ceremonyId,
                5,
                Duration.ofMinutes(10));
        try {
            WebAuthnService.AssertionCompletion completion = webAuthn.finishAssertion(
                    ceremonyId,
                    credentialJson(body),
                    "REAUTHENTICATE",
                    user.id(),
                    currentSessionHash(request));
            if (completion.userId() != user.id()) throw verificationFailure();
            recordAssertionRisk(completion, request);
            updateCurrentSessionVerification(request, completion, true);
            response.setHeader("Cache-Control", "no-store");
            audit.log(
                    user.id(),
                    "AUTH_PASSKEY_REAUTHENTICATE",
                    "USER",
                    String.valueOf(user.id()),
                    true,
                    request,
                    "USER_VERIFIED");
            return Map.of("ok", true, "verified_at", completion.verifiedAt());
        } catch (WebAuthnService.VerificationFailure error) {
            recordAssertionFailure(
                    "AUTH_PASSKEY_REAUTHENTICATION_FAILURE", user.id(), error, request);
            throw verificationFailure();
        } catch (ApiException error) {
            recordMalformedFailure(
                    "AUTH_PASSKEY_REAUTHENTICATION_FAILURE", user.id(), request);
            throw verificationFailure();
        }
    }

    @PostMapping("/password-reauthenticate")
    public Map<String, Object> passwordReauthenticate(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        rateLimiter.check(
                "passkey-password-reauth-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofHours(1));
        rateLimiter.check(
                "passkey-password-reauth-user",
                String.valueOf(user.id()),
                10,
                Duration.ofHours(1));
        String password = text(body, "password");
        String passwordHash = jdbc.query(
                "SELECT password_hash FROM users WHERE id=? AND status='ACTIVE'",
                result -> result.next() ? result.getString(1) : null,
                user.id());
        if (!PasswordPolicy.supportedLength(password)
                || passwordHash == null
                || !passwordEncoder.matches(password, passwordHash)) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED,
                    "BAD_CREDENTIALS",
                    "Invalid username, email address, or password.");
        }
        LocalDateTime now = LocalDateTime.now();
        updateCurrentSessionVerification(
                request,
                new WebAuthnService.AssertionCompletion(user.id(), 0, now),
                false);
        response.setHeader("Cache-Control", "no-store");
        return Map.of("ok", true, "verified_at", now);
    }

    @GetMapping
    public Map<String, Object> inventory(HttpServletRequest request) {
        configuration.requireEnabled();
        UserSession user = auth.require(request);
        return Map.of(
                "enabled", true,
                "max_credentials", configuration.maxCredentials(),
                "inactivity_threshold_days", INACTIVITY_THRESHOLD_DAYS,
                "credentials", webAuthn.credentials(user.id()));
    }

    @GetMapping("/capabilities")
    public Map<String, Boolean> capabilities(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        return Map.of("enabled", configuration.enabled());
    }

    @PostMapping("/authorization")
    public Map<String, Object> requestAuthorization(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        requireOnlyKeys(body, Set.of("purpose", "credential_row_ids"));
        WebAuthnAuthorizationService.Purpose purpose = purpose(body);
        String requestAddress = rateLimiter.clientAddress(request);
        rateLimiter.check(
                "passkey-authorization-ip",
                requestAddress,
                20,
                Duration.ofHours(1));
        rateLimiter.check(
                "passkey-authorization-user",
                String.valueOf(user.id()),
                10,
                Duration.ofHours(1));
        List<Long> targetCredentialRowIds = targetCredentialRowIds(body, purpose);
        WebAuthnAuthorizationService.IssuedEmailAuthorization issued =
                authorizations.issueNormal(
                        user.id(),
                        user.id(),
                        purpose,
                        targetCredentialRowIds,
                        user.preferredLocale(),
                        currentSessionHash(request),
                        requestMetadata.from(request, requestAddress));
        notifications.sendPasskeyAuthorizationAsync(
                issued.email(),
                passkeyEmailUrl(issued.emailToken(), purpose),
                issued.locale(),
                purpose.name(),
                passkeyMailContext(issued));
        audit.log(
                user.id(),
                "PASSKEY_AUTHORIZATION_REQUEST",
                "USER",
                String.valueOf(user.id()),
                true,
                request,
                purpose.name());
        auth.setPasskeyBrowserCookie(
                issued.browserBinding(), issued.expiresMinutes() * 60, response);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("authorization_id", issued.flowToken());
        result.put("continuation_token", issued.continuationToken());
        result.put("expires_at", issued.expiresAt());
        result.put("expires_minutes", issued.expiresMinutes());
        return result;
    }

    @PostMapping("/authorization/inspect")
    public Map<String, Object> inspectAuthorization(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        String emailToken = text(body, "email_token");
        WebAuthnAuthorizationService.Purpose purpose = purpose(body);
        rateLimiter.check(
                "passkey-authorization-inspect-ip",
                rateLimiter.clientAddress(request),
                60,
                Duration.ofMinutes(10));
        rateLimiter.checkOpaque(
                "passkey-authorization-inspect-token",
                emailToken,
                20,
                Duration.ofMinutes(10));
        WebAuthnAuthorizationService.EmailInspection inspection =
                authorizations.inspectEmail(
                        emailToken,
                        purpose,
                        currentSessionHash(request),
                        browserBindingCookie(request));
        response.setHeader("Cache-Control", "no-store");
        Map<String, Object> result = authorizationView(inspection.view());
        result.put("same_initiating_context", inspection.sameInitiatingContext());
        return result;
    }

    @PostMapping("/authorization/verify")
    public Map<String, Object> verifyAuthorization(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        requireOnlyKeys(body, Set.of("email_token", "purpose", "completion_target"));
        String emailToken = text(body, "email_token");
        WebAuthnAuthorizationService.Purpose purpose = purpose(body);
        WebAuthnAuthorizationService.CompletionTarget completionTarget =
                completionTarget(body);
        rateLimiter.check(
                "passkey-authorization-exchange-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofMinutes(10));
        rateLimiter.checkOpaque(
                "passkey-authorization-exchange-token",
                emailToken,
                5,
                Duration.ofMinutes(10));
        UserSession linkBrowserSession = auth.current(request);
        WebAuthnAuthorizationService.EmailVerificationResult verified =
                authorizations.verifyEmail(
                        emailToken,
                        purpose,
                        completionTarget,
                        Optional.ofNullable(linkBrowserSession)
                                .map(UserSession::id)
                                .orElse(null),
                        currentSessionHash(request),
                        browserBindingCookie(request));
        if (verified.restrictedToken() != null) {
            auth.setPasskeyAuthorizationCookie(
                    verified.restrictedToken(),
                    configuration.restrictedAuthorizationExpiresMinutes() * 60,
                    response);
        }
        Map<String, Object> result = authorizationView(verified.view());
        result.put("continue_here", verified.continueHere());
        if (verified.continuationToken() != null) {
            result.put("continuation_token", verified.continuationToken());
        }
        return result;
    }

    @PostMapping("/authorization/status")
    public Map<String, Object> authorizationStatus(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        String authorizationId = text(body, "authorization_id");
        rateLimiter.check(
                "passkey-authorization-status-ip",
                rateLimiter.clientAddress(request),
                120,
                Duration.ofMinutes(10));
        rateLimiter.checkOpaque(
                "passkey-authorization-status-flow",
                authorizationId,
                120,
                Duration.ofMinutes(10));
        WebAuthnAuthorizationService.AuthorizationStatus status =
                authorizations.authorizationStatus(
                        authorizationId,
                        currentSessionHash(request),
                        browserBindingCookie(request));
        response.setHeader("Cache-Control", "no-store");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", status.status());
        result.put("purpose", status.purpose().name());
        result.put("continue_here", status.continueHere());
        result.put("cancel_here", status.cancelHere());
        result.put("expires_at", status.expiresAt());
        return result;
    }

    @PostMapping("/authorization/continue")
    public Map<String, Object> continueAuthorization(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        auth.require(request);
        String authorizationId = text(body, "authorization_id");
        String continuationToken = text(body, "continuation_token");
        rateLimiter.check(
                "passkey-authorization-continue-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofMinutes(10));
        rateLimiter.checkOpaque(
                "passkey-authorization-continue-flow",
                authorizationId,
                10,
                Duration.ofMinutes(10));
        WebAuthnAuthorizationService.ContinuedAuthorization continued =
                authorizations.continueAuthorization(
                        authorizationId,
                        continuationToken,
                        currentSessionHash(request),
                        browserBindingCookie(request));
        auth.setPasskeyAuthorizationCookie(
                continued.restrictedToken(),
                configuration.restrictedAuthorizationExpiresMinutes() * 60,
                response);
        Map<String, Object> result = authorizationView(continued.view());
        result.put("continuation_token", continued.continuationToken());
        return result;
    }

    @GetMapping("/authorization/stream")
    public SseEmitter authorizationStream(
            HttpServletRequest request, HttpServletResponse response) {
        configuration.requireEnabled();
        UserSession user = auth.require(request);
        response.setHeader("Cache-Control", "no-store");
        return sse.connect(user.id(), AuthService.sessionHash(request), Set.of("passkey-authorization-updated"));
    }

    @PostMapping("/registration/options")
    public Map<String, Object> registrationOptions(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        WebAuthnAuthorizationService.Purpose purpose = purpose(body);
        if (!purpose.usesRegistration()) throw invalidPurpose();
        UserSession current = auth.current(request);
        String restrictedToken = authorizationCookie(request);
        String continuationToken = continuationHeader(request);
        rateLimiter.check(
                "passkey-registration-options-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofHours(1));
        rateLimiter.checkOpaque(
                "passkey-registration-options-authorization",
                restrictedToken,
                10,
                Duration.ofMinutes(15));
        return ceremony(
                webAuthn.startRegistration(
                        restrictedToken,
                        continuationToken,
                        purpose,
                        current == null ? null : current.id(),
                        currentSessionHash(request),
                        requestMetadata.from(request, rateLimiter.clientAddress(request))),
                response);
    }

    @PostMapping("/registration/finish")
    @Transactional
    public Map<String, Object> registrationFinish(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession current = auth.current(request);
        String restrictedToken = authorizationCookie(request);
        String continuationToken = continuationHeader(request);
        String ceremonyId = text(body, "ceremony_id");
        rateLimiter.check(
                "passkey-registration-finish-ip",
                rateLimiter.clientAddress(request),
                30,
                Duration.ofHours(1));
        rateLimiter.checkOpaque(
                "passkey-registration-finish-authorization",
                restrictedToken,
                10,
                Duration.ofMinutes(15));
        rateLimiter.checkOpaque(
                "passkey-registration-finish-ceremony",
                ceremonyId,
                5,
                Duration.ofMinutes(15));
        try {
            WebAuthnService.MutationCompletion completion = webAuthn.finishRegistration(
                    ceremonyId,
                    credentialJson(body),
                    restrictedToken,
                    continuationToken,
                    current == null ? null : current.id(),
                    currentSessionHash(request));
            completeMutation(completion, request, response);
            return mutationResponse(
                    completion.sessionsInvalidated(), completion.currentSessionInvalidated());
        } catch (WebAuthnService.VerificationFailure error) {
            recordAssertionFailure(
                    "PASSKEY_REGISTRATION_FAILURE",
                    current == null ? null : current.id(),
                    error,
                    request);
            throw verificationFailure();
        } catch (ApiException error) {
            if ("PASSKEY_VERIFICATION_FAILED".equals(error.code())) {
                recordMalformedFailure(
                        "PASSKEY_REGISTRATION_FAILURE",
                        current == null ? null : current.id(),
                        request);
            }
            throw error;
        }
    }

    @DeleteMapping
    @Transactional
    public Map<String, Object> delete(
            HttpServletRequest request,
            HttpServletResponse response) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        String restrictedToken = authorizationCookie(request);
        String continuationToken = continuationHeader(request);
        rateLimiter.check(
                "passkey-delete-ip",
                rateLimiter.clientAddress(request),
                20,
                Duration.ofHours(1));
        rateLimiter.check(
                "passkey-delete-user", String.valueOf(user.id()), 10, Duration.ofHours(1));
        rateLimiter.checkOpaque(
                "passkey-delete-authorization",
                restrictedToken,
                5,
                Duration.ofMinutes(15));
        WebAuthnService.MutationCompletion completion = webAuthn.revokeCredentials(
                restrictedToken,
                continuationToken,
                user.id(),
                currentSessionHash(request));
        completeMutation(completion, request, response);
        return mutationResponse(
                completion.sessionsInvalidated(), completion.currentSessionInvalidated());
    }

    @PutMapping("/{credentialRowId}/note")
    public Map<String, Object> updateNote(
            @PathVariable long credentialRowId,
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        configuration.requireExactOrigin(request);
        UserSession user = auth.require(request);
        if (!body.containsKey("note") || body.keySet().stream().anyMatch(key -> !"note".equals(key))) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PASSKEY_NOTE",
                    "The request must contain only a passkey note.");
        }
        String note = webAuthn.updateCredentialNote(
                user.id(), credentialRowId, body.get("note"));
        audit.log(
                user.id(),
                "PASSKEY_NOTE_UPDATE",
                "WEBAUTHN_CREDENTIAL",
                String.valueOf(credentialRowId),
                true,
                request,
                note == null ? "NOTE_CLEARED" : "NOTE_SET");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("note", note);
        return result;
    }

    private void completeMutation(
            WebAuthnService.MutationCompletion completion,
            HttpServletRequest request,
            HttpServletResponse response) {
        String action = switch (completion.purpose()) {
            case ADD -> "PASSKEY_ADD";
            case DELETE -> "PASSKEY_DELETE";
        };
        for (Long credentialRowId : completion.credentialRowIds()) {
            audit.log(
                    completion.userId(),
                    action,
                    "WEBAUTHN_CREDENTIAL",
                    String.valueOf(credentialRowId),
                    true,
                    request,
                    completion.purpose().name());
        }
        afterCommit(() -> {
            if (completion.currentSessionInvalidated()) {
                auth.clearPasskeyMutationCookies(response);
            } else {
                auth.clearPasskeyAuthorizationCookie(response);
            }
            notifications.sendPasskeyChangeCompletedAsync(
                    completion.recipient(),
                    completion.locale(),
                    completion.purpose().name(),
                    passkeyChangeContext(completion.credentialNotice()));
        });
    }

    private static void afterCommit(Runnable action) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            action.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                action.run();
            }
        });
    }

    private void recordAssertionFailure(
            String action,
            Long actorUserId,
            WebAuthnService.VerificationFailure error,
            HttpServletRequest request) {
        Long targetUserId = error.userId() == null ? actorUserId : error.userId();
        String auditAction = switch (error.reason()) {
            case CHALLENGE_REPLAYED, CHALLENGE_EXPIRED -> "PASSKEY_CHALLENGE_REJECTED";
            case SIGNATURE_COUNTER_ANOMALY -> "PASSKEY_COUNTER_ANOMALY";
            case BACKUP_ELIGIBILITY_CHANGED, INVALID_BACKUP_STATE ->
                "PASSKEY_BACKUP_ELIGIBILITY_ANOMALY";
            case CREDENTIAL_PUBLIC_KEY_CORRUPT -> "PASSKEY_CREDENTIAL_CORRUPT";
            default -> action;
        };
        audit.logSecurityFailure(
                actorUserId,
                auditAction,
                "USER",
                targetUserId == null ? null : String.valueOf(targetUserId),
                request,
                Map.of("reason", error.reason().name()));
        if (error.notifyOwner() && error.userId() != null) {
            notifications.sendPasskeyRiskAsync(error.userId(), error.reason().name());
        }
    }

    private void recordAssertionRisk(
            WebAuthnService.AssertionCompletion completion,
            HttpServletRequest request) {
        if (!completion.counterSecurityRisk()) return;
        audit.log(
                completion.userId(),
                "PASSKEY_COUNTER_ANOMALY",
                "USER",
                String.valueOf(completion.userId()),
                true,
                request,
                Map.of("reason", "BACKUP_ELIGIBLE_COUNTER_NON_MONOTONIC"));
        notifications.sendPasskeyRiskAsync(
                completion.userId(), "BACKUP_ELIGIBLE_COUNTER_NON_MONOTONIC");
    }

    private void recordMalformedFailure(
            String action, Long actorUserId, HttpServletRequest request) {
        recordMalformedFailure(
                action, actorUserId, request, "MALFORMED_CREDENTIAL_RESPONSE");
    }

    private void recordMalformedFailure(
            String action,
            Long actorUserId,
            HttpServletRequest request,
            String reason) {
        audit.logSecurityFailure(
                actorUserId,
                action,
                "USER",
                actorUserId == null ? null : String.valueOf(actorUserId),
                request,
                Map.of("reason", reason));
    }

    private Map<String, Object> ceremony(
            WebAuthnService.Ceremony ceremony, HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ceremony_id", ceremony.ceremonyId());
        result.put("publicKey", ceremony.publicKey());
        return result;
    }

    private static Map<String, Object> authorizationView(
            WebAuthnAuthorizationService.AuthorizationView view) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("purpose", view.purpose().name());
        result.put(
                "target_credentials",
                view.targetCredentials().stream()
                        .map(target -> Map.of(
                                "device_identifier", target.deviceIdentifier()))
                        .toList());
        result.put("new_device_identifier", view.newDeviceIdentifier());
        result.put("request_device", view.requestDevice());
        result.put("request_browser", view.requestBrowser());
        result.put("request_platform", view.requestPlatform());
        result.put("request_ip", view.requestIp());
        result.put("requested_at", view.requestedAt());
        result.put("expires_at", view.expiresAt());
        return result;
    }

    private static AccountEmailRenderer.PasskeyAuthorizationContext passkeyMailContext(
            WebAuthnAuthorizationService.IssuedEmailAuthorization issued) {
        return new AccountEmailRenderer.PasskeyAuthorizationContext(
                issued.expiresMinutes(),
                issued.requestedAt(),
                issued.expiresAt(),
                issued.requestDevice(),
                issued.requestBrowser(),
                issued.requestPlatform(),
                issued.requestIp());
    }

    private AccountEmailRenderer.PasskeyChangeContext passkeyChangeContext(
            WebAuthnService.CredentialNotice notice) {
        if (notice == null) return null;
        return new AccountEmailRenderer.PasskeyChangeContext(
                publicBaseUrl + "/profile?section=account",
                notice.deviceIdentifier(),
                notice.authenticatorAttachment(),
                notice.transports(),
                notice.backupEligible(),
                notice.backupState(),
                notice.createdAt());
    }

    private static Map<String, Object> mutationResponse(
            boolean sessionsInvalidated, boolean currentSessionInvalidated) {
        return Map.of(
                "ok", true,
                "sessions_revoked", sessionsInvalidated,
                "fresh_login_required", currentSessionInvalidated);
    }

    private void updateCurrentSessionVerification(
            HttpServletRequest request,
            WebAuthnService.AssertionCompletion completion,
            boolean webAuthnUserVerified) {
        String token = AuthService.cookie(request, SessionService.SESSION_COOKIE);
        LocalDateTime now = LocalDateTime.now();
        int updated = token == null
                ? 0
                : webAuthnUserVerified
                        ? jdbc.update(
                                "UPDATE sessions SET security_verified_at=?,webauthn_user_verified=TRUE WHERE token=? AND user_id=? AND expires_at>?",
                                completion.verifiedAt(),
                                AuthService.hashSessionToken(token),
                                completion.userId(),
                                now)
                        : jdbc.update(
                                "UPDATE sessions SET security_verified_at=?,webauthn_user_verified=FALSE WHERE token=? AND user_id=? AND expires_at>?",
                                completion.verifiedAt(),
                                AuthService.hashSessionToken(token),
                                completion.userId(),
                                now);
        if (updated != 1) {
            throw new ApiException(
                    HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication is required.");
        }
    }

    private static List<Long> targetCredentialRowIds(
            Map<String, Object> body, WebAuthnAuthorizationService.Purpose purpose) {
        if (purpose != WebAuthnAuthorizationService.Purpose.DELETE) {
            if (body.containsKey("credential_row_ids")) throw invalidPurpose();
            return List.of();
        }
        Object value = body.get("credential_row_ids");
        if (!(value instanceof List<?> values) || values.isEmpty()) {
            throw WebAuthnAuthorizationService.invalidAuthorization();
        }
        List<Long> targetIds = new ArrayList<>(values.size());
        for (Object item : values) {
            if (!(item instanceof Number number)) {
                throw WebAuthnAuthorizationService.invalidAuthorization();
            }
            long targetId = number.longValue();
            if (targetId <= 0 || number.doubleValue() != (double) targetId) {
                throw WebAuthnAuthorizationService.invalidAuthorization();
            }
            targetIds.add(targetId);
        }
        if (new HashSet<>(targetIds).size() != targetIds.size()) {
            throw WebAuthnAuthorizationService.invalidAuthorization();
        }
        Collections.sort(targetIds);
        return List.copyOf(targetIds);
    }

    private static WebAuthnAuthorizationService.Purpose purpose(Map<String, Object> body) {
        try {
            return WebAuthnAuthorizationService.Purpose.valueOf(
                    text(body, "purpose").trim().toUpperCase(Locale.ROOT));
        } catch (Exception error) {
            throw invalidPurpose();
        }
    }

    private static WebAuthnAuthorizationService.CompletionTarget completionTarget(
            Map<String, Object> body) {
        try {
            return WebAuthnAuthorizationService.CompletionTarget.valueOf(
                    text(body, "completion_target").trim().toUpperCase(Locale.ROOT));
        } catch (Exception error) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_REQUEST",
                    "The passkey completion target is invalid.");
        }
    }

    private String passkeyEmailUrl(
            String emailToken, WebAuthnAuthorizationService.Purpose purpose) {
        return publicBaseUrl + "/account/passkey#token=" + emailToken + "&purpose="
                + purpose.name();
    }

    private static String authorizationCookie(HttpServletRequest request) {
        return Objects.toString(
                AuthService.cookie(request, SessionService.PASSKEY_AUTHORIZATION_COOKIE), "");
    }

    private static String browserBindingCookie(HttpServletRequest request) {
        return Objects.toString(
                AuthService.cookie(request, SessionService.PASSKEY_BROWSER_COOKIE), "");
    }

    private static String continuationHeader(HttpServletRequest request) {
        return Objects.toString(
                request.getHeader("X-NACT-Passkey-Continuation"), "");
    }

    private static String currentSessionHash(HttpServletRequest request) {
        String token = AuthService.cookie(request, SessionService.SESSION_COOKIE);
        return token == null ? null : AuthService.hashSessionToken(token);
    }

    private static String credentialJson(Map<String, Object> body) {
        Object value = body.get("credential");
        if (value instanceof String text && !text.isBlank() && text.length() <= 131_072) {
            return text;
        }
        throw verificationFailure();
    }

    private static String text(Map<String, Object> body, String key) {
        Object value = body.get(key);
        return value == null ? "" : String.valueOf(value);
    }

    private static void requireOnlyKeys(
            Map<String, Object> body, Set<String> allowedKeys) {
        if (body.keySet().stream().anyMatch(key -> !allowedKeys.contains(key))) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_REQUEST",
                    "The request body contains unsupported fields.");
        }
    }

    private static ApiException invalidPurpose() {
        return new ApiException(
                HttpStatus.BAD_REQUEST,
                "INVALID_PASSKEY_PURPOSE",
                "The passkey operation purpose is invalid.");
    }

    private static ApiException verificationFailure() {
        return new ApiException(
                HttpStatus.UNAUTHORIZED,
                "PASSKEY_VERIFICATION_FAILED",
                "Passkey verification failed.");
    }
}
