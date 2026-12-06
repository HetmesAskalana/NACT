package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

func jsonForTest(t *testing.T, value any) []byte {
	t.Helper()
	data, err := checkJSON(value)
	if err != nil {
		t.Fatalf("encode JSON fixture: %v", err)
	}
	return data
}

func TestCheckJSONReturnsMarshalError(t *testing.T) {
	if _, err := checkJSON(make(chan struct{})); err == nil {
		t.Fatal("unsupported JSON value did not return an error")
	}
}

func TestAutomaticRotationStopsOnInvalidBundle(t *testing.T) {
	rotations, businessRequests := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/agent/credential/rotate" {
			rotations++
			_ = json.NewEncoder(w).Encode(Response{
				"accepted": true, "bundle": "{}",
				"bundle_signature": "NACT-BUNDLE-SIG-V1:Ed25519:bad",
			})
			return
		}
		businessRequests++
		_ = json.NewEncoder(w).Encode(Response{"accepted": true})
	}))
	defer server.Close()
	responseFixture, _ := messageFixture(t, "Ed25519")
	raw, sig := signedTestBundleWithMutation(t, "Ed25519", server.URL+"/api", "task_0123456789abcdef0123456789abcdef", intPointer(1),
		func(bundle *Bundle) { bundle.ServerResponsePublicKey = responseFixture.ServerResponsePublicKey })
	dir := t.TempDir()
	for name, value := range map[string]string{"bundle.nact": raw, "bundle.sig": sig} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("NACT_DIR", dir)
	previousArgs := os.Args
	os.Args = []string{"nactcli", "status"}
	defer func() { os.Args = previousArgs }()
	err := run()
	if _, fatal := err.(*fatalCredentialError); !fatal {
		t.Fatalf("invalid rotation must stop execution with a credential error, got %v", err)
	}
	if rotations != 1 || businessRequests != 0 {
		t.Fatalf("requests after integrity failure: rotations=%d business=%d", rotations, businessRequests)
	}
	for name, value := range map[string]string{"bundle.nact": raw, "bundle.sig": sig} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != value {
			t.Fatalf("rotation changed trusted %s: %v", name, err)
		}
	}
}

func TestResponseErrorExplainsUntrustedIssuerRecovery(t *testing.T) {
	err := responseError(Response{
		"code":    "ISSUER_NOT_TRUSTED",
		"message": "server message",
	})
	message := err.Error()
	for _, required := range []string{
		"ISSUER_NOT_TRUSTED",
		"task owner",
		"new task package",
		"does not require the Agent to replace .nact",
		"explicitly requests",
		"continue normal work without an extra status call",
		"cannot recover",
	} {
		if !strings.Contains(message, required) {
			t.Fatalf("recovery error is missing %q: %s", required, message)
		}
	}
	if needsRotate(Response{"code": "ISSUER_NOT_TRUSTED"}, err) {
		t.Fatal("untrusted issuer response incorrectly triggered credential rotation")
	}
}

func TestResponseErrorExplainsRevokedCredentialRecovery(t *testing.T) {
	err := responseError(Response{
		"code":    "CERT_REVOKED",
		"message": "server message",
	})
	message := err.Error()
	for _, required := range []string{
		"CERT_REVOKED",
		"revoked for security",
		"task owner",
		"new task package",
		"does not require the Agent to replace .nact",
		"explicitly requests",
		"continue normal work without an extra status call",
		"cannot recover",
	} {
		if !strings.Contains(message, required) {
			t.Fatalf("recovery error is missing %q: %s", required, message)
		}
	}
	if strings.Contains(message, "run status") {
		t.Fatalf("recovery error requires an unnecessary status command: %s", message)
	}
	if needsRotate(Response{"code": "CERT_REVOKED"}, err) {
		t.Fatal("revoked credential response incorrectly triggered credential rotation")
	}
}

func TestResumeTargetsResumeEndpointAndRequiresDetail(t *testing.T) {
	if _, _, err := bodyFor("resume", []string{"--summary", "Continuing after review."}); err == nil {
		t.Fatal("resume without detail was accepted")
	}
	body, endpoint, err := bodyFor("resume", []string{
		"--summary", "Continuing after the owner did not accept completion.",
		"--detail", "Adjusting the export filename to encode filters before requesting review again.",
	})
	if err != nil {
		t.Fatalf("valid resume was rejected: %v", err)
	}
	if endpoint != "/agent/resume" {
		t.Fatalf("resume must target /agent/resume, got %q", endpoint)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["summary"] == "" || payload["detail"] == "" {
		t.Fatal("resume payload must carry summary and detail")
	}
}

func TestNeedUserActionTargetsDedicatedEndpoint(t *testing.T) {
	if _, _, err := bodyFor("need-user-action", []string{
		"--summary", "Permission is required.",
	}); err == nil {
		t.Fatal("need-user-action without detail was accepted")
	}
	body, endpoint, err := bodyFor("need-user-action", []string{
		"--summary", "Permission is required to continue deployment.",
		"--detail", "Approve the open prompt on the Agent-running device.",
	})
	if err != nil {
		t.Fatalf("valid need-user-action was rejected: %v", err)
	}
	if endpoint != "/agent/need-user-action" {
		t.Fatalf("need-user-action must target /agent/need-user-action, got %q", endpoint)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["summary"] != "Permission is required to continue deployment." ||
		payload["detail"] != "Approve the open prompt on the Agent-running device." {
		t.Fatalf("unexpected need-user-action payload: %#v", payload)
	}
}

func TestNeedUserActionRejectsPositionalSummary(t *testing.T) {
	if _, _, err := bodyFor("need-user-action", []string{
		"--detail", "Approve the prompt on the Agent-running device.",
		"Permission is required.",
	}); err == nil || !strings.Contains(err.Error(), "positional") {
		t.Fatalf("positional summary was not rejected: %v", err)
	}
}

func TestBlockRequiresReasonAndNeed(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--reason", "The dependency is unavailable."},
		{"--need", "Restore the dependency."},
		{"--summary", "Blocked.", "--detail", "Restore the dependency."},
	} {
		if _, _, err := bodyFor("block", args); err == nil {
			t.Fatalf("invalid block command was accepted: %#v", args)
		}
	}

	body, endpoint, err := bodyFor("block", []string{
		"--reason", "The required package registry is unavailable.",
		"--need", "Restore registry access or provide an approved package mirror.",
	})
	if err != nil {
		t.Fatalf("valid block command was rejected: %v", err)
	}
	if endpoint != "/agent/block" {
		t.Fatalf("block must target /agent/block, got %q", endpoint)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["summary"] != "The required package registry is unavailable." ||
		payload["detail"] != "Restore registry access or provide an approved package mirror." {
		t.Fatalf("unexpected block payload: %#v", payload)
	}
}

func TestCommandsRejectUnusedPositionalArguments(t *testing.T) {
	if _, _, err := bodyFor("status", []string{"ignored"}); err == nil {
		t.Fatal("status positional argument was ignored")
	}
	if _, _, err := bodyFor("ready", []string{
		"--summary", "Ready for review.",
		"--detail", "The required verification passed.",
		"ignored",
	}); err == nil {
		t.Fatal("ready positional argument was ignored")
	}
}

func TestInvalidNeedUserActionIsRejectedBeforeCredentialLoading(t *testing.T) {
	originalArgs := os.Args
	originalDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	os.Args = []string{"nactcli", "need-user-action", "--summary", "Permission is required."}
	t.Cleanup(func() {
		os.Args = originalArgs
		if err := os.Chdir(originalDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	err = run()
	if err == nil || !strings.Contains(err.Error(), "--detail") {
		t.Fatalf("invalid command reached credential loading before validation: %v", err)
	}
}

func TestSignedRequestsPreserveRequestProtocol(t *testing.T) {
	type observedRequest struct {
		method          string
		path            string
		protocolVersion string
	}
	observed := make(chan observedRequest, 4)
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		observed <- observedRequest{
			method:          request.Method,
			path:            request.URL.Path,
			protocolVersion: request.Header.Get("X-NACT-Version"),
		}
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusTooManyRequests)
		if err := json.NewEncoder(response).Encode(Response{"accepted": false, "code": "TEST_RATE_LIMIT"}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	defer server.Close()

	raw, _ := signedTestBundle(t, "Ed25519", server.URL+"/api")
	var bundle Bundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		t.Fatal(err)
	}
	requests := []struct {
		method   string
		endpoint string
		body     []byte
	}{
		{method: http.MethodGet, endpoint: "/agent/status"},
		{
			method:   http.MethodPost,
			endpoint: "/agent/need-user-action",
			body:     []byte(`{"summary":"Permission is required.","detail":"Approve the prompt."}`),
		},
		{
			method:   http.MethodPost,
			endpoint: "/agent/credential/rotate",
			body:     []byte(`{"reason":"manual"}`),
		},
		{method: http.MethodPost, endpoint: "/agent/messages/ack", body: []byte(`{}`)},
	}
	for _, request := range requests {
		if _, err := signedRequest(bundle, request.method, request.endpoint, request.body); err == nil || !strings.Contains(err.Error(), "TEST_RATE_LIMIT") {
			t.Fatalf("expected signed request to reach rate-limited server, got %v", err)
		}
		actual := <-observed
		if actual.method != request.method || actual.path != "/api"+request.endpoint {
			t.Fatalf("unexpected request: %#v", actual)
		}
		if actual.protocolVersion != "3" {
			t.Fatalf("product version changed the request protocol: %q", actual.protocolVersion)
		}
	}
}

func TestDetailedReportsRequireSummaryAndDetail(t *testing.T) {
	for _, command := range []string{"milestone", "need-user-action", "resume", "ready", "fail"} {
		t.Run(command, func(t *testing.T) {
			args := []string{"--summary", "Concrete result.", "--detail", "Evidence and next state."}
			if command == "milestone" {
				args = append([]string{"--type", "CODE_CHANGED"}, args...)
			}
			if _, _, err := bodyFor(command, args); err != nil {
				t.Fatalf("valid detailed report was rejected: %v", err)
			}
			if _, _, err := bodyFor(command, []string{"--detail", "Evidence."}); err == nil {
				t.Fatal("report without summary was accepted")
			}
			if _, _, err := bodyFor(command, []string{"--summary", "Concrete result."}); err == nil {
				t.Fatal("report without detail was accepted")
			}
			if _, _, err := bodyFor(command, []string{
				"--summary", strings.Repeat("s", reportSummaryMax+1),
				"--detail", "Evidence.",
			}); err == nil {
				t.Fatal("overlong summary was accepted")
			}
			if _, _, err := bodyFor(command, []string{
				"--summary", "Concrete result.",
				"--detail", strings.Repeat("d", reportDetailMax+1),
			}); err == nil {
				t.Fatal("overlong detail was accepted")
			}
		})
	}
}

func TestMilestoneTypePlaceholderMustBeReplaced(t *testing.T) {
	if _, _, err := bodyFor("milestone", []string{
		"--type", "TYPE",
		"--summary", "Concrete result.",
		"--detail", "Evidence and next state.",
	}); err == nil {
		t.Fatal("literal TYPE placeholder was accepted")
	}

	body, _, err := bodyFor("milestone", []string{
		"--type", "test_passed",
		"--summary", "Verification passed.",
		"--detail", "The focused tests passed. No additional verification remains.",
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["type"] != "TEST_PASSED" {
		t.Fatalf("milestone type was not normalized: %v", payload["type"])
	}
}

func TestVerifyBundleSupportedIssuerAlgorithms(t *testing.T) {
	for _, algorithm := range []string{"Ed25519", "RSA", "ECDSA"} {
		t.Run(algorithm, func(t *testing.T) {
			raw, signature := signedTestBundle(t, algorithm, "https://nact.example.com/api")
			if !verifyBundle(raw, signature) {
				t.Fatal("valid bundle was rejected")
			}
			if verifyBundle(raw+" ", signature) {
				t.Fatal("modified bundle was accepted")
			}
		})
	}
}

func TestVerifyBundleRejectsCryptographicMaterialTampering(t *testing.T) {
	raw, signature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	if verifyBundle(raw, signature[:len(signature)-1]+"!") {
		t.Fatal("bad bundle signature was accepted")
	}

	badFingerprintRaw, badFingerprintSignature := signedTestBundleWithMutation(
		t,
		"Ed25519",
		"https://nact.example.com/api",
		"task_0123456789abcdef0123456789abcdef",
		intPointer(1),
		func(bundle *Bundle) {
			bundle.ClientCertFingerprint = "sha256:" + strings.Repeat("0", 64)
		})
	if verifyBundle(badFingerprintRaw, badFingerprintSignature) {
		t.Fatal("signed bundle with a bad client fingerprint was accepted")
	}

	badChainRaw, badChainSignature := signedTestBundleWithMutation(
		t,
		"RSA",
		"https://nact.example.com/api",
		"task_0123456789abcdef0123456789abcdef",
		intPointer(1),
		func(bundle *Bundle) {
			bundle.CAChain = selfSignedRootPEM(t)
		})
	if verifyBundle(badChainRaw, badChainSignature) {
		t.Fatal("signed bundle with an unrelated CA chain was accepted")
	}

	badKeyRaw, badKeySignature := signedTestBundleWithMutation(
		t,
		"ECDSA",
		"https://nact.example.com/api",
		"task_0123456789abcdef0123456789abcdef",
		intPointer(1),
		func(bundle *Bundle) {
			_, replacement, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(replacement)
			if err != nil {
				t.Fatal(err)
			}
			bundle.ClientPrivateKey = pemString("PRIVATE KEY", der)
		})
	if verifyBundle(badKeyRaw, badKeySignature) {
		t.Fatal("signed bundle with a mismatched client private key was accepted")
	}
}

func TestVerifyBundleRejectsPublicDigestAndRemoteHTTP(t *testing.T) {
	raw, signature := signedTestBundle(t, "Ed25519", "http://nact.example.com/api")
	if verifyBundle(raw, signature) {
		t.Fatal("remote HTTP API base was accepted")
	}
	digest := base64.RawURLEncoding.EncodeToString(sum([]byte("NACT-BUNDLE-V1\n" + raw)))
	if verifyBundle(raw, digest) {
		t.Fatal("public digest was accepted as a bundle signature")
	}
}

func TestVerifyBundleAcceptsOnlyRegisteredVersions(t *testing.T) {
	for _, version := range []int{0, 1, 2, 99} {
		raw, signature := signedTestBundleVersion(t, "Ed25519", "https://nact.example.com/api", version)
		accepted := verifyBundle(raw, signature)
		_, supported := bundleProtocolVersionFor(version)
		if accepted != supported {
			t.Fatalf("bundle version %d acceptance was %v", version, accepted)
		}
	}
	raw, signature := signedTestBundleOptions(
		t,
		"Ed25519",
		"https://nact.example.com/api",
		"task_0123456789abcdef0123456789abcdef",
		nil)
	if verifyBundle(raw, signature) {
		t.Fatal("bundle with an omitted version was accepted")
	}
}

func TestValidAPIBaseRejectsAmbiguousOrCredentialedURLs(t *testing.T) {
	valid := []string{
		"https://nact.example.com/api",
		"https://nact.example.com:8443/api/",
		"http://127.0.0.1:1471/api",
		"http://[::1]:1471/api",
	}
	for _, value := range valid {
		if !validAPIBase(value) {
			t.Fatalf("valid API base was rejected: %s", value)
		}
	}
	invalid := []string{
		"http://nact.example.com/api",
		"https://user:password@nact.example.com/api",
		"https://nact.example.com/api?redirect=1",
		"https://nact.example.com/api#fragment",
		"https://nact.example.com/other",
	}
	for _, value := range invalid {
		if validAPIBase(value) {
			t.Fatalf("invalid API base was accepted: %s", value)
		}
	}
}

func TestLoadBundleRecoversCompletedServerRotationFromStagedPair(t *testing.T) {
	directory := t.TempDir()
	oldRaw, oldSignature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	newRaw, newSignature := signedTestBundle(t, "RSA", "https://nact.example.com/api")
	writeTestFile(t, directory, "bundle.nact", oldRaw)
	writeTestFile(t, directory, "bundle.sig", oldSignature)
	writeTestFile(t, directory, "bundle.nact.next", newRaw)
	writeTestFile(t, directory, "bundle.sig.next", newSignature)

	bundle, raw, err := loadBundle(directory)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.APIBaseURL != "https://nact.example.com/api" || raw != newRaw {
		t.Fatal("staged rotated bundle was not preferred over the superseded main pair")
	}
	if !verifyInstalledBundle(directory) {
		t.Fatal("recovered main bundle pair is invalid")
	}
}

func TestLoadBundleRecoversWhenBundleRenameCompletedBeforeSignatureRename(t *testing.T) {
	directory := t.TempDir()
	oldRaw, oldSignature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	newRaw, newSignature := signedTestBundle(t, "ECDSA", "https://nact.example.com/api")
	writeTestFile(t, directory, "bundle.nact", newRaw)
	writeTestFile(t, directory, "bundle.sig", oldSignature)
	writeTestFile(t, directory, "bundle.sig.next", newSignature)
	writeTestFile(t, directory, "bundle.nact.bak", oldRaw)
	writeTestFile(t, directory, "bundle.sig.bak", oldSignature)

	bundle, _, err := loadBundle(directory)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.APIBaseURL != "https://nact.example.com/api" || !verifyInstalledBundle(directory) {
		t.Fatal("partially installed rotated bundle was not recovered")
	}
}

func TestLoadBundleRejectsStagedIdentityChangesAndPreservesMain(t *testing.T) {
	directory := t.TempDir()
	mainRaw, mainSignature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	otherTaskRaw, otherTaskSignature := signedTestBundleIdentity(
		t,
		"RSA",
		"https://nact.example.com/api",
		"task_ffffffffffffffffffffffffffffffff")
	writeTestFile(t, directory, "bundle.nact", mainRaw)
	writeTestFile(t, directory, "bundle.sig", mainSignature)
	writeTestFile(t, directory, "bundle.nact.next", otherTaskRaw)
	writeTestFile(t, directory, "bundle.sig.next", otherTaskSignature)

	bundle, raw, err := loadBundle(directory)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.TaskID != "task_0123456789abcdef0123456789abcdef" || raw != mainRaw {
		t.Fatal("a staged pair for another task replaced the trusted main pair")
	}
	installed, err := os.ReadFile(filepath.Join(directory, "bundle.nact"))
	if err != nil || string(installed) != mainRaw {
		t.Fatal("trusted main bundle changed while rejecting staged identity tampering")
	}
}

func TestLoadBundleUsesBackupAnchorToRejectPartialServerChange(t *testing.T) {
	directory := t.TempDir()
	oldRaw, oldSignature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	otherServerRaw, otherServerSignature := signedTestBundle(
		t,
		"ECDSA",
		"https://other.example.com/api")
	writeTestFile(t, directory, "bundle.nact", otherServerRaw)
	writeTestFile(t, directory, "bundle.sig", oldSignature)
	writeTestFile(t, directory, "bundle.sig.next", otherServerSignature)
	writeTestFile(t, directory, "bundle.nact.bak", oldRaw)
	writeTestFile(t, directory, "bundle.sig.bak", oldSignature)

	bundle, raw, err := loadBundle(directory)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.APIBaseURL != "https://nact.example.com/api" || raw != oldRaw {
		t.Fatal("a partial replacement changed the API base relative to the backup anchor")
	}
	if !verifyInstalledBundle(directory) {
		t.Fatal("backup recovery did not restore a valid main pair")
	}
}

func TestLoadBundleRecoversBackupWhenValidMainChangesTaskAndServerIdentity(t *testing.T) {
	directory := t.TempDir()
	backupRaw, backupSignature := signedTestBundle(
		t,
		"Ed25519",
		"https://nact.example.com/api")
	mainRaw, mainSignature := signedTestBundleIdentity(
		t,
		"RSA",
		"https://other.example.com/api",
		"task_ffffffffffffffffffffffffffffffff")
	writeTestFile(t, directory, "bundle.nact", mainRaw)
	writeTestFile(t, directory, "bundle.sig", mainSignature)
	writeTestFile(t, directory, "bundle.nact.bak", backupRaw)
	writeTestFile(t, directory, "bundle.sig.bak", backupSignature)

	bundle, raw, err := loadBundle(directory)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.TaskID != "task_0123456789abcdef0123456789abcdef" ||
		bundle.APIBaseURL != "https://nact.example.com/api" || raw != backupRaw {
		t.Fatal("valid main pair escaped the intact backup identity anchor")
	}
	installedRaw, rawErr := os.ReadFile(filepath.Join(directory, "bundle.nact"))
	installedSignature, signatureErr := os.ReadFile(filepath.Join(directory, "bundle.sig"))
	if rawErr != nil || signatureErr != nil ||
		string(installedRaw) != backupRaw || string(installedSignature) != backupSignature {
		t.Fatal("backup recovery did not restore the trusted pair")
	}
}

func TestInstallBundleKeepsVerifiedBackupPair(t *testing.T) {
	directory := t.TempDir()
	oldRaw, oldSignature := signedTestBundle(t, "Ed25519", "https://nact.example.com/api")
	newRaw, newSignature := signedTestBundle(t, "RSA", "https://nact.example.com/api")
	writeTestFile(t, directory, "bundle.nact", oldRaw)
	writeTestFile(t, directory, "bundle.sig", oldSignature)

	if err := installBundle(directory, newRaw, newSignature); err != nil {
		t.Fatal(err)
	}
	backupRaw, err := os.ReadFile(filepath.Join(directory, "bundle.nact.bak"))
	if err != nil {
		t.Fatal(err)
	}
	backupSignature, err := os.ReadFile(filepath.Join(directory, "bundle.sig.bak"))
	if err != nil {
		t.Fatal(err)
	}
	if !verifyBundle(string(backupRaw), string(backupSignature)) || !verifyInstalledBundle(directory) {
		t.Fatal("installed or backup bundle pair failed verification")
	}
}

func signedTestBundle(t *testing.T, algorithm, apiBase string) (string, string) {
	return signedTestBundleIdentity(
		t,
		algorithm,
		apiBase,
		"task_0123456789abcdef0123456789abcdef")
}

func signedTestBundleIdentity(
	t *testing.T, algorithm, apiBase, taskID string) (string, string) {
	version := 1
	return signedTestBundleOptions(t, algorithm, apiBase, taskID, &version)
}

func signedTestBundleVersion(t *testing.T, algorithm, apiBase string, bundleVersion int) (string, string) {
	return signedTestBundleOptions(
		t,
		algorithm,
		apiBase,
		"task_0123456789abcdef0123456789abcdef",
		&bundleVersion)
}

func signedTestBundleOptions(
	t *testing.T,
	algorithm string,
	apiBase string,
	taskID string,
	bundleVersion *int,
) (string, string) {
	return signedTestBundleWithMutation(
		t, algorithm, apiBase, taskID, bundleVersion, nil)
}

func signedTestBundleWithMutation(
	t *testing.T,
	algorithm string,
	apiBase string,
	taskID string,
	bundleVersion *int,
	mutate func(*Bundle),
) (string, string) {
	t.Helper()
	issuerPublic, issuerPrivate := issuerKey(t, algorithm)
	now := time.Now()
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NACT Test Issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := x509.CreateCertificate(
		rand.Reader,
		issuerTemplate,
		issuerTemplate,
		issuerPublic,
		issuerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	issuerCertificate, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}

	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "NACT Test Task"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	clientDER, err := x509.CreateCertificate(
		rand.Reader,
		clientTemplate,
		issuerCertificate,
		clientPublic,
		issuerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientCertificate, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{
		TaskID:                taskID,
		APIBaseURL:            apiBase,
		ClientCert:            pemString("CERTIFICATE", clientDER),
		ClientPrivateKey:      pemString("PRIVATE KEY", privateDER),
		ClientCertFingerprint: certificateFingerprint(clientCertificate),
		IssuerFingerprint:     certificateFingerprint(issuerCertificate),
		CAChain:               pemString("CERTIFICATE", issuerDER),
		BundleVersion:         0,
		CertNotBefore:         clientTemplate.NotBefore.Format(time.RFC3339),
		CertNotAfter:          clientTemplate.NotAfter.Format(time.RFC3339),
		CertValidityDays:      60,
		ServerRenewBeforeDays: 14,
		SignatureAlgorithm:    "Ed25519",
	}
	if bundleVersion != nil {
		bundle.BundleVersion = *bundleVersion
	}
	if mutate != nil {
		mutate(&bundle)
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if bundleVersion == nil {
		var fields map[string]any
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "bundle_version")
		encoded, err = json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
	}
	signatureAlgorithm, signatureBytes := signTestBundle(t, issuerPrivate, encoded)
	protocol := bundleProtocolVersions[0]
	signature := protocol.signaturePrefix + ":" + signatureAlgorithm + ":" +
		base64.RawURLEncoding.EncodeToString(signatureBytes)
	return string(encoded), signature
}

func intPointer(value int) *int {
	return &value
}

func issuerKey(t *testing.T, algorithm string) (crypto.PublicKey, crypto.Signer) {
	t.Helper()
	switch algorithm {
	case "Ed25519":
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return publicKey, privateKey
	case "RSA":
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return &privateKey.PublicKey, privateKey
	case "ECDSA":
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &privateKey.PublicKey, privateKey
	default:
		t.Fatalf("unsupported test algorithm %s", algorithm)
		return nil, nil
	}
}

func signTestBundle(t *testing.T, signer crypto.Signer, raw []byte) (string, []byte) {
	t.Helper()
	payload := []byte(bundleProtocolVersions[0].signingDomain + "\n" + string(raw))
	switch privateKey := signer.(type) {
	case ed25519.PrivateKey:
		return "Ed25519", ed25519.Sign(privateKey, payload)
	case *rsa.PrivateKey:
		digest := sha512.Sum384(payload)
		signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA384, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return "SHA384withRSA", signature
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(payload)
		signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return "SHA256withECDSA", signature
	default:
		t.Fatal("unsupported signer")
		return "", nil
	}
}

func pemString(blockType string, data []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: data}))
}

func writeTestFile(t *testing.T, directory, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func selfSignedRootPEM(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "NACT Test Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pemString("CERTIFICATE", der)
}

func TestCheckRotatedBundleContinuityPinsTaskAndServer(t *testing.T) {
	current := Bundle{
		TaskID:     "task_0123456789abcdef0123456789abcdef",
		APIBaseURL: "https://nact.example.com/api",
		CAChain:    selfSignedRootPEM(t),
	}

	newRoot := current
	newRoot.CAChain = selfSignedRootPEM(t)
	if err := checkRotatedBundleContinuity(current, newRoot); err != nil {
		t.Fatalf("valid self-managed root rollover should be accepted: %v", err)
	}

	differentTask := current
	differentTask.TaskID = "task_ffffffffffffffffffffffffffffffff"
	if err := checkRotatedBundleContinuity(current, differentTask); err == nil {
		t.Fatal("rotation to a different task id should be rejected")
	}

	differentServer := current
	differentServer.APIBaseURL = "https://evil.example.com/api"
	if err := checkRotatedBundleContinuity(current, differentServer); err == nil {
		t.Fatal("rotation that changes the server address should be rejected")
	}
}

func TestVerifiedBundleAllowsRootRolloverForSameTaskAndServer(t *testing.T) {
	currentRaw, currentSignature := signedTestBundle(
		t,
		"Ed25519",
		"https://nact.example.com/api")
	nextRaw, nextSignature := signedTestBundle(
		t,
		"ECDSA",
		"https://nact.example.com/api")
	if !verifyBundle(currentRaw, currentSignature) || !verifyBundle(nextRaw, nextSignature) {
		t.Fatal("root-rollover fixtures did not pass complete bundle verification")
	}
	var current Bundle
	var next Bundle
	if err := json.Unmarshal([]byte(currentRaw), &current); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(nextRaw), &next); err != nil {
		t.Fatal(err)
	}
	if current.IssuerFingerprint == next.IssuerFingerprint {
		t.Fatal("root-rollover fixtures unexpectedly used the same issuer")
	}
	if err := checkRotatedBundleContinuity(current, next); err != nil {
		t.Fatalf("valid root rollover was rejected: %v", err)
	}
}

func TestSanitizeForTerminalStripsControlCharacters(t *testing.T) {
	in := "ok\x1b[31mred\x07bell\nline\ttab end"
	out := sanitizeForTerminal(in)
	for _, r := range out {
		if r != ' ' && unicode.IsControl(r) {
			t.Fatalf("control character survived sanitization: %q", out)
		}
	}
	if !strings.Contains(out, "ok") || !strings.Contains(out, "end") {
		t.Fatalf("printable text was lost: %q", out)
	}
	long := strings.Repeat("a", 5000)
	if utf8.RuneCountInString(sanitizeForTerminal(long)) > 1000 {
		t.Fatal("sanitized output was not bounded in length")
	}
}
