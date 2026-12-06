package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type fatalCredentialError struct{ message string }

func (e *fatalCredentialError) Error() string { return e.message }

func sanitizeForTerminal(value string) string {
	const maxRunes = 800
	var builder strings.Builder
	count := 0
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' {
			builder.WriteByte(' ')
			count++
		} else if r != utf8.RuneError && !unicode.IsControl(r) {
			builder.WriteRune(r)
			count++
		} else {
			continue
		}
		if count >= maxRunes {
			builder.WriteString(" […]")
			break
		}
	}
	return strings.TrimSpace(builder.String())
}

const (
	maxResponseBytes = 1 << 20
	reportSummaryMax = 160
	reportDetailMax  = 500
)

var clientVersion = "1.0.1"
var clientUserAgent = "nactcli/" + clientVersion

type agentProtocolVersion struct {
	number             int
	signingDomain      string
	messageReceipts    bool
	certifiedResponses bool
}

type bundleProtocolVersion struct {
	number          int
	signingDomain   string
	signaturePrefix string
}

var agentProtocolVersions = []agentProtocolVersion{
	{number: 1, signingDomain: "NACT-SIGN-V1"},
	{number: 2, signingDomain: "NACT-SIGN-V2", messageReceipts: true},
	{number: 3, signingDomain: "NACT-SIGN-V3", messageReceipts: true, certifiedResponses: true},
}

var bundleProtocolVersions = []bundleProtocolVersion{
	{number: 1, signingDomain: "NACT-BUNDLE-SIGN-V1", signaturePrefix: "NACT-BUNDLE-SIG-V1"},
}

func currentAgentProtocolVersion() agentProtocolVersion {
	return agentProtocolVersions[len(agentProtocolVersions)-1]
}

func bundleProtocolVersionFor(number int) (bundleProtocolVersion, bool) {
	for _, version := range bundleProtocolVersions {
		if version.number == number {
			return version, true
		}
	}
	return bundleProtocolVersion{}, false
}

var nactHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// Bundle preserves JSON field names from the signed task-bundle protocol.
type Bundle struct {
	TaskID                  string `json:"task_id"`
	APIBaseURL              string `json:"api_base_path"`
	ClientCert              string `json:"client_cert"`
	ClientPrivateKey        string `json:"client_private_key"`
	ClientCertFingerprint   string `json:"client_cert_fingerprint"`
	IssuerFingerprint       string `json:"issuer_fingerprint"`
	CAChain                 string `json:"ca_chain"`
	BundleVersion           int    `json:"bundle_version"`
	CertNotBefore           string `json:"cert_not_before"`
	CertNotAfter            string `json:"cert_not_after"`
	CertValidityDays        int    `json:"cert_validity_days"`
	ServerRenewBeforeDays   int    `json:"server_renew_before_days"`
	SignatureAlgorithm      string `json:"signature_algorithm"`
	ServerResponsePublicKey string `json:"server_response_public_key"`
}

type Response map[string]any

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "NACT error:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) == 2 && (os.Args[1] == "--licenses" || os.Args[1] == "licenses") {
		fmt.Print(thirdPartyLicenses)
		return nil
	}
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(clientVersion)
		return nil
	}
	if len(os.Args) < 2 {
		return errors.New("usage: nactcli status|init|resume|milestone|need-user-action|block|ready|fail|credential rotate")
	}
	cmd := os.Args[1]
	if cmd == "complete" {
		return errors.New("nactcli does not support complete; user must confirm completion in the web UI")
	}
	credentialRotate := cmd == "credential"
	var body []byte
	var endpoint string
	var err error
	if credentialRotate {
		if len(os.Args) != 3 || os.Args[2] != "rotate" {
			return errors.New("usage: nactcli credential rotate")
		}
	} else {
		body, endpoint, err = bodyFor(cmd, os.Args[2:])
		if err != nil {
			return err
		}
	}
	dir, err := findNactDir()
	if err != nil {
		return err
	}
	bundle, _, err := loadBundle(dir)
	if err != nil {
		return err
	}
	if _, err := serverResponseKey(bundle.ServerResponsePublicKey); err != nil {
		return err
	}
	if credentialRotate {
		_, err := rotate(dir, bundle)
		return err
	}
	if shouldRotate(bundle) {
		next, rerr := rotate(dir, bundle)
		if rerr == nil {
			bundle = next
		} else {
			var fatal *fatalCredentialError
			if errors.As(rerr, &fatal) {

				return rerr
			}

			fmt.Fprintln(os.Stderr, "NACT warning: automatic credential rotation failed:", sanitizeForTerminal(rerr.Error()))
		}
	}
	resp, err := signedRequest(bundle, methodFor(cmd), endpoint, body, dir)
	if needsRotate(resp, err) {
		next, rerr := rotate(dir, bundle)
		if rerr != nil {
			return rerr
		}
		resp, err = signedRequest(next, methodFor(cmd), endpoint, body, dir)
	}
	if err != nil {
		return err
	}
	if ok, _ := resp["accepted"].(bool); !ok {
		return fmt.Errorf("%s: %s",
			sanitizeForTerminal(fmt.Sprint(resp["code"])),
			sanitizeForTerminal(fmt.Sprint(resp["message"])))
	}
	if cmd == "status" {
		if status, ok := resp["task_status"].(string); ok && status != "" {
			fmt.Printf("NACT task status: %s.\n", sanitizeForTerminal(status))
			if rejected, _ := resp["acceptance_rejected"].(bool); rejected {
				notice, _ := resp["acceptance_notice"].(string)
				notice = sanitizeForTerminal(notice)
				if notice == "" {
					notice = "The user did not accept the previous completion. Continue the task and run `nactcli ready` again when it is ready for another review."
				}
				fmt.Println("NACT acceptance review:", notice)
				if reason, ok := resp["acceptance_rejection_reason"].(string); ok {
					if clean := sanitizeForTerminal(reason); clean != "" {
						fmt.Println("NACT user feedback:", clean)
					}
				}
			}
			if message, ok := resp["message"].(string); ok {
				if clean := sanitizeForTerminal(message); clean != "" {
					fmt.Println("NACT:", clean)
				}
			}
			return nil
		}
	}
	fmt.Printf("NACT %s reported successfully.\n", cmd)
	return nil
}

func bodyFor(cmd string, args []string) ([]byte, string, error) {
	if cmd == "status" {
		if len(args) != 0 {
			return nil, "", errors.New("status does not accept arguments")
		}
		return nil, "/agent/status", nil
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	title := fs.String("title", "", "")
	summary := fs.String("summary", "", "")
	detail := fs.String("detail", "", "")
	eventType := fs.String("type", "MILESTONE", "")
	reason := fs.String("reason", "", "")
	need := fs.String("need", "", "")
	if err := fs.Parse(args); err != nil {
		return nil, "", err
	}
	if fs.NArg() != 0 {
		return nil, "", fmt.Errorf("%s does not accept positional arguments", cmd)
	}
	payload := map[string]any{"summary": *summary, "detail": *detail}
	var endpoint string
	switch cmd {
	case "init":
		payload["title"] = *title
		endpoint = "/agent/init"
	case "milestone":
		*eventType = strings.ToUpper(strings.TrimSpace(*eventType))
		if !validMilestoneType(*eventType) {
			return nil, "", fmt.Errorf("milestone --type must be a documented event type, not %q", *eventType)
		}
		if err := validateDetailedReport(cmd, summary, detail); err != nil {
			return nil, "", err
		}
		payload["summary"] = *summary
		payload["detail"] = *detail
		payload["type"] = *eventType
		endpoint = "/agent/report"
	case "need-user-action":
		if err := validateDetailedReport(cmd, summary, detail); err != nil {
			return nil, "", err
		}
		payload["summary"] = *summary
		payload["detail"] = *detail
		endpoint = "/agent/need-user-action"
	case "block":
		if strings.TrimSpace(*summary) != "" || strings.TrimSpace(*detail) != "" {
			return nil, "", errors.New("block uses --reason and --need, not --summary or --detail")
		}
		if err := validateBlock(reason, need); err != nil {
			return nil, "", err
		}
		payload["summary"] = *reason
		payload["detail"] = *need
		endpoint = "/agent/block"
	case "resume":
		if err := validateDetailedReport(cmd, summary, detail); err != nil {
			return nil, "", err
		}
		payload["summary"] = *summary
		payload["detail"] = *detail
		endpoint = "/agent/resume"
	case "ready":
		if err := validateDetailedReport(cmd, summary, detail); err != nil {
			return nil, "", err
		}
		payload["summary"] = *summary
		payload["detail"] = *detail
		endpoint = "/agent/ready"
	case "fail":
		if err := validateDetailedReport(cmd, summary, detail); err != nil {
			return nil, "", err
		}
		payload["summary"] = *summary
		payload["detail"] = *detail
		endpoint = "/agent/fail"
	default:
		return nil, "", fmt.Errorf("unknown command %s", cmd)
	}
	body, err := checkJSON(payload)
	if err != nil {
		return nil, "", err
	}
	return body, endpoint, nil
}

func validateBlock(reason, need *string) error {
	*reason = strings.TrimSpace(*reason)
	*need = strings.TrimSpace(*need)
	if *reason == "" {
		return errors.New("block requires a non-empty --reason")
	}
	if *need == "" {
		return errors.New("block requires a non-empty --need")
	}
	if utf8.RuneCountInString(*reason) > reportSummaryMax {
		return fmt.Errorf("block --reason must not exceed %d characters", reportSummaryMax)
	}
	if utf8.RuneCountInString(*need) > reportDetailMax {
		return fmt.Errorf("block --need must not exceed %d characters", reportDetailMax)
	}
	return nil
}

func validateDetailedReport(cmd string, summary, detail *string) error {
	*summary = strings.TrimSpace(*summary)
	*detail = strings.TrimSpace(*detail)
	if *summary == "" {
		return fmt.Errorf("%s requires a non-empty --summary", cmd)
	}
	if *detail == "" {
		return fmt.Errorf("%s requires a non-empty --detail", cmd)
	}
	if utf8.RuneCountInString(*summary) > reportSummaryMax {
		return fmt.Errorf("%s --summary must not exceed %d characters", cmd, reportSummaryMax)
	}
	if utf8.RuneCountInString(*detail) > reportDetailMax {
		return fmt.Errorf("%s --detail must not exceed %d characters", cmd, reportDetailMax)
	}
	return nil
}

func validMilestoneType(value string) bool {
	switch value {
	case "MILESTONE",
		"PLAN_CREATED",
		"FILES_ANALYZED",
		"CODE_CHANGED",
		"TEST_STARTED",
		"TEST_FAILED",
		"TEST_PASSED",
		"RESUMED",
		"HEARTBEAT":
		return true
	default:
		return false
	}
}

func methodFor(cmd string) string {
	if cmd == "status" {
		return http.MethodGet
	}
	return http.MethodPost
}

func signedRequest(bundle Bundle, method, endpoint string, body []byte, receiptDirs ...string) (Response, error) {
	dir := ""
	if len(receiptDirs) > 0 {
		dir = receiptDirs[0]
	}
	receipt, err := loadMessageReceipt(dir, bundle.TaskID)
	if err != nil {
		return nil, err
	}
	req, canonical, err := newSignedAgentRequest(bundle, method, endpoint, body, receipt)
	if err != nil {
		return nil, err
	}
	if endpoint == "/agent/messages/ack" {
		ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
		defer cancel()
		req = req.WithContext(ctx)
	}
	protocol := currentAgentProtocolVersion()
	return sendSignedRequest(bundle, req, canonical, protocol, endpoint, dir)
}

func newSignedAgentRequest(bundle Bundle, method, endpoint string, body []byte, receipt string) (*http.Request, string, error) {
	base := strings.TrimRight(bundle.APIBaseURL, "/")
	full := base + endpoint
	u, err := url.Parse(full)
	if err != nil {
		return nil, "", err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, full, reader)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", clientUserAgent)
	req.Header.Set("X-NACT-Platform", runtime.GOOS+"-"+runtime.GOARCH)
	contentType := ""
	if body != nil {
		contentType = "application/json"
		req.Header.Set("Content-Type", contentType)
	}
	bodyHash := base64.RawURLEncoding.EncodeToString(sum(body))
	nonce, err := uuid()
	if err != nil {
		return nil, "", err
	}
	ts := time.Now().Format(time.RFC3339)
	protocol := currentAgentProtocolVersion()
	if receipt != "" {
		req.Header.Set("X-NACT-Message-Ack", receipt)
	}
	req.Header.Set("X-NACT-Version", fmt.Sprint(protocol.number))
	req.Header.Set("X-NACT-Task", bundle.TaskID)
	req.Header.Set("X-NACT-Cert-Fingerprint", bundle.ClientCertFingerprint)
	req.Header.Set("X-NACT-Timestamp", ts)
	req.Header.Set("X-NACT-Nonce", nonce)
	req.Header.Set("X-NACT-Body-SHA256", bodyHash)
	req.Header.Set("X-NACT-Signature-Alg", "Ed25519")
	canonicalFields := []string{
		protocol.signingDomain,
		fmt.Sprint(protocol.number),
		method,
		u.EscapedPath(),
		u.RawQuery,
		u.Host,
		contentType,
		bundle.TaskID,
		bundle.ClientCertFingerprint,
		ts,
		nonce,
		bodyHash,
	}
	if protocol.messageReceipts {
		canonicalFields = append(canonicalFields, receipt)
	}
	canonical := strings.Join(canonicalFields, "\n")
	priv, err := privateKey(bundle.ClientPrivateKey)
	if err != nil {
		return nil, "", err
	}
	req.Host = u.Host
	req.Header.Set("X-NACT-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(canonical))))
	return req, canonical, nil
}

func sendSignedRequest(bundle Bundle, req *http.Request, canonical string, protocol agentProtocolVersion, endpoint, dir string) (Response, error) {
	res, err := nactHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("server response exceeded 1 MiB")
	}
	var parsed Response
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("server returned %s: %s", res.Status, sanitizeForTerminal(string(data)))
	}
	if res.StatusCode >= 400 {
		return parsed, responseError(parsed)
	}
	var delivery messageDelivery
	if protocol.certifiedResponses {
		delivery, err = verifyCertifiedAgentMessages(bundle, canonical, parsed["agent_messages"], time.Now())
	} else {
		delivery, err = verifyAgentMessages(bundle, canonical, parsed["agent_messages"], time.Now())
	}
	if err != nil {
		return nil, err
	}
	parsed = nil
	if err := json.Unmarshal(delivery.Response, &parsed); err != nil {
		return nil, err
	}
	verificationBundle := bundle
	if endpoint == "/agent/credential/rotate" {
		raw, _ := parsed["bundle"].(string)
		sig, _ := parsed["bundle_signature"].(string)
		if !verifyBundle(raw, sig) {
			return nil, credentialTamperError("the rotated bundle failed integrity verification")
		}
		if err := json.Unmarshal([]byte(raw), &verificationBundle); err != nil {
			return nil, err
		}
		if err := checkRotatedBundleContinuity(bundle, verificationBundle); err != nil {
			return nil, err
		}
	}
	rotationRaw, _ := parsed["bundle"].(string)
	expectedBundleHash := ""
	if endpoint == "/agent/credential/rotate" {
		expectedBundleHash = base64.RawURLEncoding.EncodeToString(sum([]byte(rotationRaw)))
	}
	if delivery.BundleHash != expectedBundleHash {
		return nil, credentialTamperError("the response did not authenticate the rotated bundle")
	}
	if err := displayAgentMessages(os.Stdout, dir, bundle.TaskID, delivery); err != nil {
		return nil, err
	}
	if len(delivery.Messages) > 0 && dir != "" && endpoint != "/agent/messages/ack" {
		if _, ackErr := signedRequest(verificationBundle, http.MethodPost, "/agent/messages/ack", []byte(`{}`), dir); ackErr != nil {
			fmt.Fprintln(os.Stderr, "NACT warning: message receipt could not be confirmed; it will be retried on the next successful request.")
		}
	}
	if endpoint != "/agent/messages/ack" {
		applyAdvertisedUpdate(verificationBundle, parsed["client_update"])
	}
	return parsed, nil
}

func rotate(dir string, bundle Bundle) (Bundle, error) {
	body, err := checkJSON(map[string]any{"rotate": true})
	if err != nil {
		return bundle, err
	}
	resp, err := signedRequest(bundle, http.MethodPost, "/agent/credential/rotate", body, dir)
	if err != nil {
		return bundle, err
	}
	raw, _ := resp["bundle"].(string)
	sig, _ := resp["bundle_signature"].(string)
	if raw == "" || sig == "" {
		return bundle, errors.New("rotate response did not include bundle")
	}
	if !verifyBundle(raw, sig) {
		return bundle, credentialTamperError("the rotated bundle failed integrity verification")
	}
	var next Bundle
	if err := json.Unmarshal([]byte(raw), &next); err != nil {
		return bundle, err
	}
	if err := checkRotatedBundleContinuity(bundle, next); err != nil {
		return bundle, err
	}
	if err := installBundle(dir, raw, sig); err != nil {
		return bundle, err
	}
	fmt.Println("NACT credential rotated.")
	return next, nil
}

func checkRotatedBundleContinuity(current, next Bundle) error {
	if current.ServerResponsePublicKey != "" && next.ServerResponsePublicKey != current.ServerResponsePublicKey {
		return credentialTamperError("the pinned server response key changed")
	}
	if next.TaskID != current.TaskID {
		return credentialTamperError("the rotated credential is for a different task")
	}
	if next.APIBaseURL != current.APIBaseURL {
		return credentialTamperError("the rotated credential points to a different NACT server address")
	}
	return nil
}

func credentialTamperError(reason string) error {
	return &fatalCredentialError{message: fmt.Sprintf(
		"credential rotation rejected: %s. This can indicate the task credential was replaced in transit. Stop reporting immediately and tell the task owner that NACT could not trust the rotated credential: the owner should verify the NACT server and download a fresh task package over HTTPS from the NACT web app, then replace the entire .nact directory in the workspace. Do not continue using this credential",
		reason,
	)}
}

func needsRotate(resp Response, err error) bool {
	if resp == nil {
		return false
	}
	return resp["code"] == "CREDENTIAL_ROTATION_REQUIRED"
}

func responseError(resp Response) error {
	if resp != nil {
		switch resp["code"] {
		case "ISSUER_NOT_TRUSTED":
			return packageReplacementError(
				"ISSUER_NOT_TRUSTED",
				"this task credential issuer is no longer trusted")
		case "CERT_REVOKED":
			return packageReplacementError(
				"CERT_REVOKED",
				"this task credential was revoked for security")
		}
	}
	return fmt.Errorf("%s: %s",
		sanitizeForTerminal(fmt.Sprint(resp["code"])),
		sanitizeForTerminal(fmt.Sprint(resp["message"])))
}

func packageReplacementError(code, reason string) error {
	return &fatalCredentialError{message: fmt.Sprintf(
		"%s: %s; stop reporting and ask the task owner to install a new task package for the correct operating system. NACT does not require the Agent to replace .nact; do so only when the owner has provided the package and explicitly requests it. After the owner completes the replacement, continue normal work without an extra status call. Credential rotate cannot recover this package",
		code,
		reason,
	)}
}

func shouldRotate(bundle Bundle) bool {
	notAfter, err := parseTime(bundle.CertNotAfter)
	if err != nil {
		return false
	}
	self := bundle.CertValidityDays / 4
	if self > 30 {
		self = 30
	}
	threshold := bundle.ServerRenewBeforeDays
	if self > threshold {
		threshold = self
	}
	return time.Until(notAfter) <= time.Duration(threshold)*24*time.Hour
}

func loadBundle(dir string) (Bundle, string, error) {
	mainPair, mainValid := readBundlePair(dir, "bundle.nact", "bundle.sig")
	backupPair, backupValid := readBundlePair(dir, "bundle.nact.bak", "bundle.sig.bak")
	trusted := Bundle{}
	if backupValid {
		trusted = backupPair.bundle
	} else if mainValid {
		trusted = mainPair.bundle
	} else {
		return Bundle{}, "", errors.New("bundle signature verification failed and no trusted bundle pair was found")
	}

	candidates := [][2]string{
		{"bundle.nact", "bundle.sig.next"},
		{"bundle.nact.next", "bundle.sig.next"},
		{"bundle.nact.next", "bundle.sig"},
		{"bundle.nact", "bundle.sig"},
		{"bundle.nact.bak", "bundle.sig.bak"},
	}
	for _, candidate := range candidates {
		pair, valid := readBundlePair(dir, candidate[0], candidate[1])
		if !valid {
			continue
		}
		if err := checkRotatedBundleContinuity(trusted, pair.bundle); err != nil {
			continue
		}
		if candidate[0] != "bundle.nact" || candidate[1] != "bundle.sig" {
			if err := promoteBundlePair(dir, pair.raw, pair.signature); err != nil {
				return Bundle{}, "", fmt.Errorf("recover bundle files: %w", err)
			}
		}
		return pair.bundle, pair.raw, nil
	}
	return Bundle{}, "", errors.New("no recoverable bundle pair preserved the trusted task and server identity")
}

type verifiedBundlePair struct {
	bundle    Bundle
	raw       string
	signature string
}

func readBundlePair(dir, bundleName, signatureName string) (verifiedBundlePair, bool) {
	rawBytes, rawErr := os.ReadFile(filepath.Join(dir, bundleName))
	signatureBytes, signatureErr := os.ReadFile(filepath.Join(dir, signatureName))
	if rawErr != nil || signatureErr != nil {
		return verifiedBundlePair{}, false
	}
	raw := string(rawBytes)
	signature := strings.TrimSpace(string(signatureBytes))
	if !verifyBundle(raw, signature) {
		return verifiedBundlePair{}, false
	}
	var bundle Bundle
	if err := json.Unmarshal(rawBytes, &bundle); err != nil {
		return verifiedBundlePair{}, false
	}
	return verifiedBundlePair{bundle: bundle, raw: raw, signature: signature}, true
}

func installBundle(dir, raw, sig string) error {
	if !verifyBundle(raw, sig) {
		return errors.New("refusing to install an invalid bundle")
	}
	nextBundle := filepath.Join(dir, "bundle.nact.next")
	nextSignature := filepath.Join(dir, "bundle.sig.next")
	if err := writeAtomicFile(nextBundle, []byte(raw), 0600); err != nil {
		return err
	}
	if err := writeAtomicFile(nextSignature, []byte(sig), 0600); err != nil {
		return err
	}
	mainRaw, rawErr := os.ReadFile(filepath.Join(dir, "bundle.nact"))
	mainSig, sigErr := os.ReadFile(filepath.Join(dir, "bundle.sig"))
	if rawErr == nil && sigErr == nil && verifyBundle(string(mainRaw), strings.TrimSpace(string(mainSig))) {
		if err := writeAtomicFile(filepath.Join(dir, "bundle.nact.bak"), mainRaw, 0600); err != nil {
			return err
		}
		if err := writeAtomicFile(filepath.Join(dir, "bundle.sig.bak"), mainSig, 0600); err != nil {
			return err
		}
	}
	if err := replaceFile(nextBundle, filepath.Join(dir, "bundle.nact")); err != nil {
		return err
	}
	if err := replaceFile(nextSignature, filepath.Join(dir, "bundle.sig")); err != nil {
		return err
	}
	if !verifyInstalledBundle(dir) {
		return errors.New("installed bundle pair did not pass verification")
	}
	return syncDirectory(dir)
}

func promoteBundlePair(dir, raw, sig string) error {
	if err := writeAtomicFile(filepath.Join(dir, "bundle.nact"), []byte(raw), 0600); err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(dir, "bundle.sig"), []byte(sig), 0600); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, "bundle.nact.next"))
	_ = os.Remove(filepath.Join(dir, "bundle.sig.next"))
	return syncDirectory(dir)
}

func verifyInstalledBundle(dir string) bool {
	raw, rawErr := os.ReadFile(filepath.Join(dir, "bundle.nact"))
	sig, sigErr := os.ReadFile(filepath.Join(dir, "bundle.sig"))
	return rawErr == nil && sigErr == nil && verifyBundle(string(raw), strings.TrimSpace(string(sig)))
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".nact-write-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	removeTemporary := true
	defer func() {
		_ = file.Close()
		if removeTemporary {
			_ = os.Remove(temporary)
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := replaceFile(temporary, path); err != nil {
		return err
	}
	removeTemporary = false
	return nil
}

func replaceFile(staged, target string) error {
	if err := os.Rename(staged, target); err == nil {
		return syncDirectory(filepath.Dir(target))
	}
	previous := target + ".replace-old"
	_ = os.Remove(previous)
	hadTarget := false
	if _, err := os.Stat(target); err == nil {
		if err := os.Rename(target, previous); err != nil {
			return err
		}
		hadTarget = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		if hadTarget {
			_ = os.Rename(previous, target)
		}
		return err
	}
	if hadTarget {
		_ = os.Remove(previous)
	}
	return syncDirectory(filepath.Dir(target))
}

func syncDirectory(directory string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func verifyBundle(raw, sig string) bool {
	parts := strings.SplitN(strings.TrimSpace(sig), ":", 3)
	if len(parts) != 3 {
		return false
	}
	var bundle Bundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return false
	}
	protocol, supported := bundleProtocolVersionFor(bundle.BundleVersion)
	if !supported || parts[0] != protocol.signaturePrefix {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	if bundle.SignatureAlgorithm != "Ed25519" || !validAPIBase(bundle.APIBaseURL) {
		return false
	}
	if bundle.ServerResponsePublicKey != "" {
		if _, err := serverResponseKey(bundle.ServerResponsePublicKey); err != nil {
			return false
		}
	}
	issuer, chain, err := certificateChain(bundle.CAChain)
	if err != nil || certificateFingerprint(issuer) != bundle.IssuerFingerprint {
		return false
	}
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return false
		}
	}
	client, _, err := certificateChain(bundle.ClientCert)
	if err != nil || certificateFingerprint(client) != bundle.ClientCertFingerprint {
		return false
	}
	if err := client.CheckSignatureFrom(issuer); err != nil {
		return false
	}
	if !validBundleCertificatePath(client, chain) {
		return false
	}

	if client.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}

	if notBefore, err := parseTime(bundle.CertNotBefore); err != nil ||
		client.NotBefore.Sub(notBefore).Abs() > 2*time.Second {
		return false
	}
	if notAfter, err := parseTime(bundle.CertNotAfter); err != nil ||
		client.NotAfter.Sub(notAfter).Abs() > 2*time.Second {
		return false
	}
	private, err := privateKey(bundle.ClientPrivateKey)
	if err != nil {
		return false
	}
	clientPublic, ok := client.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(private.Public().(ed25519.PublicKey), clientPublic) {
		return false
	}
	payload := []byte(protocol.signingDomain + "\n" + raw)
	return verifyIssuerSignature(issuer, parts[1], payload, signature)
}

func validBundleCertificatePath(client *x509.Certificate, chain []*x509.Certificate) bool {
	if len(chain) == 0 || client.IsCA {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	intermediates := x509.NewCertPool()
	at, until := client.NotBefore, client.NotAfter
	for i, certificate := range chain {
		if certificate.NotBefore.After(at) {
			at = certificate.NotBefore
		}
		if certificate.NotAfter.Before(until) {
			until = certificate.NotAfter
		}
		if i < len(chain)-1 {
			intermediates.AddCert(certificate)
		}
	}
	if !at.Before(until) {
		return false
	}
	paths, err := client.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return false
	}
	for _, path := range paths {
		if len(path) != len(chain)+1 {
			continue
		}
		matches := true
		for i := range chain {
			matches = matches && path[i+1].Equal(chain[i])
		}
		if matches {
			return true
		}
	}
	return false
}

func verifyIssuerSignature(certificate *x509.Certificate, algorithm string, payload, signature []byte) bool {
	switch publicKey := certificate.PublicKey.(type) {
	case ed25519.PublicKey:
		return algorithm == "Ed25519" && ed25519.Verify(publicKey, payload, signature)
	case *rsa.PublicKey:
		if algorithm != "SHA384withRSA" {
			return false
		}
		digest := sha512.Sum384(payload)
		return rsa.VerifyPKCS1v15(publicKey, crypto.SHA384, digest[:], signature) == nil
	case *ecdsa.PublicKey:
		var digest []byte
		switch algorithm {
		case "SHA256withECDSA":
			value := sha256.Sum256(payload)
			digest = value[:]
		case "SHA384withECDSA":
			value := sha512.Sum384(payload)
			digest = value[:]
		case "SHA512withECDSA":
			value := sha512.Sum512(payload)
			digest = value[:]
		default:
			return false
		}
		return ecdsa.VerifyASN1(publicKey, digest, signature)
	default:
		return false
	}
}

func certificateChain(raw string) (*x509.Certificate, []*x509.Certificate, error) {
	remaining := []byte(raw)
	certificates := make([]*x509.Certificate, 0, 2)
	for {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, nil, errors.New("certificate PEM is empty")
	}
	return certificates[0], certificates, nil
}

func certificateFingerprint(certificate *x509.Certificate) string {
	digest := sha256.Sum256(certificate.Raw)
	return fmt.Sprintf("sha256:%x", digest)
}

func validAPIBase(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		strings.TrimRight(parsed.EscapedPath(), "/") != "/api" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	hostname := strings.ToLower(parsed.Hostname())
	return parsed.Scheme == "http" &&
		(hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1")
}

func findNactDir() (string, error) {
	if env := os.Getenv("NACT_DIR"); env != "" {
		return env, nil
	}
	wd, _ := os.Getwd()
	for {
		candidate := filepath.Join(wd, ".nact")
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate, nil
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			return "", errors.New("could not find .nact directory")
		}
		wd = parent
	}
}

func privateKey(raw string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("invalid private key pem")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not Ed25519")
	}
	return priv, nil
}

func checkJSON(value any) ([]byte, error) {
	return json.Marshal(value)
}

func sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

func uuid() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func parseTime(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05", value)
}
