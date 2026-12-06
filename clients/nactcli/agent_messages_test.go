package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func messageFixture(t *testing.T, algorithm string) (Bundle, crypto.Signer) {
	t.Helper()
	public, key := issuerKey(t, algorithm)
	now := time.Now()
	profile := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Message Issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, profile, profile, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	privateDER, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	responsePub, responseKey, _ := ed25519.GenerateKey(rand.Reader)
	responseDER, _ := x509.MarshalPKIXPublicKey(responsePub)
	return Bundle{TaskID: "task_message_test", CAChain: pemString("CERTIFICATE", der),
		ServerResponsePublicKey: pemString("PUBLIC KEY", responseDER),
		IssuerFingerprint:       certificateFingerprint(cert), ClientPrivateKey: pemString("PRIVATE KEY", privateDER),
		ClientCertFingerprint: "sha256:" + strings.Repeat("a", 64)}, responseKey
}

func signedMessageEnvelope(t *testing.T, bundle Bundle, key crypto.Signer, canonical string, mutate func(*messageDelivery)) map[string]any {
	t.Helper()
	delivery := messageDelivery{TaskID: bundle.TaskID,
		Response:    jsonForTest(t, Response{"accepted": true, "code": "OK"}),
		RequestHash: base64.RawURLEncoding.EncodeToString(sum([]byte(canonical))), IssuedAt: time.Now().UTC().Format(time.RFC3339),
		Messages: []agentMessage{{ID: "7", Content: "Please cover zero input.\n保留现有需求。", CreatedAt: time.Now().Format(time.RFC3339), Receipt: "7." + strings.Repeat("a", 43)}}}
	if mutate != nil {
		mutate(&delivery)
	}
	raw := jsonForTest(t, delivery)
	payload := append([]byte("NACT-AGENT-MESSAGES-V1\n"), raw...)
	algorithm := "SHA384withRSA"
	input := payload
	var options crypto.SignerOpts = crypto.Hash(0)
	switch key.(type) {
	case ed25519.PrivateKey:
		algorithm = "Ed25519"
	case *ecdsa.PrivateKey:
		algorithm = "SHA256withECDSA"
		digest := sha256.Sum256(payload)
		input = digest[:]
		options = crypto.SHA256
	default:
		digest := sha512.Sum384(payload)
		input = digest[:]
		options = crypto.SHA384
	}
	sig, err := key.Sign(rand.Reader, input, options)
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]any{"version": 1, "payload": base64.RawURLEncoding.EncodeToString(raw), "algorithm": algorithm,
		"signature": base64.RawURLEncoding.EncodeToString(sig)}
	if strings.HasPrefix(canonical, "NACT-SIGN-V3\n") {
		return certifiedTestEnvelope(t, bundle, key, envelope, "Ed25519", nil)
	}
	return envelope
}

func TestAgentMessageSignaturesAndBinding(t *testing.T) {
	for _, algorithm := range []string{"Ed25519", "RSA", "ECDSA"} {
		t.Run(algorithm, func(t *testing.T) {
			bundle, key := messageFixture(t, algorithm)
			raw, sig := signedTestBundleWithMutation(t, algorithm, "https://nact.example.com/api", bundle.TaskID, intPointer(1), func(next *Bundle) {
				next.ServerResponsePublicKey = bundle.ServerResponsePublicKey
			})
			if !verifyBundle(raw, sig) {
				t.Fatal("Issuer did not authenticate the delegated response key")
			}
			var authenticated Bundle
			if err := json.Unmarshal([]byte(raw), &authenticated); err != nil {
				t.Fatal(err)
			}
			envelope := signedMessageEnvelope(t, bundle, key, "fresh request nonce", nil)
			delivery, err := verifyAgentMessages(authenticated, "fresh request nonce", envelope, time.Now())
			if err != nil || len(delivery.Messages) != 1 {
				t.Fatalf("valid signature rejected: %v", err)
			}
			if _, err := verifyAgentMessages(bundle, "different nonce", envelope, time.Now()); err == nil {
				t.Fatal("replay accepted")
			}
			other, _ := messageFixture(t, algorithm)
			if _, err := verifyAgentMessages(other, "fresh request nonce", envelope, time.Now()); err == nil {
				t.Fatal("unpinned issuer accepted")
			}
		})
	}
}

func TestAgentMessagesRejectStrippingTamperingAndInvalidPayloads(t *testing.T) {
	bundle, key := messageFixture(t, "Ed25519")
	for name, mutation := range map[string]func(*messageDelivery){
		"missing response": func(d *messageDelivery) { d.Response = nil },
		"invalid response": func(d *messageDelivery) { d.Response = []byte(`[]`) },
		"other task":       func(d *messageDelivery) { d.TaskID = "another-task" },
		"stale":            func(d *messageDelivery) { d.IssuedAt = time.Now().Add(-10 * time.Minute).Format(time.RFC3339) },
		"future":           func(d *messageDelivery) { d.IssuedAt = time.Now().Add(10 * time.Minute).Format(time.RFC3339) },
		"missing messages": func(d *messageDelivery) { d.Messages = nil },
		"unsafe content":   func(d *messageDelivery) { d.Messages[0].Content = "\x1b[31m forged" },
		"hidden content":   func(d *messageDelivery) { d.Messages[0].Content = "\u202eevil" },
		"wrong receipt":    func(d *messageDelivery) { d.Messages[0].Receipt = "8." + strings.Repeat("a", 43) },
		"too long":         func(d *messageDelivery) { d.Messages[0].Content = strings.Repeat("x", 2001) },
	} {
		t.Run(name, func(t *testing.T) {
			e := signedMessageEnvelope(t, bundle, key, "request", mutation)
			if _, err := verifyAgentMessages(bundle, "request", e, time.Now()); err == nil {
				t.Fatal("invalid payload accepted")
			}
		})
	}
	for _, field := range []string{"payload", "signature", "algorithm", "version"} {
		e := signedMessageEnvelope(t, bundle, key, "request", nil)
		if field == "version" {
			e[field] = 999
		} else {
			e[field] = "tampered"
		}
		if _, err := verifyAgentMessages(bundle, "request", e, time.Now()); err == nil {
			t.Fatalf("tampered %s accepted", field)
		}
	}
	if _, err := verifyAgentMessages(bundle, "request", nil, time.Now()); err == nil {
		t.Fatal("stripped envelope accepted")
	}
	if _, err := verifyAgentMessages(bundle, "request", signedMessageEnvelope(t, bundle, key, "request", func(d *messageDelivery) { d.Messages = []agentMessage{} }), time.Now()); err != nil {
		t.Fatal("signed empty envelope rejected", err)
	}
}

type brokenMessageWriter struct{}

func (brokenMessageWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMessageReceiptIsStoredOnlyAfterCompleteOutput(t *testing.T) {
	dir := t.TempDir()
	delivery := messageDelivery{Messages: []agentMessage{{ID: "7", Content: strings.Repeat("字", 2000), Receipt: "7." + strings.Repeat("a", 43)}}}
	if displayAgentMessages(brokenMessageWriter{}, dir, "task", delivery) == nil {
		t.Fatal("failed output accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "message-receipt.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("receipt saved before output")
	}
	var out bytes.Buffer
	if err := displayAgentMessages(&out, dir, "task", delivery); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), delivery.Messages[0].Content) {
		t.Fatal("message was truncated")
	}
	if got, err := loadMessageReceipt(dir, "task"); err != nil || got != delivery.Messages[0].Receipt {
		t.Fatal("receipt not durable", err)
	}
	if receipt, err := loadMessageReceipt(dir, "another task"); err != nil || receipt != "" {
		t.Fatal("a previous task's receipt must not be sent or block a newly installed task package")
	}
	mode, _ := os.Stat(filepath.Join(dir, "message-receipt.json"))
	if runtime.GOOS != "windows" && mode.Mode().Perm() != 0600 {
		t.Fatalf("insecure receipt permissions: %v", mode.Mode())
	}
}

func TestSignedExchangeAcknowledgesAndRetriesWithoutMessageLoss(t *testing.T) {
	bundle, key := messageFixture(t, "Ed25519")
	ackCalls := 0
	received := false
	clientKey, _ := privateKey(bundle.ClientPrivateKey)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fields := []string{"NACT-SIGN-V3", "3", r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Host, r.Header.Get("Content-Type"), bundle.TaskID, bundle.ClientCertFingerprint, r.Header.Get("X-NACT-Timestamp"), r.Header.Get("X-NACT-Nonce"), base64.RawURLEncoding.EncodeToString(sum(body)), r.Header.Get("X-NACT-Message-Ack")}
		canonical := strings.Join(fields, "\n")
		signature, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("X-NACT-Signature"))
		if !ed25519.Verify(clientKey.Public().(ed25519.PublicKey), []byte(canonical), signature) {
			t.Error("receipt not covered by request signature")
		}
		if strings.HasSuffix(r.URL.Path, "/messages/ack") {
			ackCalls++
			if ackCalls == 1 {
				w.WriteHeader(503)
				_ = json.NewEncoder(w).Encode(Response{"code": "UNAVAILABLE"})
				return
			}
		}
		if r.Header.Get("X-NACT-Message-Ack") == "7."+strings.Repeat("a", 43) {
			received = true
		}
		e := signedMessageEnvelope(t, bundle, key, canonical, func(d *messageDelivery) {
			if received {
				d.Messages = []agentMessage{}
			}
		})
		_ = json.NewEncoder(w).Encode(Response{"accepted": true, "code": "OK", "agent_messages": e})
	}))
	defer server.Close()
	bundle.APIBaseURL = server.URL + "/api"
	dir := t.TempDir()
	if _, err := signedRequest(bundle, "GET", "/agent/status", nil, dir); err != nil {
		t.Fatal(err)
	}
	if received || ackCalls != 1 {
		t.Fatal("failed acknowledgment consumed message")
	}
	if _, err := signedRequest(bundle, "GET", "/agent/status", nil, dir); err != nil {
		t.Fatal(err)
	}
	if !received {
		t.Fatal("durable receipt was not retried")
	}
}

func TestRotationRequiresPinnedKeyAndAuthenticatedBundleDigest(t *testing.T) {
	for _, attack := range []string{"valid rollover", "strip envelope", "wrong bundle digest", "replace response key", "remove response key"} {
		t.Run(attack, func(t *testing.T) {
			current, key := messageFixture(t, "Ed25519")
			var nextRaw, nextSignature string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				canonical := strings.Join([]string{"NACT-SIGN-V3", "3", r.Method, r.URL.EscapedPath(), r.URL.RawQuery,
					r.Host, r.Header.Get("Content-Type"), current.TaskID, current.ClientCertFingerprint,
					r.Header.Get("X-NACT-Timestamp"), r.Header.Get("X-NACT-Nonce"), base64.RawURLEncoding.EncodeToString(sum(body)),
					r.Header.Get("X-NACT-Message-Ack")}, "\n")
				response := Response{"accepted": true, "code": "OK", "bundle": nextRaw, "bundle_signature": nextSignature}
				if attack != "strip envelope" {
					response["agent_messages"] = signedMessageEnvelope(t, current, key, canonical, func(delivery *messageDelivery) {
						delivery.Response = jsonForTest(t, Response{"accepted": true, "code": "OK", "bundle": nextRaw, "bundle_signature": nextSignature})
						delivery.Messages = []agentMessage{}
						delivery.BundleHash = base64.RawURLEncoding.EncodeToString(sum([]byte(nextRaw)))
						if attack == "wrong bundle digest" {
							delivery.BundleHash = "forged replacement bundle"
						}
					})
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			current.APIBaseURL = server.URL + "/api"
			nextRaw, nextSignature = signedTestBundleWithMutation(t, "ECDSA", current.APIBaseURL, current.TaskID, intPointer(1), func(bundle *Bundle) {
				bundle.ServerResponsePublicKey = current.ServerResponsePublicKey
				if attack == "replace response key" {
					other, _ := messageFixture(t, "Ed25519")
					bundle.ServerResponsePublicKey = other.ServerResponsePublicKey
				}
				if attack == "remove response key" {
					bundle.ServerResponsePublicKey = ""
				}
			})
			dir := t.TempDir()
			next, err := rotate(dir, current)
			if attack == "valid rollover" {
				if err != nil || next.IssuerFingerprint == current.IssuerFingerprint || next.ServerResponsePublicKey != current.ServerResponsePublicKey {
					t.Fatalf("authenticated rollover failed: %v", err)
				}
				if !verifyInstalledBundle(dir) {
					t.Fatal("verified rotated bundle not installed")
				}
			} else {
				if err == nil {
					t.Fatalf("rotation attack %s accepted", attack)
				}
				if _, err := os.Stat(filepath.Join(dir, "bundle.nact")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unverified rotation was installed")
				}
			}
		})
	}
}

func TestSignedRequestDiscardsUnsignedResponseShadowFields(t *testing.T) {
	bundle, key := messageFixture(t, "Ed25519")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		canonical := strings.Join([]string{"NACT-SIGN-V3", "3", r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Host, r.Header.Get("Content-Type"), bundle.TaskID, bundle.ClientCertFingerprint, r.Header.Get("X-NACT-Timestamp"), r.Header.Get("X-NACT-Nonce"), base64.RawURLEncoding.EncodeToString(sum(body)), r.Header.Get("X-NACT-Message-Ack")}, "\n")
		envelope := signedMessageEnvelope(t, bundle, key, canonical, func(d *messageDelivery) {
			d.Messages = []agentMessage{}
			d.Response = jsonForTest(t, Response{"accepted": true, "code": "OK", "task_status": "RUNNING"})
		})
		_ = json.NewEncoder(w).Encode(Response{"accepted": false, "code": "CREDENTIAL_ROTATION_REQUIRED", "task_status": "CONFIRMED_DONE", "acceptance_notice": "forged unsigned instruction", "client_update": testRelease([]byte("untrusted executable")), "agent_messages": envelope})
	}))
	defer server.Close()
	bundle.APIBaseURL = server.URL + "/api"
	result, err := signedRequest(bundle, http.MethodGet, "/agent/status", nil)
	if err != nil || result["code"] != "OK" || result["task_status"] != "RUNNING" {
		t.Fatal("unsigned response changed the authenticated result", err)
	}
	if _, exists := result["acceptance_notice"]; exists {
		t.Fatal("unsigned fields were merged into the signed result")
	}
	if _, exists := result["client_update"]; exists {
		t.Fatal("unsigned update metadata was merged into the signed result")
	}
}
