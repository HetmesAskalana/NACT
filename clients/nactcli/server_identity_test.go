package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func certifiedTestEnvelope(t *testing.T, bundle Bundle, anchor crypto.Signer, original map[string]any, algorithm string, change func(*x509.Certificate)) map[string]any {
	t.Helper()
	pub, caKey := issuerKey(t, algorithm)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(123), Subject: pkix.Name{CommonName: "Rotated server CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	leafPub, leafKey, _ := ed25519.GenerateKey(rand.Reader)
	api, _ := url.Parse(bundle.APIBaseURL)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(456), Subject: pkix.Name{CommonName: "NACT Server Interaction", OrganizationalUnit: []string{"NACT Application Response"}},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{api}}
	if change != nil {
		change(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]any{}
	for k, v := range original {
		envelope[k] = v
	}
	payload, _ := base64.RawURLEncoding.DecodeString(envelope["payload"].(string))
	cert, chain := pemString("CERTIFICATE", der), pemString("CERTIFICATE", caDER)
	proof := jsonForTest(t, map[string]any{"version": 1, "api_base": bundle.APIBaseURL,
		"certificate_sha256": base64.RawURLEncoding.EncodeToString(sum(der)),
		"chain_sha256":       base64.RawURLEncoding.EncodeToString(sum([]byte(chain))),
		"payload_sha256":     base64.RawURLEncoding.EncodeToString(sum(payload))})
	sig, err := anchor.Sign(rand.Reader, append([]byte("NACT-SERVER-IDENTITY-V1\n"), proof...), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	envelope["version"] = 2
	envelope["algorithm"] = "Ed25519"
	envelope["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(leafKey, append([]byte("NACT-AGENT-MESSAGES-V1\n"), payload...)))
	envelope["server_certificate"] = cert
	envelope["server_chain"] = chain
	envelope["identity"] = map[string]any{"payload": base64.RawURLEncoding.EncodeToString(proof), "signature": base64.RawURLEncoding.EncodeToString(sig)}
	return envelope
}

func TestServerCertificatesAcrossRepeatedCAAndLeafRotation(t *testing.T) {
	bundle, anchor := messageFixture(t, "Ed25519")
	bundle.APIBaseURL = "https://nact.example.com/api"
	for _, algorithm := range []string{"Ed25519", "RSA", "ECDSA"} {
		envelope := certifiedTestEnvelope(t, bundle, anchor, signedMessageEnvelope(t, bundle, anchor, "request", nil), algorithm, nil)
		if _, err := verifyCertifiedAgentMessages(bundle, "request", envelope, time.Now()); err != nil {
			t.Fatalf("%s rollover rejected: %v", algorithm, err)
		}
		if _, err := verifyCertifiedAgentMessages(bundle, "another nonce", envelope, time.Now()); err == nil {
			t.Fatal("cross-request response accepted")
		}
	}
}

func TestServerCertificatesRejectInvalidRolesTimesAndPaths(t *testing.T) {
	bundle, anchor := messageFixture(t, "Ed25519")
	bundle.APIBaseURL = "https://nact.example.com/api"
	for name, change := range map[string]func(*x509.Certificate){
		"expired": func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-2 * time.Hour)
			c.NotAfter = time.Now().Add(-time.Hour)
		},
		"future":             func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
		"wrong API":          func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("https://attacker.example/api") },
		"task credential":    func(c *x509.Certificate) { c.Subject.CommonName = "NACT Task 10"; c.Subject.OrganizationalUnit = nil },
		"CA instead of leaf": func(c *x509.Certificate) { c.IsCA = true; c.KeyUsage |= x509.KeyUsageCertSign },
		"TLS purpose":        func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"wrong key usage":    func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
	} {
		t.Run(name, func(t *testing.T) {
			envelope := certifiedTestEnvelope(t, bundle, anchor, signedMessageEnvelope(t, bundle, anchor, "request", nil), "Ed25519", change)
			if _, err := verifyCertifiedAgentMessages(bundle, "request", envelope, time.Now()); err == nil {
				t.Fatal("invalid server certificate accepted")
			}
		})
	}
}

func TestServerIdentityProofCannotBeStrippedOrTransplanted(t *testing.T) {
	bundle, anchor := messageFixture(t, "Ed25519")
	bundle.APIBaseURL = "https://nact.example.com/api"
	makeEnvelope := func() map[string]any {
		return certifiedTestEnvelope(t, bundle, anchor, signedMessageEnvelope(t, bundle, anchor, "request", nil), "Ed25519", nil)
	}
	for _, field := range []string{"identity", "server_certificate", "server_chain", "signature", "payload", "version"} {
		envelope := makeEnvelope()
		delete(envelope, field)
		if _, err := verifyCertifiedAgentMessages(bundle, "request", envelope, time.Now()); err == nil {
			t.Fatalf("stripped %s accepted", field)
		}
	}
	first, second := makeEnvelope(), makeEnvelope()
	first["identity"] = second["identity"]
	if _, err := verifyCertifiedAgentMessages(bundle, "request", first, time.Now()); err == nil {
		t.Fatal("another leaf's continuity proof accepted")
	}
	first = makeEnvelope()
	first["server_chain"] = first["server_chain"].(string) + " garbage"
	if _, err := verifyCertifiedAgentMessages(bundle, "request", first, time.Now()); err == nil {
		t.Fatal("changed chain accepted")
	}
	if _, err := verifyCertifiedAgentMessages(bundle, "request", signedMessageEnvelope(t, bundle, anchor, "request", nil), time.Now()); err == nil {
		t.Fatal("legacy downgrade accepted")
	}
	other, _ := messageFixture(t, "Ed25519")
	other.APIBaseURL = bundle.APIBaseURL
	if _, err := verifyCertifiedAgentMessages(other, "request", makeEnvelope(), time.Now()); err == nil {
		t.Fatal("different trust anchor accepted")
	}
	first = makeEnvelope()
	payload, _ := base64.RawURLEncoding.DecodeString(first["payload"].(string))
	var d messageDelivery
	_ = json.Unmarshal(payload, &d)
	d.Response = jsonForTest(t, Response{"accepted": true, "code": "FORGED"})
	first["payload"] = base64.RawURLEncoding.EncodeToString(jsonForTest(t, d))
	if _, err := verifyCertifiedAgentMessages(bundle, "request", first, time.Now()); err == nil {
		t.Fatal("changed result accepted")
	}
	if !strings.Contains(bundle.ServerResponsePublicKey, "PUBLIC KEY") {
		t.Fatal("fixture anchor missing")
	}
}
