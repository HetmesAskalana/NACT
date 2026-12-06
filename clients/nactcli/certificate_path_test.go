package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

func TestBundleCertificatePathConstraintsAndExpiredRecovery(t *testing.T) {
	for _, name := range []string{"valid", "path-length", "unknown-critical", "name-constraint", "expired", "partial", "no-valid-overlap"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			start, end := now.Add(-time.Hour), now.Add(time.Hour)
			if name == "expired" {
				start, end = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
			}
			certificates := make([]*x509.Certificate, 4)
			keys := make([]ed25519.PrivateKey, 4)
			for i := range certificates {
				public, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys[i] = private
				template := &x509.Certificate{
					SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name + string(rune('A'+i))},
					NotBefore: start, NotAfter: end, BasicConstraintsValid: true,
					IsCA: i < 3, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 2 - i, MaxPathLenZero: i == 2,
				}
				if i == 1 && name == "path-length" {
					template.MaxPathLen = 0
					template.MaxPathLenZero = true
				}
				if i == 1 && name == "name-constraint" {
					template.PermittedDNSDomainsCritical = true
					template.PermittedDNSDomains = []string{"allowed.invalid"}
				}
				if i == 2 && name == "unknown-critical" {
					template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}
				}
				if i == 3 {
					template.KeyUsage = x509.KeyUsageDigitalSignature
					template.DNSNames = []string{"outside.invalid"}
					if name == "no-valid-overlap" {
						template.NotBefore = end.Add(time.Hour)
						template.NotAfter = end.Add(2 * time.Hour)
					}
				}
				parent, signer := template, private
				if i > 0 {
					parent, signer = certificates[i-1], keys[i-1]
				}
				der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
				if err != nil {
					t.Fatal(err)
				}
				certificates[i], err = x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
			}
			chain := []*x509.Certificate{certificates[2], certificates[1], certificates[0]}
			if name == "partial" {
				chain = chain[:1]
			}
			client := certificates[3]
			private, err := x509.MarshalPKCS8PrivateKey(keys[3])
			if err != nil {
				t.Fatal(err)
			}
			bundle := Bundle{TaskID: "task_path_test", APIBaseURL: "https://example.invalid/api", BundleVersion: 1,
				ClientCert: pemString("CERTIFICATE", client.Raw), ClientPrivateKey: pemString("PRIVATE KEY", private),
				ClientCertFingerprint: certificateFingerprint(client), IssuerFingerprint: certificateFingerprint(chain[0]),
				CertNotBefore: client.NotBefore.Format(time.RFC3339), CertNotAfter: client.NotAfter.Format(time.RFC3339),
				SignatureAlgorithm: "Ed25519"}
			for _, certificate := range chain {
				bundle.CAChain += pemString("CERTIFICATE", certificate.Raw)
			}
			raw, err := json.Marshal(bundle)
			if err != nil {
				t.Fatal(err)
			}
			algorithm, signature := signTestBundle(t, keys[2], raw)
			envelope := bundleProtocolVersions[0].signaturePrefix + ":" + algorithm + ":" + base64.RawURLEncoding.EncodeToString(signature)
			want := name == "valid" || name == "expired" || name == "partial"
			if got := verifyBundle(string(raw), envelope); got != want {
				t.Fatalf("verifyBundle = %v, want %v", got, want)
			}
		})
	}
}
