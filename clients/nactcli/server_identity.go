package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"
)

type serverIdentityEnvelope struct {
	Version     int    `json:"version"`
	Payload     string `json:"payload"`
	Certificate string `json:"server_certificate"`
	Chain       string `json:"server_chain"`
	Identity    struct {
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	} `json:"identity"`
}

func verifyCertifiedAgentMessages(bundle Bundle, canonical string, value any, now time.Time) (messageDelivery, error) {
	fail := func() (messageDelivery, error) {
		return messageDelivery{}, &fatalCredentialError{message: "server interaction certificate verification failed; stop reporting and ask the task owner to verify the server and task package"}
	}
	raw, err := json.Marshal(value)
	var envelope serverIdentityEnvelope
	if err != nil || json.Unmarshal(raw, &envelope) != nil || envelope.Version != 2 ||
		len(envelope.Certificate) > 65535 || len(envelope.Chain) > 131072 {
		return fail()
	}
	proof, err := base64.RawURLEncoding.DecodeString(envelope.Identity.Payload)
	if err != nil || len(proof) > 8192 {
		return fail()
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Identity.Signature)
	anchor, keyErr := serverResponseKey(bundle.ServerResponsePublicKey)
	if err != nil || keyErr != nil || !ed25519.Verify(anchor, append([]byte("NACT-SERVER-IDENTITY-V1\n"), proof...), signature) {
		return fail()
	}
	var identity struct {
		Version         int    `json:"version"`
		API             string `json:"api_base"`
		CertificateHash string `json:"certificate_sha256"`
		ChainHash       string `json:"chain_sha256"`
		PayloadHash     string `json:"payload_sha256"`
	}
	if json.Unmarshal(proof, &identity) != nil || identity.Version != 1 || identity.API != bundle.APIBaseURL || !validAPIBase(identity.API) {
		return fail()
	}
	certificates, err := strictServerCertificates(envelope.Certificate)
	if err != nil || len(certificates) != 1 {
		return fail()
	}
	certificate := certificates[0]
	chain, err := strictServerCertificates(envelope.Chain)
	if err != nil {
		return fail()
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil || len(payload) > maxResponseBytes ||
		identity.CertificateHash != base64.RawURLEncoding.EncodeToString(sum(certificate.Raw)) ||
		identity.ChainHash != base64.RawURLEncoding.EncodeToString(sum([]byte(envelope.Chain))) ||
		identity.PayloadHash != base64.RawURLEncoding.EncodeToString(sum(payload)) {
		return fail()
	}
	key, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || !certificate.BasicConstraintsValid || certificate.IsCA || certificate.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(certificate.ExtKeyUsage) != 0 || len(certificate.UnknownExtKeyUsage) != 0 ||
		certificate.Subject.CommonName != "NACT Server Interaction" ||
		len(certificate.Subject.OrganizationalUnit) != 1 || certificate.Subject.OrganizationalUnit[0] != "NACT Application Response" ||
		len(certificate.URIs) != 1 || certificate.URIs[0].String() != bundle.APIBaseURL ||
		len(certificate.DNSNames) != 0 || len(certificate.IPAddresses) != 0 || len(certificate.EmailAddresses) != 0 ||
		!validServerPath(certificate, chain, now) {
		return fail()
	}
	return verifyMessageEnvelope(bundle, canonical, value, now, 2, key)
}

func strictServerCertificates(value string) ([]*x509.Certificate, error) {
	rest := []byte(value)
	var result []*x509.Certificate
	for len(bytes.TrimSpace(rest)) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(result) >= 8 {
			return nil, errors.New("invalid server certificate chain")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		for _, prior := range result {
			if certificate.Equal(prior) {
				return nil, errors.New("duplicate server chain certificate")
			}
		}
		result = append(result, certificate)
		rest = remaining
	}
	if len(result) == 0 {
		return nil, errors.New("empty server certificate chain")
	}
	return result, nil
}

func validServerPath(leaf *x509.Certificate, chain []*x509.Certificate, now time.Time) bool {
	if len(chain) == 0 || leaf.CheckSignatureFrom(chain[0]) != nil {
		return false
	}
	intermediates := x509.NewCertPool()
	roots := x509.NewCertPool()
	for i, ca := range chain {
		if !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
			return false
		}
		switch key := ca.PublicKey.(type) {
		case ed25519.PublicKey:
			if len(key) != ed25519.PublicKeySize {
				return false
			}
		case *rsa.PublicKey:
			if key.N.BitLen() < 2048 {
				return false
			}
		case *ecdsa.PublicKey:
			if key.Curve.Params().BitSize < 256 {
				return false
			}
		default:
			return false
		}
		if i+1 < len(chain) {
			if ca.CheckSignatureFrom(chain[i+1]) != nil {
				return false
			}
			intermediates.AddCert(ca)
		} else {
			if bytes.Equal(ca.RawIssuer, ca.RawSubject) {
				if ca.CheckSignatureFrom(ca) != nil {
					return false
				}
			} else {
				for _, extension := range ca.Extensions {
					if extension.Id.String() == "2.5.29.30" {
						return false
					}
				}
			}
			roots.AddCert(ca)
		}
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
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
