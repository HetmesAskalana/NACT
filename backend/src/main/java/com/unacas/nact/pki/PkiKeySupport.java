package com.unacas.nact.pki;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CertPathValidator;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

final class PkiKeySupport {
    static final String PROVIDER = "BC";
    private static final SecureRandom RANDOM = new SecureRandom();

    private PkiKeySupport() {}

    static void ensureProvider() {
        if (Security.getProvider(PROVIDER) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    static PrivateKey readPrivateKey(String pem, char[] password)
            throws IOException, GeneralSecurityException {
        ensureProvider();
        if (pem == null || pem.isBlank()) {
            throw new GeneralSecurityException("Private key PEM is empty.");
        }
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(PROVIDER);
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object object;
            while ((object = parser.readObject()) != null) {
                try {
                    if (object instanceof PKCS8EncryptedPrivateKeyInfo encrypted) {
                        requirePassword(password);
                        PrivateKeyInfo info = encrypted.decryptPrivateKeyInfo(
                                new JceOpenSSLPKCS8DecryptorProviderBuilder()
                                        .setProvider(PROVIDER)
                                        .build(password));
                        return converter.getPrivateKey(info);
                    }
                    if (object instanceof PrivateKeyInfo info) {
                        return converter.getPrivateKey(info);
                    }
                    if (object instanceof PEMEncryptedKeyPair encryptedPair) {
                        requirePassword(password);
                        PEMKeyPair pair = encryptedPair.decryptKeyPair(
                                new JcePEMDecryptorProviderBuilder().build(password));
                        return converter.getPrivateKey(pair.getPrivateKeyInfo());
                    }
                    if (object instanceof PEMKeyPair pair) {
                        return converter.getPrivateKey(pair.getPrivateKeyInfo());
                    }
                } catch (GeneralSecurityException e) {
                    throw e;
                } catch (Exception e) {
                    throw new GeneralSecurityException(
                            "Private key could not be decrypted; check the configured password and key format.",
                            e);
                }
            }
        }
        throw new GeneralSecurityException(
                "Unsupported private key PEM. Use PKCS#8 PRIVATE KEY or ENCRYPTED PRIVATE KEY.");
    }

    private static void requirePassword(char[] password) throws GeneralSecurityException {
        if (password == null || password.length == 0) {
            throw new GeneralSecurityException(
                    "The private key is encrypted but NACT_CUSTOM_ISSUER_KEY_PASSWORD is empty.");
        }
    }

    static X509Certificate parseCertificate(String pem)
            throws GeneralSecurityException {
        List<X509Certificate> certificates = parseCertificates(pem);
        if (certificates.isEmpty()) {
            throw new GeneralSecurityException("Certificate PEM is empty.");
        }
        return certificates.getFirst();
    }

    static List<X509Certificate> parseCertificates(String pem)
            throws GeneralSecurityException {
        if (pem == null || pem.isBlank()) {
            return List.of();
        }
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> parsed = factory.generateCertificates(
                    new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            List<X509Certificate> certificates = new ArrayList<>();
            for (Certificate certificate : parsed) {
                if (!(certificate instanceof X509Certificate x509)) {
                    throw new GeneralSecurityException("PEM contains a non-X.509 certificate.");
                }
                certificates.add(x509);
            }
            if (certificates.isEmpty()) {
                throw new GeneralSecurityException("No X.509 certificate was found in the PEM.");
            }
            return certificates;
        } catch (GeneralSecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new GeneralSecurityException("Invalid X.509 certificate PEM.", e);
        }
    }

    static String normalizeAndValidateIssuerChain(
            X509Certificate issuerCertificate, String configuredChain)
            throws GeneralSecurityException {
        List<X509Certificate> ordered = new ArrayList<>();
        ordered.add(issuerCertificate);
        Set<String> fingerprints = new LinkedHashSet<>();
        fingerprints.add(fingerprint(issuerCertificate));
        if (configuredChain != null && !configuredChain.isBlank()) {
            for (X509Certificate certificate : parseCertificates(configuredChain)) {
                if (fingerprints.add(fingerprint(certificate))) {
                    ordered.add(certificate);
                }
            }
        }
        for (int i = 0; i < ordered.size(); i++) {
            X509Certificate certificate = ordered.get(i);
            validateCaCertificate(certificate);
            certificate.checkValidity();
            int subordinateCas = 0;
            for (int j = 0; j < i; j++) {
                X509Certificate child = ordered.get(j);
                if (!child.getSubjectX500Principal().equals(child.getIssuerX500Principal())) {
                    subordinateCas++;
                }
            }
            if (subordinateCas > certificate.getBasicConstraints()) {
                throw new GeneralSecurityException("CA chain exceeds a path length constraint.");
            }
            if (certificate.hasUnsupportedCriticalExtension()) {
                throw new GeneralSecurityException("CA chain contains an unsupported critical extension.");
            }
        }
        for (int i = 0; i + 1 < ordered.size(); i++) {
            X509Certificate child = ordered.get(i);
            X509Certificate parent = ordered.get(i + 1);
            if (!child.getIssuerX500Principal().equals(parent.getSubjectX500Principal())) {
                throw new GeneralSecurityException(
                        "Custom CA chain is not ordered from issuing CA to root CA.");
            }
            try {
                child.verify(parent.getPublicKey());
            } catch (Exception e) {
                throw new GeneralSecurityException(
                        "Custom CA chain signature verification failed.", e);
            }
        }
        X509Certificate last = ordered.getLast();
        if (last.getSubjectX500Principal().equals(last.getIssuerX500Principal())) {
            try {
                last.verify(last.getPublicKey());
            } catch (Exception e) {
                throw new GeneralSecurityException(
                        "Custom CA root certificate is not self-signed correctly.", e);
            }
        }
        validateCertificatePath(ordered.getFirst(), ordered, new Date());
        List<String> pemCertificates = new ArrayList<>();
        for (X509Certificate certificate : ordered) {
            try {
                pemCertificates.add(pem("CERTIFICATE", certificate.getEncoded()));
            } catch (Exception e) {
                throw new GeneralSecurityException("Could not encode custom CA chain.", e);
            }
        }
        return String.join("\n", pemCertificates);
    }

    static void validateCertificatePath(
            X509Certificate target, List<X509Certificate> issuerChain, Date at)
            throws GeneralSecurityException {
        X509Certificate anchor = issuerChain.getLast();
        List<X509Certificate> path = new ArrayList<>();
        path.add(target);
        for (X509Certificate certificate : issuerChain) {
            if (!certificate.equals(target)) path.add(certificate);
        }
        boolean selfIssuedAnchor = anchor.getSubjectX500Principal().equals(anchor.getIssuerX500Principal());
        if (!selfIssuedAnchor) {
            if (anchor.getExtensionValue("2.5.29.30") != null) {
                throw new GeneralSecurityException("A name-constrained partial CA chain requires its parent chain.");
            }
            path.remove(anchor);
        }
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
        parameters.setRevocationEnabled(false);
        parameters.setDate(at);
        CertPathValidator.getInstance("PKIX").validate(
                CertificateFactory.getInstance("X.509").generateCertPath(path), parameters);
    }

    static KeyDetails validateIssuer(X509Certificate certificate, PrivateKey privateKey)
            throws GeneralSecurityException {
        validateCaCertificate(certificate);
        KeyDetails publicDetails = details(certificate.getPublicKey());
        KeyDetails privateDetails = details(privateKey);
        if (!publicDetails.algorithm().equals(privateDetails.algorithm())) {
            throw new GeneralSecurityException(
                    "Custom CA certificate and private key use different algorithms.");
        }
        validateStrength(publicDetails);
        assertPrivateKeyMatches(certificate.getPublicKey(), privateKey);
        return publicDetails;
    }

    static void validateCaCertificate(X509Certificate certificate)
            throws GeneralSecurityException {
        if (certificate.getBasicConstraints() < 0) {
            throw new GeneralSecurityException(
                    "Custom issuer certificate is not a CA certificate (basicConstraints CA=true is required).");
        }
        boolean[] keyUsage = certificate.getKeyUsage();
        if (keyUsage != null && (keyUsage.length <= 5 || !keyUsage[5])) {
            throw new GeneralSecurityException(
                    "Custom issuer certificate keyUsage does not allow certificate signing.");
        }
    }

    static void assertPrivateKeyMatches(PublicKey publicKey, PrivateKey privateKey)
            throws GeneralSecurityException {
        byte[] challenge = new byte[48];
        RANDOM.nextBytes(challenge);
        String algorithm = signatureAlgorithm(privateKey);
        Signature signer = Signature.getInstance(algorithm);
        signer.initSign(privateKey, RANDOM);
        signer.update(challenge);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(publicKey);
        verifier.update(challenge);
        if (!verifier.verify(signature)) {
            throw new GeneralSecurityException(
                    "Custom CA certificate does not match the configured private key.");
        }
    }

    static byte[] sign(PrivateKey privateKey, byte[] payload)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(signatureAlgorithm(privateKey));
        signer.initSign(privateKey, RANDOM);
        signer.update(payload);
        return signer.sign();
    }

    static boolean verify(PublicKey publicKey, String signatureAlgorithm, byte[] payload, byte[] signature)
            throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(signatureAlgorithm);
        verifier.initVerify(publicKey);
        verifier.update(payload);
        return verifier.verify(signature);
    }

    static String signatureAlgorithm(Key key) throws GeneralSecurityException {
        return details(key).signatureAlgorithm();
    }

    static KeyDetails details(Key key) throws GeneralSecurityException {
        String algorithm = key.getAlgorithm().toUpperCase(Locale.ROOT);
        if (key instanceof EdECKey edKey) {
            String name = edKey.getParams().getName();
            if ("Ed25519".equalsIgnoreCase(name)) {
                return new KeyDetails("Ed25519", 255, 128, "Ed25519");
            }
            throw unsupportedAlgorithm(name);
        }
        if ("ED25519".equals(algorithm) || "EDDSA".equals(algorithm)) {
            return new KeyDetails("Ed25519", 255, 128, "Ed25519");
        }
        if (key instanceof RSAKey rsaKey || "RSA".equals(algorithm)) {
            if (!(key instanceof RSAKey rsa)) {
                throw new GeneralSecurityException("Could not determine RSA key size.");
            }
            int bits = rsa.getModulus().bitLength();
            return new KeyDetails("RSA", bits, rsaSecurityBits(bits), "SHA384withRSA");
        }
        if (key instanceof ECKey ecKey || "EC".equals(algorithm) || "ECDSA".equals(algorithm)) {
            if (!(key instanceof ECKey ec)) {
                throw new GeneralSecurityException("Could not determine EC key size.");
            }
            int bits = ec.getParams().getCurve().getField().getFieldSize();
            String signature = bits <= 256
                    ? "SHA256withECDSA"
                    : bits <= 384 ? "SHA384withECDSA" : "SHA512withECDSA";
            return new KeyDetails("EC", bits, Math.min(bits / 2, 256), signature);
        }
        throw unsupportedAlgorithm(key.getAlgorithm());
    }

    private static GeneralSecurityException unsupportedAlgorithm(String algorithm) {
        return new GeneralSecurityException(
                "Unsupported private key algorithm " + algorithm
                        + ". Supported signing algorithms: Ed25519, RSA, and ECDSA using EC keys.");
    }

    private static void validateStrength(KeyDetails details)
            throws GeneralSecurityException {
        if ("RSA".equals(details.algorithm()) && details.sizeBits() < 2048) {
            throw new GeneralSecurityException("RSA custom CA keys must be at least 2048 bits.");
        }
        if ("EC".equals(details.algorithm()) && details.sizeBits() < 256) {
            throw new GeneralSecurityException("ECDSA custom CA keys must use an EC curve of at least 256 bits.");
        }
    }

    private static int rsaSecurityBits(int bits) {
        if (bits >= 15360) return 256;
        if (bits >= 7680) return 192;
        if (bits >= 3072) return 128;
        if (bits >= 2048) return 112;
        return 80;
    }

    static boolean isEncryptedPrivateKey(String pem) {
        return pem != null
                && (pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                        || pem.contains("Proc-Type: 4,ENCRYPTED"));
    }

    static String fingerprint(X509Certificate certificate)
            throws GeneralSecurityException {
        try {
            return "sha256:" + hex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new GeneralSecurityException("Could not fingerprint certificate.", e);
        }
    }

    static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(der)
                + "\n-----END " + type + "-----";
    }

    private static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder(bytes.length * 2);
        for (byte current : bytes) {
            value.append(String.format("%02x", current));
        }
        return value.toString();
    }

    record KeyDetails(
            String algorithm,
            int sizeBits,
            int estimatedSecurityBits,
            String signatureAlgorithm) {}
}
