package com.unacas.nact.pki;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.List;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PkiIssuerNameTest {
    @ParameterizedTest
    @ValueSource(strings = {
            "CN=Integration Issuing CA,OU=Certificates,O=NACT Test,C=CN",
            "CN=NACT Self Managed Issuing CA"
    })
    void preservesIssuerNameWhenSigningTaskCertificate(String distinguishedName) throws Exception {
        PkiKeySupport.ensureProvider();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair issuerKey = generator.generateKeyPair();
        KeyPair taskKey = generator.generateKeyPair();
        X500Principal issuer = new X500Principal(distinguishedName);
        LocalDateTime now = LocalDateTime.now();
        ZoneId zone = ZoneId.systemDefault();

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer, BigInteger.ONE,
                Date.from(now.minusDays(1).atZone(zone).toInstant()),
                Date.from(now.plusDays(1).atZone(zone).toInstant()),
                issuer, issuerKey.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        X509Certificate ca = new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("Ed25519").build(issuerKey.getPrivate())));

        X509Certificate task = PkiService.certificate(
                PkiService.subjectName(ca), "CN=NACT Task 42,UID=42",
                taskKey.getPublic(), ca.getPublicKey(), issuerKey.getPrivate(),
                now.minusHours(1), now.plusHours(1), false, null, BigInteger.TWO);

        assertArrayEquals(ca.getSubjectX500Principal().getEncoded(), task.getIssuerX500Principal().getEncoded());
        PkiKeySupport.validateCertificatePath(task, List.of(ca), Date.from(now.atZone(zone).toInstant()));
    }
}
