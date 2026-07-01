package fr.crypto.xadessigner;

import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMDecryptorProvider;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.Files;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Loads X.509 certificates and PKCS#8 private keys from PEM files,
 * using Bouncy Castle's PEMParser for full format coverage
 * (PKCS#1 "RSA PRIVATE KEY", PKCS#8 "PRIVATE KEY", and encrypted variants).
 */
public final class PemLoader {

    private static final Logger log = LoggerFactory.getLogger(PemLoader.class);

    private PemLoader() {}

    // ── Certificates ─────────────────────────────────────────────────────────

    public static List<X509Certificate> loadCertificates(File file) throws Exception {
        List<X509Certificate> result = new ArrayList<>();
        CertificateFactory    cf     = CertificateFactory.getInstance("X.509", "BC");
        String content = new String(Files.readAllBytes(file.toPath()));

        if (content.contains("-----BEGIN CERTIFICATE-----")) {
            String[] blocks = content.split("(?=-----BEGIN CERTIFICATE-----)");
            for (String block : blocks) {
                block = block.trim();
                if (block.isEmpty()) continue;
                String b64 = block
                    .replaceAll("-----BEGIN CERTIFICATE-----", "")
                    .replaceAll("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s", "");
                byte[] der = Base64.getDecoder().decode(b64);
                X509Certificate cert = (X509Certificate)
                    cf.generateCertificate(new ByteArrayInputStream(der));
                result.add(cert);
            }
        } else {
            byte[] raw = Files.readAllBytes(file.toPath());
            result.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(raw)));
        }
        log.info("Loaded {} certificate(s) from {}", result.size(), file.getName());
        return result;
    }

    public static X509Certificate loadSingleCertificate(File file) throws Exception {
        List<X509Certificate> certs = loadCertificates(file);
        if (certs.isEmpty()) {
            throw new IllegalArgumentException("No certificate found in " + file);
        }
        return certs.get(0);
    }

    // ── Private keys ─────────────────────────────────────────────────────────

    /**
     * Loads a private key from a PEM file. Supports:
     *   - PKCS#8 unencrypted ("BEGIN PRIVATE KEY")
     *   - PKCS#8 encrypted   ("BEGIN ENCRYPTED PRIVATE KEY") — requires password
     *   - PKCS#1 RSA         ("BEGIN RSA PRIVATE KEY"), optionally legacy-encrypted
     */
    public static PrivateKey loadPrivateKey(File file, String password) throws Exception {
        try (PEMParser parser = new PEMParser(new FileReader(file))) {
            Object obj = parser.readObject();

            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");

            if (obj instanceof PrivateKeyInfo) {
                // PKCS#8 unencrypted
                return converter.getPrivateKey((PrivateKeyInfo) obj);

            } else if (obj instanceof PKCS8EncryptedPrivateKeyInfo) {
                // PKCS#8 encrypted (modern format)
                if (password == null) {
                    throw new IllegalArgumentException(
                        "Private key is encrypted but no --key-password was supplied.");
                }
                PKCS8EncryptedPrivateKeyInfo encrypted = (PKCS8EncryptedPrivateKeyInfo) obj;
                var decryptorProvider = new JcePKCSPBEInputDecryptorProviderBuilder()
                    .setProvider("BC")
                    .build(password.toCharArray());
                PrivateKeyInfo info = encrypted.decryptPrivateKeyInfo(decryptorProvider);
                return converter.getPrivateKey(info);

            } else if (obj instanceof PEMKeyPair) {
                // PKCS#1 unencrypted ("RSA PRIVATE KEY")
                return converter.getKeyPair((PEMKeyPair) obj).getPrivate();

            } else if (obj instanceof PEMEncryptedKeyPair) {
                // PKCS#1 legacy-encrypted ("RSA PRIVATE KEY" + DEK-Info header)
                if (password == null) {
                    throw new IllegalArgumentException(
                        "Private key is encrypted but no --key-password was supplied.");
                }
                PEMDecryptorProvider decryptorProvider =
                    new JcePEMDecryptorProviderBuilder().setProvider("BC")
                        .build(password.toCharArray());
                PEMKeyPair keyPair = ((PEMEncryptedKeyPair) obj).decryptKeyPair(decryptorProvider);
                return converter.getKeyPair(keyPair).getPrivate();

            } else {
                throw new IllegalArgumentException(
                    "Unrecognised PEM object type for private key: " +
                    (obj == null ? "null (empty/invalid file)" : obj.getClass().getName()));
            }
        }
    }
}
