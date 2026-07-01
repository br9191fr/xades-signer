package fr.crypto.xadessigner;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.security.Security;
import java.util.concurrent.Callable;

/**
 * Entry point — detached XAdES signature generator for a ZIP document.
 *
 * Produces:
 *   - XAdES-BES (basic electronic signature) by default
 *   - XAdES-T (timestamped) automatically when timestamp material is supplied,
 *     either via a live TSA URL (--tsa-url) or a pre-obtained RFC 3161 token
 *     plus its issuing certificate (--tsa-token + --tsa-cert), the latter
 *     being checked for the id-kp-timeStamping extended key usage.
 *
 * Usage:
 *   java -jar xades-signer.jar \
 *        --document   archive.zip \
 *        --cert       signer.pem \
 *        --key        signer-key.pem \
 *        --chain      intermediates.pem \
 *        --output     archive.zip.xades.xml
 *
 *   # XAdES-T via live TSA:
 *   java -jar xades-signer.jar ... --tsa-url https://freetsa.org/tsr
 *
 *   # XAdES-T via offline/pre-obtained token:
 *   java -jar xades-signer.jar ... --tsa-token token.tsr --tsa-cert tsa-cert.pem
 */
@Command(
    name        = "xades-signer",
    mixinStandardHelpOptions = true,
    version     = "1.0.0",
    description = "Creates a detached XAdES-BES or XAdES-T XML signature over a ZIP document."
)
public class Main implements Callable<Integer> {

    private static final Logger log = LoggerFactory.getLogger(Main.class);

    @Option(names = {"-d", "--document"}, required = true,
            description = "Path to the ZIP document to sign (detached reference).")
    private File documentFile;

    @Option(names = {"-o", "--output"}, required = true,
            description = "Path to write the resulting XAdES XML signature file.")
    private File outputFile;

    @Option(names = {"-c", "--cert"}, required = true,
            description = "PEM file containing the signer's X.509 certificate.")
    private File signingCertFile;

    @Option(names = {"-k", "--key"}, required = true,
            description = "PEM file containing the signer's private key (PKCS#8).")
    private File signingKeyFile;

    @Option(names = {"--key-password"},
            description = "Password for the private key, if encrypted (PKCS#8 EncryptedPrivateKeyInfo).")
    private String signingKeyPassword;

    @Option(names = {"--chain"},
            description = "PEM file with intermediate/root CA certificates to embed in <KeyInfo>.")
    private File chainCertsFile;

    @Option(names = {"--tsa-url"},
            description = "RFC 3161 TimeStamp Authority HTTP(S) endpoint. " +
                          "Presence of this option triggers XAdES-T.")
    private String tsaUrl;

    @Option(names = {"--tsa-cert"},
            description = "PEM certificate of the TSA, used to validate its " +
                          "id-kp-timeStamping extended key usage. Required for " +
                          "offline XAdES-T together with --tsa-token, and " +
                          "recommended (for EKU validation) when using --tsa-url.")
    private File tsaCertFile;

    @Option(names = {"--tsa-token"},
            description = "Pre-obtained RFC 3161 timestamp token (DER file) to embed " +
                          "directly, bypassing any network call. Must be paired with --tsa-cert.")
    private File tsaTokenFile;

    @Option(names = {"--digest"}, defaultValue = "SHA-256",
            description = "Digest algorithm: SHA-256, SHA-384, or SHA-512 (default: SHA-256).")
    private String digestAlgorithm;

    public static void main(String[] args) {
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        int exit = new CommandLine(new Main()).execute(args);
        System.exit(exit);
    }

    @Override
    public Integer call() {
        log.info("=== XAdES Detached Signer v1.0 ===");

        XadesSigningConfig config = XadesSigningConfig.builder()
            .documentFile(documentFile)
            .outputFile(outputFile)
            .signingCertFile(signingCertFile)
            .signingKeyFile(signingKeyFile)
            .signingKeyPassword(signingKeyPassword)
            .chainCertsFile(chainCertsFile)
            .tsaUrl(tsaUrl)
            .tsaCertFile(tsaCertFile)
            .tsaTokenFile(tsaTokenFile)
            .digestAlgorithm(digestAlgorithm)
            .build();

        try {
            XadesSigner signer = new XadesSigner(config);
            XadesSigningResult result = signer.sign();

            log.info("Signature level produced : {}", result.getLevel());
            log.info("Output written to        : {}", config.getOutputFile());
            if (result.getTimestampInfo() != null) {
                log.info("Timestamp                : {}", result.getTimestampInfo());
            }
            return 0;

        } catch (Exception e) {
            log.error("Signing failed: {}", e.getMessage(), e);
            return 1;
        }
    }
}
