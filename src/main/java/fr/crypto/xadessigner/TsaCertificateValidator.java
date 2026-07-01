package fr.crypto.xadessigner;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Validates that a certificate is suitable for use as a TimeStamp Authority
 * signing certificate, per RFC 3161 §2.3:
 *
 *   - MUST contain the Extended Key Usage extension
 *   - That extension MUST be marked critical
 *   - It MUST contain ONLY the id-kp-timeStamping purpose (1.3.6.1.5.5.7.3.8)
 *     and no other purpose
 */
public final class TsaCertificateValidator {

    private static final Logger log = LoggerFactory.getLogger(TsaCertificateValidator.class);

    /** OID for id-kp-timeStamping (RFC 3161 / RFC 5280). */
    public static final String OID_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

    private TsaCertificateValidator() {}

    /**
     * Returns true if the certificate carries the timeStamping EKU.
     * Logs a warning (non-fatal) if the EKU is present but not marked critical,
     * or if other purposes are also present, since strict RFC 3161 compliance
     * requires EKU={timeStamping} exclusively and critical=true.
     */
    public static boolean hasTimestampingEku(X509Certificate cert) {
        try {
            List<String> ekus = cert.getExtendedKeyUsage();
            if (ekus == null) {
                log.warn("TSA certificate has no Extended Key Usage extension: {}",
                    cert.getSubjectX500Principal());
                return false;
            }

            boolean hasTimestamping = ekus.contains(OID_TIMESTAMPING);
            if (!hasTimestamping) {
                log.warn("TSA certificate does not carry id-kp-timeStamping (1.3.6.1.5.5.7.3.8). " +
                    "Found EKUs: {}", ekus);
                return false;
            }

            // RFC 3161 strictness checks (warnings only, non-blocking)
            if (ekus.size() > 1) {
                log.warn("TSA certificate has additional EKU purposes beyond timeStamping " +
                    "(RFC 3161 requires it to be the ONLY purpose): {}", ekus);
            }

            boolean critical = cert.getCriticalExtensionOIDs() != null
                && cert.getCriticalExtensionOIDs().contains("2.5.29.37"); // EKU OID
            if (!critical) {
                log.warn("TSA certificate's Extended Key Usage extension is not marked " +
                    "critical (RFC 3161 §2.3 requires criticality).");
            }

            log.info("TSA certificate validated: {} carries id-kp-timeStamping",
                cert.getSubjectX500Principal());
            return true;

        } catch (java.security.cert.CertificateParsingException e) {
            log.error("Failed to parse Extended Key Usage from TSA certificate: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Throws if the certificate is not suitable as a TSA signing certificate.
     */
    public static void requireTimestampingEku(X509Certificate cert) {
        if (!hasTimestampingEku(cert)) {
            throw new IllegalArgumentException(
                "Certificate " + cert.getSubjectX500Principal() +
                " does not carry the id-kp-timeStamping (1.3.6.1.5.5.7.3.8) " +
                "extended key usage required for a TSA signing certificate.");
        }
    }
}
