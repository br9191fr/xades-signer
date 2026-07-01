package fr.crypto.xadessigner;

/**
 * Namespace URIs, element names, and algorithm URIs used to build
 * an XML-DSig + XAdES detached signature, per:
 *   - XML-DSig:  W3C "XML Signature Syntax and Processing" (RFC 3275 / xmldsig-core)
 *   - XAdES:     ETSI EN 319 132-1 (formerly TS 101 903)
 */
public final class XadesConstants {

    private XadesConstants() {}

    // ── Namespaces ───────────────────────────────────────────────────────────
    public static final String NS_DS    = "http://www.w3.org/2000/09/xmldsig#";
    public static final String NS_XADES = "http://uri.etsi.org/01903/v1.3.2#";

    // ── Canonicalization ─────────────────────────────────────────────────────
    public static final String C14N_EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";

    // ── Signature method URIs (by key algorithm) ────────────────────────────
    public static final String SIG_RSA_SHA256   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public static final String SIG_RSA_SHA384   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    public static final String SIG_RSA_SHA512   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    public static final String SIG_ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public static final String SIG_ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    public static final String SIG_ECDSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

    // ── Digest method URIs ───────────────────────────────────────────────────
    public static final String DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    public static final String DIGEST_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    public static final String DIGEST_SHA512 = "http://www.w3.org/2001/04/xmlenc#sha512";

    // ── XAdES SignedProperties type (required SignatureProperty reference type) ──
    public static final String SIGNED_PROPERTIES_TYPE =
        "http://uri.etsi.org/01903#SignedProperties";

    public static String digestMethodUriFor(String javaDigestName) {
        return switch (javaDigestName.toUpperCase()) {
            case "SHA-256", "SHA256" -> DIGEST_SHA256;
            case "SHA-384", "SHA384" -> DIGEST_SHA384;
            case "SHA-512", "SHA512" -> DIGEST_SHA512;
            default -> throw new IllegalArgumentException(
                "Unsupported digest algorithm: " + javaDigestName);
        };
    }

    public static String signatureMethodUriFor(String keyAlgorithm, String javaDigestName) {
        boolean isEc = keyAlgorithm.equalsIgnoreCase("EC")
                    || keyAlgorithm.equalsIgnoreCase("ECDSA");
        String digest = javaDigestName.toUpperCase();
        if (isEc) {
            return switch (digest) {
                case "SHA-256", "SHA256" -> SIG_ECDSA_SHA256;
                case "SHA-384", "SHA384" -> SIG_ECDSA_SHA384;
                case "SHA-512", "SHA512" -> SIG_ECDSA_SHA512;
                default -> throw new IllegalArgumentException("Unsupported digest: " + digest);
            };
        } else {
            return switch (digest) {
                case "SHA-256", "SHA256" -> SIG_RSA_SHA256;
                case "SHA-384", "SHA384" -> SIG_RSA_SHA384;
                case "SHA-512", "SHA512" -> SIG_RSA_SHA512;
                default -> throw new IllegalArgumentException("Unsupported digest: " + digest);
            };
        }
    }

    /** java.security.Signature algorithm name, e.g. "SHA256withRSA". */
    public static String jcaSignatureAlgorithmFor(String keyAlgorithm, String javaDigestName) {
        boolean isEc = keyAlgorithm.equalsIgnoreCase("EC")
                    || keyAlgorithm.equalsIgnoreCase("ECDSA");
        String digestNoDash = javaDigestName.replace("-", "");
        return digestNoDash + "with" + (isEc ? "ECDSA" : "RSA");
    }
}
