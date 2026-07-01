package fr.crypto.xadessigner;

import java.io.File;

/**
 * Immutable configuration for an XAdES signing run.
 *
 * Level selection rule:
 *   - XAdES-BES (basic) by default.
 *   - XAdES-T (timestamped) is produced automatically as soon as a TSA
 *     (TimeStamp Authority) is available, which happens when EITHER:
 *       a) --tsa-url is given (RFC 3161 TSA endpoint), OR
 *       b) --tsa-cert is given: a certificate carrying the extended key
 *          usage "id-kp-timeStamping" (OID 1.3.6.1.5.5.7.3.8), used as
 *          a local/offline trust reference for an embedded timestamp
 *          token supplied via --tsa-token.
 */
public final class XadesSigningConfig {

    private final File   documentFile;     // the ZIP to sign (detached reference)
    private final File   outputFile;       // .xml output (XAdES signature)
    private final File   signingCertFile;  // PEM: signer certificate
    private final File   signingKeyFile;   // PEM: signer private key (PKCS#8)
    private final String signingKeyPassword;
    private final File   chainCertsFile;   // PEM: intermediate/root certs to embed (KeyInfo)

    // XAdES-T inputs
    private final String tsaUrl;           // RFC 3161 TSA HTTP(S) endpoint
    private final File   tsaCertFile;      // certificate with id-kp-timeStamping EKU
    private final File   tsaTokenFile;     // pre-obtained RFC 3161 timestamp token (DER)

    private final String digestAlgorithm;  // e.g. "SHA-256"
    private final String canonicalization; // e.g. "http://www.w3.org/2001/10/xml-exc-c14n#"

    private XadesSigningConfig(Builder b) {
        this.documentFile       = b.documentFile;
        this.outputFile         = b.outputFile;
        this.signingCertFile    = b.signingCertFile;
        this.signingKeyFile     = b.signingKeyFile;
        this.signingKeyPassword = b.signingKeyPassword;
        this.chainCertsFile     = b.chainCertsFile;
        this.tsaUrl             = b.tsaUrl;
        this.tsaCertFile        = b.tsaCertFile;
        this.tsaTokenFile       = b.tsaTokenFile;
        this.digestAlgorithm    = b.digestAlgorithm;
        this.canonicalization   = b.canonicalization;
    }

    public File   getDocumentFile()       { return documentFile; }
    public File   getOutputFile()         { return outputFile; }
    public File   getSigningCertFile()    { return signingCertFile; }
    public File   getSigningKeyFile()     { return signingKeyFile; }
    public String getSigningKeyPassword() { return signingKeyPassword; }
    public File   getChainCertsFile()     { return chainCertsFile; }
    public String getTsaUrl()             { return tsaUrl; }
    public File   getTsaCertFile()        { return tsaCertFile; }
    public File   getTsaTokenFile()       { return tsaTokenFile; }
    public String getDigestAlgorithm()    { return digestAlgorithm; }
    public String getCanonicalization()   { return canonicalization; }

    /**
     * True when enough information is present to produce XAdES-T:
     * either a live TSA URL to contact, or a pre-obtained timestamp token
     * accompanied by the timestamping-capable certificate that issued it.
     */
    public boolean isTimestampRequested() {
        return (tsaUrl != null && !tsaUrl.isBlank())
            || (tsaTokenFile != null && tsaCertFile != null);
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private File   documentFile;
        private File   outputFile;
        private File   signingCertFile;
        private File   signingKeyFile;
        private String signingKeyPassword;
        private File   chainCertsFile;
        private String tsaUrl;
        private File   tsaCertFile;
        private File   tsaTokenFile;
        private String digestAlgorithm  = "SHA-256";
        private String canonicalization = "http://www.w3.org/2001/10/xml-exc-c14n#";

        public Builder documentFile(File f)        { documentFile = f; return this; }
        public Builder outputFile(File f)          { outputFile = f; return this; }
        public Builder signingCertFile(File f)     { signingCertFile = f; return this; }
        public Builder signingKeyFile(File f)      { signingKeyFile = f; return this; }
        public Builder signingKeyPassword(String p){ signingKeyPassword = p; return this; }
        public Builder chainCertsFile(File f)      { chainCertsFile = f; return this; }
        public Builder tsaUrl(String s)            { tsaUrl = s; return this; }
        public Builder tsaCertFile(File f)         { tsaCertFile = f; return this; }
        public Builder tsaTokenFile(File f)        { tsaTokenFile = f; return this; }
        public Builder digestAlgorithm(String s)   { digestAlgorithm = s; return this; }
        public Builder canonicalization(String s)  { canonicalization = s; return this; }

        public XadesSigningConfig build() { return new XadesSigningConfig(this); }
    }
}
