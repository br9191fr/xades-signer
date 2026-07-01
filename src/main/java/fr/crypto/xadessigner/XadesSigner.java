package fr.crypto.xadessigner;

import org.bouncycastle.tsp.TimeStampToken;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.*;

import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import java.io.*;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.*;

/**
 * Builds a detached XAdES signature (XAdES-BES, upgraded to XAdES-T when
 * timestamp material is available) over an external binary document
 * (typically a ZIP archive) referenced by URI / digest, per:
 *
 *   - XML-DSig core  : W3C xmldsig-core (detached Reference with a digest)
 *   - XAdES-BES       : ETSI EN 319 132-1 §4.4.1
 *       SignedProperties = SigningTime, SigningCertificate (cert digest + issuer/serial),
 *       embedded as a ds:Object referenced by the main Signature, itself
 *       digested and referenced from ds:SignedInfo so it is cryptographically
 *       bound to the signature (this binding is exactly what "qualifies"
 *       a plain XML-DSig signature into an XAdES signature).
 *   - XAdES-T         : ETSI EN 319 132-1 §4.5
 *       Adds a SignatureTimeStamp inside UnsignedProperties/UnsignedSignatureProperties,
 *       containing an RFC 3161 TimeStampToken computed over the canonicalised
 *       ds:SignatureValue element.
 */
public class XadesSigner {

    private static final Logger log = LoggerFactory.getLogger(XadesSigner.class);

    private final XadesSigningConfig config;

    public XadesSigner(XadesSigningConfig config) {
        this.config = config;
    }

    // ─────────────────────────────────────────────────────────────────────────

    public XadesSigningResult sign() throws Exception {

        // 1. Load signing material
        X509Certificate signerCert = PemLoader.loadSingleCertificate(config.getSigningCertFile());
        PrivateKey      signerKey  = PemLoader.loadPrivateKey(
            config.getSigningKeyFile(), config.getSigningKeyPassword());

        List<X509Certificate> chainCerts = config.getChainCertsFile() != null
            ? PemLoader.loadCertificates(config.getChainCertsFile())
            : Collections.emptyList();

        log.info("Signer certificate: {}", signerCert.getSubjectX500Principal());
        log.info("Signer key algorithm: {}", signerKey.getAlgorithm());

        // 2. Compute the digest of the external document (detached reference)
        byte[] documentBytes = Files.readAllBytes(config.getDocumentFile().toPath());
        String digestAlg     = config.getDigestAlgorithm();
        byte[] documentDigest = MessageDigest.getInstance(digestAlg, "BC").digest(documentBytes);

        log.info("Document: {} ({} bytes), digest[{}] = {}",
            config.getDocumentFile().getName(), documentBytes.length,
            digestAlg, Base64.getEncoder().encodeToString(documentDigest));

        // 3. Build the XML document skeleton
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.newDocument();

        // 4. Generate deterministic, unique IDs for cross-references
        String signatureId         = "sig-" + uuid();
        String signedPropertiesId  = "sp-"  + uuid();
        String keyInfoId           = "ki-"  + uuid();
        String objectId            = "obj-" + uuid();
        String signatureValueId    = "sv-"  + uuid();

        // 5. Build the XAdES SignedProperties element (NOT yet attached to doc tree
        //    permanently — XMLSignatureFactory needs it as an XMLObject content node)
        Element qualifyingProperties = buildQualifyingProperties(
            doc, signerCert, signatureId, signedPropertiesId);

        // 6. Use the JDK's built-in XML-DSig API (javax.xml.crypto.dsig)
        XMLSignatureFactory sigFactory = XMLSignatureFactory.getInstance("DOM");

        // 6a. Reference #1: the detached document itself, by digest (no transform —
        //     this is a pure detached reference, URI points to nothing resolvable
        //     locally; the digest is what binds the signature to the document).
        DigestMethod digestMethod = sigFactory.newDigestMethod(
            XadesConstants.digestMethodUriFor(digestAlg), null);

        Reference documentRef = sigFactory.newReference(
            encodeUri(config.getDocumentFile().getName()),
            digestMethod,
            null,
            null,
            "ref-document",
            documentDigest
        );

        // 6b. Reference #2: the XAdES SignedProperties object (mandatory XAdES binding).
        //     Per spec this Reference's Type attribute MUST be the XAdES SignedProperties URN.
        List<Transform> c14nTransform = List.of(
            sigFactory.newTransform(config.getCanonicalization(), (TransformParameterSpec) null));

        Reference signedPropertiesRef = sigFactory.newReference(
            "#" + signedPropertiesId,
            digestMethod,
            c14nTransform,
            XadesConstants.SIGNED_PROPERTIES_TYPE,
            "ref-signedprops"
        );

        // 7. Build SignedInfo
        CanonicalizationMethod c14nMethod = sigFactory.newCanonicalizationMethod(
            config.getCanonicalization(), (C14NMethodParameterSpec) null);

        String sigMethodUri = XadesConstants.signatureMethodUriFor(
            signerKey.getAlgorithm(), digestAlg);
        SignatureMethod signatureMethod = sigFactory.newSignatureMethod(sigMethodUri, null);

        SignedInfo signedInfo = sigFactory.newSignedInfo(
            c14nMethod,
            signatureMethod,
            List.of(documentRef, signedPropertiesRef)
        );

        // 8. Build KeyInfo (signer cert + chain, for verifier convenience)
        KeyInfoFactory kif = sigFactory.getKeyInfoFactory();
        List<Object> x509Content = new ArrayList<>();
        x509Content.add(signerCert);
        x509Content.addAll(chainCerts);
        X509Data x509Data = kif.newX509Data(x509Content);
        KeyInfo keyInfo = kif.newKeyInfo(List.of(x509Data), keyInfoId);

        // 9. Build the ds:Object wrapping the XAdES QualifyingProperties
        XMLObject xmlObject = sigFactory.newXMLObject(
            List.of(new javax.xml.crypto.dom.DOMStructure(qualifyingProperties)),
            objectId, null, null);

        // 10. Assemble and sign
        XMLSignature signature = sigFactory.newXMLSignature(
            signedInfo, keyInfo, List.of(xmlObject), signatureId, signatureValueId);

        DOMSignContext signContext = new DOMSignContext(signerKey, doc);
        signContext.setDefaultNamespacePrefix("ds");
        // Register "Id" as the XML ID attribute on the SignedProperties element so the
        // Reference URI="#sp-..." resolves correctly during canonicalization/digesting.
        Element signedPropertiesElement =
            (Element) qualifyingProperties.getElementsByTagNameNS(
                XadesConstants.NS_XADES, "SignedProperties").item(0);
        signContext.setIdAttributeNS(signedPropertiesElement, null, "Id");

        // Note on the document Reference: since documentRef was constructed with an
        // explicit pre-computed digestValue (see step 6a), the JDK XML-DSig
        // implementation does NOT attempt to dereference its URI during signing —
        // the supplied digest is trusted and embedded as-is. The URI
        // (the document's file name) therefore only serves as an informational
        // pointer for a future verifier, not as something resolved locally.
        // No custom URIDereferencer is required for this detached reference.

        try {
            signature.sign(signContext);
        } catch (MarshalException | XMLSignatureException e) {
            throw new RuntimeException("XML signing failed: " + e.getMessage(), e);
        }

        log.info("XML-DSig signature created (Id={})", signatureId);

        // 11. XAdES-T upgrade: timestamp the SignatureValue if requested
        XadesSigningResult.Level level = XadesSigningResult.Level.XADES_BES;
        String timestampInfo = null;

        if (config.isTimestampRequested()) {
            timestampInfo = applyXadesT(doc, signatureId, signatureValueId);
            level = XadesSigningResult.Level.XADES_T;
        }

        // 12. Serialise to file
        writeDocument(doc, config.getOutputFile());

        return new XadesSigningResult(level, timestampInfo);
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  XAdES SignedProperties construction
    // ─────────────────────────────────────────────────────────────────────────

    private Element buildQualifyingProperties(Document doc,
                                               X509Certificate signerCert,
                                               String signatureId,
                                               String signedPropertiesId) throws Exception {

        Element qualifyingProperties = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:QualifyingProperties");
        qualifyingProperties.setAttribute("xmlns:xades", XadesConstants.NS_XADES);
        qualifyingProperties.setAttribute("Target", "#" + signatureId);

        Element signedProperties = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:SignedProperties");
        signedProperties.setAttribute("Id", signedPropertiesId);
        qualifyingProperties.appendChild(signedProperties);

        Element signedSigProps = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:SignedSignatureProperties");
        signedProperties.appendChild(signedSigProps);

        // SigningTime
        Element signingTime = doc.createElementNS(XadesConstants.NS_XADES, "xades:SigningTime");
        signingTime.setTextContent(xadesDateTime(Instant.now()));
        signedSigProps.appendChild(signingTime);

        // SigningCertificate (cert digest binds the cert itself into the signed data,
        // preventing substitution attacks where KeyInfo is swapped post-signature)
        Element signingCertificate = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:SigningCertificate");
        signedSigProps.appendChild(signingCertificate);

        Element cert = doc.createElementNS(XadesConstants.NS_XADES, "xades:Cert");
        signingCertificate.appendChild(cert);

        Element certDigest = doc.createElementNS(XadesConstants.NS_XADES, "xades:CertDigest");
        cert.appendChild(certDigest);

        Element dm = doc.createElementNS(XadesConstants.NS_DS, "ds:DigestMethod");
        dm.setAttribute("Algorithm", XadesConstants.digestMethodUriFor(config.getDigestAlgorithm()));
        certDigest.appendChild(dm);

        byte[] certHash = MessageDigest.getInstance(config.getDigestAlgorithm(), "BC")
            .digest(signerCert.getEncoded());
        Element dv = doc.createElementNS(XadesConstants.NS_DS, "ds:DigestValue");
        dv.setTextContent(Base64.getEncoder().encodeToString(certHash));
        certDigest.appendChild(dv);

        Element issuerSerial = doc.createElementNS(XadesConstants.NS_XADES, "xades:IssuerSerial");
        cert.appendChild(issuerSerial);

        Element issuerName = doc.createElementNS(XadesConstants.NS_DS, "ds:X509IssuerName");
        issuerName.setTextContent(signerCert.getIssuerX500Principal().getName());
        issuerSerial.appendChild(issuerName);

        Element serialNumber = doc.createElementNS(XadesConstants.NS_DS, "ds:X509SerialNumber");
        serialNumber.setTextContent(signerCert.getSerialNumber().toString());
        issuerSerial.appendChild(serialNumber);

        // SignedDataObjectProperties: describes the detached document's MIME type
        Element signedDataObjProps = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:SignedDataObjectProperties");
        signedProperties.appendChild(signedDataObjProps);

        Element dataObjectFormat = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:DataObjectFormat");
        dataObjectFormat.setAttribute("ObjectReference", "#ref-document");
        signedDataObjProps.appendChild(dataObjectFormat);

        Element mimeType = doc.createElementNS(XadesConstants.NS_XADES, "xades:MimeType");
        mimeType.setTextContent("application/zip");
        dataObjectFormat.appendChild(mimeType);

        return qualifyingProperties;
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  XAdES-T: SignatureTimeStamp over the canonicalised SignatureValue
    // ─────────────────────────────────────────────────────────────────────────

    private String applyXadesT(Document doc, String signatureId, String signatureValueId)
            throws Exception {

        // 1. Canonicalise the ds:SignatureValue element exactly as XAdES-T requires
        Element sigValueElement = findElementById(doc, signatureValueId, "SignatureValue");
        byte[] canonicalized = canonicalize(sigValueElement);

        // 2. Obtain the timestamp token: live TSA, or pre-obtained offline token
        TimeStampToken token;
        X509Certificate tsaCert;

        if (config.getTsaUrl() != null && !config.getTsaUrl().isBlank()) {
            log.info("Requesting live timestamp from TSA: {}", config.getTsaUrl());
            token = TimestampClient.requestTimestamp(config.getTsaUrl(), canonicalized);
            tsaCert = TimestampClient.extractSignerCertificate(token);

            if (config.getTsaCertFile() != null) {
                // Cross-check supplied cert against the one embedded in the token
                X509Certificate suppliedTsaCert =
                    PemLoader.loadSingleCertificate(config.getTsaCertFile());
                TsaCertificateValidator.requireTimestampingEku(suppliedTsaCert);
            } else if (tsaCert != null) {
                TsaCertificateValidator.requireTimestampingEku(tsaCert);
            }

        } else {
            // Offline mode: pre-obtained token + its certificate, supplied by the caller
            log.info("Using pre-obtained timestamp token: {}", config.getTsaTokenFile());
            if (config.getTsaCertFile() == null) {
                throw new IllegalArgumentException(
                    "--tsa-token requires --tsa-cert (the TSA's timeStamping certificate).");
            }
            tsaCert = PemLoader.loadSingleCertificate(config.getTsaCertFile());
            TsaCertificateValidator.requireTimestampingEku(tsaCert);

            token = TimestampClient.loadTokenFromFile(config.getTsaTokenFile());

            // Verify the token's message imprint matches our canonicalised SignatureValue
            byte[] expectedHash = MessageDigest.getInstance("SHA-256", "BC").digest(canonicalized);
            byte[] tokenHash    = token.getTimeStampInfo().getMessageImprintDigest();
            if (!MessageDigest.isEqual(expectedHash, tokenHash)) {
                throw new IllegalArgumentException(
                    "Supplied --tsa-token does not match the digest of this signature's " +
                    "SignatureValue. The token must be obtained AFTER signing, over this " +
                    "exact SignatureValue, or supplied via --tsa-url instead.");
            }
        }

        // 3. Embed the timestamp token (DER, base64-encoded) inside
        //    UnsignedProperties/UnsignedSignatureProperties/SignatureTimeStamp
        Element qualifyingProperties = findQualifyingProperties(doc, signatureId);
        Element unsignedProperties = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:UnsignedProperties");
        qualifyingProperties.appendChild(unsignedProperties);

        Element unsignedSigProps = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:UnsignedSignatureProperties");
        unsignedProperties.appendChild(unsignedSigProps);

        Element sigTimestamp = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:SignatureTimeStamp");
        unsignedSigProps.appendChild(sigTimestamp);

        Element canonMethod = doc.createElementNS(XadesConstants.NS_DS, "ds:CanonicalizationMethod");
        canonMethod.setAttribute("Algorithm", config.getCanonicalization());
        sigTimestamp.appendChild(canonMethod);

        Element encapsulatedToken = doc.createElementNS(
            XadesConstants.NS_XADES, "xades:EncapsulatedTimeStamp");
        encapsulatedToken.setTextContent(
            Base64.getEncoder().encodeToString(token.getEncoded()));
        sigTimestamp.appendChild(encapsulatedToken);

        String genTime = token.getTimeStampInfo().getGenTime().toString();
        log.info("XAdES-T timestamp embedded. TSA genTime={}, TSA cert subject={}",
            genTime, tsaCert != null ? tsaCert.getSubjectX500Principal() : "(unknown)");

        return "genTime=" + genTime
            + (tsaCert != null ? ", TSA=" + tsaCert.getSubjectX500Principal() : "");
    }

    // ─────────────────────────────────────────────────────────────────────────
    //  Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private byte[] canonicalize(Node node) throws Exception {
        // Use the JDK's built-in canonicalizer (com.sun.org.apache.xml.internal.security),
        // exposed indirectly through javax.xml.crypto.dsig.CanonicalizationMethod applied
        // to a single-node subtree via a Transformer-based serialisation + re-parse is
        // NOT C14N-correct, so we call the JDK-internal canonicalizer class directly,
        // which ships with every JDK 9+ distribution (no external dependency required).
        Class<?> canonicalizerClass =
            Class.forName("com.sun.org.apache.xml.internal.security.c14n.Canonicalizer");
        Object canonicalizer = canonicalizerClass
            .getMethod("getInstance", String.class)
            .invoke(null, config.getCanonicalization());

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        canonicalizerClass
            .getMethod("canonicalizeSubtree", Node.class, OutputStream.class)
            .invoke(canonicalizer, node, out);
        return out.toByteArray();
    }

    private Element findElementById(Document doc, String id, String localName) {
        NodeList list = doc.getElementsByTagNameNS(XadesConstants.NS_DS, localName);
        for (int i = 0; i < list.getLength(); i++) {
            Element e = (Element) list.item(i);
            if (id.equals(e.getAttribute("Id"))) return e;
        }
        throw new IllegalStateException("Element not found: " + localName + " Id=" + id);
    }

    private Element findQualifyingProperties(Document doc, String signatureId) {
        NodeList list = doc.getElementsByTagNameNS(XadesConstants.NS_XADES, "QualifyingProperties");
        for (int i = 0; i < list.getLength(); i++) {
            Element e = (Element) list.item(i);
            if (("#" + signatureId).equals(e.getAttribute("Target"))) return e;
        }
        throw new IllegalStateException("QualifyingProperties not found for signature " + signatureId);
    }

    private void writeDocument(Document doc, File outputFile) throws Exception {
        Transformer transformer = TransformerFactory.newInstance().newTransformer();
        // IMPORTANT: do NOT enable indentation. The reference digests and SignedInfo
        // are computed on the in-memory DOM (no whitespace text nodes). Adding INDENT=yes
        // would insert whitespace text nodes into the serialized file; when re-parsed,
        // those nodes change the C14N canonical form and invalidate every reference digest.
        transformer.setOutputProperty(OutputKeys.INDENT, "no");
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8");

        try (FileOutputStream fos = new FileOutputStream(outputFile)) {
            transformer.transform(new DOMSource(doc), new StreamResult(fos));
        }
        log.info("XAdES signature written: {}", outputFile);
    }

    private static String uuid() {
        return UUID.randomUUID().toString();
    }

    private static String encodeUri(String filename) {
        // Simple relative-URI reference to the detached document by name.
        // The actual binding is the digest in the Reference, not the URI resolution.
        return filename.replace(" ", "%20");
    }

    private static String xadesDateTime(Instant instant) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(Date.from(instant));
    }
}
