package fr.crypto.xadessigner;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.tsp.*;
import org.bouncycastle.util.Store;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Collection;

/**
 * RFC 3161 TimeStamp Protocol client.
 *
 * Sends a TimeStampReq over HTTP(S) to a TSA and returns the raw
 * TimeStampToken (a CMS SignedData structure) on success.
 */
public final class TimestampClient {

    private static final Logger log = LoggerFactory.getLogger(TimestampClient.class);
    private static final int    TIMEOUT_MS = 15_000;

    private TimestampClient() {}

    /**
     * Requests a timestamp over the SHA-256 digest of the given data,
     * using a fresh nonce to prevent replay, and returns the validated token.
     */
    public static TimeStampToken requestTimestamp(String tsaUrl, byte[] dataToTimestamp)
            throws Exception {

        MessageDigest digest = MessageDigest.getInstance("SHA-256", "BC");
        byte[] hash = digest.digest(dataToTimestamp);

        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        reqGen.setCertReq(true); // ask the TSA to include its certificate

        BigInteger nonce = BigInteger.valueOf(new SecureRandom().nextLong());
        TimeStampRequest request = reqGen.generate(
            new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1"), // SHA-256 OID
            hash,
            nonce
        );

        byte[] requestBytes = request.getEncoded();

        log.info("Sending RFC 3161 timestamp request to {}", tsaUrl);
        HttpURLConnection conn = (HttpURLConnection) new URL(tsaUrl).openConnection();
        conn.setConnectTimeout(TIMEOUT_MS);
        conn.setReadTimeout(TIMEOUT_MS);
        conn.setDoOutput(true);
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type",   "application/timestamp-query");
        conn.setRequestProperty("Content-Length", String.valueOf(requestBytes.length));

        try (OutputStream out = conn.getOutputStream()) {
            out.write(requestBytes);
        }

        int responseCode = conn.getResponseCode();
        if (responseCode != 200) {
            throw new IOException("TSA returned HTTP " + responseCode);
        }

        byte[] responseBytes;
        try (InputStream in = conn.getInputStream()) {
            responseBytes = in.readAllBytes();
        }

        TimeStampResponse response = new TimeStampResponse(responseBytes);
        response.validate(request);

        if (response.getStatus() != 0 && response.getStatus() != 1) {
            // 0 = granted, 1 = granted with modifications
            throw new IOException("TSA rejected the request: " +
                response.getStatusString() + " (status=" + response.getStatus() + ")");
        }

        TimeStampToken token = response.getTimeStampToken();
        if (token == null) {
            throw new IOException("TSA response did not contain a timestamp token.");
        }

        log.info("Timestamp token obtained, genTime={}",
            token.getTimeStampInfo().getGenTime());
        return token;
    }

    /**
     * Loads a pre-obtained RFC 3161 timestamp token from a DER file
     * (offline / already-issued token, used together with --tsa-cert).
     */
    public static TimeStampToken loadTokenFromFile(File tokenFile) throws Exception {
        byte[] der = readAll(tokenFile);
        org.bouncycastle.cms.CMSSignedData cms = new org.bouncycastle.cms.CMSSignedData(der);
        return new TimeStampToken(cms);
    }

    /**
     * Extracts the signing certificate embedded in a timestamp token, if present.
     */
    public static X509Certificate extractSignerCertificate(TimeStampToken token) throws Exception {
        Store<org.bouncycastle.cert.X509CertificateHolder> certs = token.getCertificates();
        Collection<org.bouncycastle.cert.X509CertificateHolder> matches =
            certs.getMatches(token.getSID());
        for (org.bouncycastle.cert.X509CertificateHolder h : matches) {
            return new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                .setProvider("BC").getCertificate(h);
        }
        return null;
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return in.readAllBytes();
        }
    }
}
