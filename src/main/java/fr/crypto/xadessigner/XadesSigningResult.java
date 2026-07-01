package fr.crypto.xadessigner;

/**
 * Outcome of a signing operation.
 */
public final class XadesSigningResult {

    public enum Level { XADES_BES, XADES_T }

    private final Level  level;
    private final String timestampInfo; // human-readable summary, null for BES

    public XadesSigningResult(Level level, String timestampInfo) {
        this.level = level;
        this.timestampInfo = timestampInfo;
    }

    public Level  getLevel()         { return level; }
    public String getTimestampInfo() { return timestampInfo; }
}
