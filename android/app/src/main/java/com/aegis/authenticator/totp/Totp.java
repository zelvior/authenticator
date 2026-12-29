package com.aegis.authenticator.totp;

import com.aegis.authenticator.model.Account;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * TOTP engine — RFC 6238 (TOTP) and RFC 4648 (Base32).
 * Pure JCE, no Android dependencies, so it is unit-testable.
 */
public final class Totp {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {}

    /** Decode an unpadded or padded RFC 4648 Base32 string to bytes. */
    public static byte[] base32Decode(String input) throws Exception {
        String clean = input.toUpperCase().replaceAll("=+$", "").replaceAll("\\s", "");
        int bits = 0;
        int value = 0;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < clean.length(); i++) {
            char ch = clean.charAt(i);
            int idx = ALPHABET.indexOf(ch);
            if (idx == -1) throw new Exception("Invalid Base32 character: " + ch);
            value = (value << 5) | idx;
            bits += 5;
            if (bits >= 8) {
                out.write((value >>> (bits - 8)) & 0xff);
                bits -= 8;
                value &= (1 << bits) - 1;
            }
        }
        return out.toByteArray();
    }

    /** Encode bytes to unpadded RFC 4648 Base32 (canonical secret format). */
    public static String base32Encode(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        int bits = 0;
        int value = 0;
        for (byte b : bytes) {
            value = (value << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                out.append(ALPHABET.charAt((value >>> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) out.append(ALPHABET.charAt((value << (5 - bits)) & 31));
        return out.toString();
    }

    /** Generate a TOTP code for the given secret bytes. */
    public static String generateTotp(byte[] secret, long timeMs, int period,
                                      int digits, String algorithm) throws Exception {
        String algo = mapAlgo(algorithm);
        long counter = timeMs / (period * 1000L);

        Mac mac = Mac.getInstance("Hmac" + algo);
        mac.init(new SecretKeySpec(secret, "Hmac" + algo));
        byte[] counterBytes = new byte[8];
        counterBytes[0] = (byte) (counter >>> 56);
        counterBytes[1] = (byte) (counter >>> 48);
        counterBytes[2] = (byte) (counter >>> 40);
        counterBytes[3] = (byte) (counter >>> 32);
        counterBytes[4] = (byte) (counter >>> 24);
        counterBytes[5] = (byte) (counter >>> 16);
        counterBytes[6] = (byte) (counter >>> 8);
        counterBytes[7] = (byte) counter;
        byte[] hmac = mac.doFinal(counterBytes);

        int offset = hmac[hmac.length - 1] & 0x0f;
        int code = ((hmac[offset] & 0x7f) << 24)
                | ((hmac[offset + 1] & 0xff) << 16)
                | ((hmac[offset + 2] & 0xff) << 8)
                | (hmac[offset + 3] & 0xff);
        int mod = 1;
        for (int i = 0; i < digits; i++) mod *= 10;
        return String.format("%0" + digits + "d", code % mod);
    }

    /** Generate a TOTP code for an account at the current time. */
    public static String generateTotp(Account a) throws Exception {
        return generateTotp(base32Decode(a.secret), System.currentTimeMillis(),
                a.period, a.digits, a.algorithm);
    }

    /** Seconds until the next code rollover. */
    public static int secondsLeft(long timeMs, int period) {
        return period - (int) ((timeMs / 1000L) % period);
    }

    /** Build an otpauth:// URI (for QR codes and backups). */
    public static String buildOtpAuthUri(Account a) {
        String label = encodeURIComponent((a.issuer == null || a.issuer.isEmpty()
                ? "Authenticator" : a.issuer) + ":" + a.account);
        Map<String, String> params = new HashMap<>();
        params.put("secret", a.secret);
        params.put("algorithm", a.algorithm);
        params.put("digits", String.valueOf(a.digits));
        params.put("period", String.valueOf(a.period));
        if (a.issuer != null && !a.issuer.isEmpty()) params.put("issuer", a.issuer);
        StringBuilder sb = new StringBuilder("otpauth://totp/").append(label).append("?");
        boolean first = true;
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (!first) sb.append('&');
            sb.append(encodeURIComponent(e.getKey())).append('=')
                    .append(encodeURIComponent(e.getValue()));
            first = false;
        }
        return sb.toString();
    }

    /**
     * Parse an otpauth:// URI into an Account. Returns null if not a valid
     * TOTP URI.
     */
    public static Account parseOtpAuthUri(String uri) {
        try {
            java.net.URI parsed = java.net.URI.create(uri.trim());
            if (!"otpauth".equals(parsed.getScheme())) return null;

            String host = parsed.getHost();
            String path = parsed.getPath() == null ? "" : parsed.getPath();
            boolean isTotpHost = "totp".equals(host);
            boolean isTotpPath = path.replaceAll("/+$", "").endsWith("/totp")
                    || path.startsWith("/totp/");
            if (!isTotpHost && !isTotpPath) return null;

            String label = isTotpHost
                    ? decodeURIComponent(path.replaceFirst("^/+", ""))
                    : decodeURIComponent(path.replaceFirst("^/+totp/?", ""));
            String[] labelParts = label.split(":", -1);
            String account = labelParts[labelParts.length - 1];
            StringBuilder issuerSb = new StringBuilder();
            for (int i = 0; i < labelParts.length - 1; i++) {
                if (i > 0) issuerSb.append(':');
                issuerSb.append(labelParts[i]);
            }
            String issuer = issuerSb.toString();

            java.util.Map<String, String> params = parseQuery(parsed.getQuery());
            String secret = params.get("secret");
            if (secret == null || !secret.matches("[A-Z2-7=\\s]+")) return null;

            int digits = clampInt(parseIntOr(params.get("digits"), 6), 6, 8);
            int period = clampInt(parseIntOr(params.get("period"), 30), 1, 240);
            String algoParam = params.get("algorithm");
            String issuerParam = params.get("issuer");
            if (issuerParam != null) issuer = issuerParam;

            Account a = new Account();
            a.issuer = issuer == null || issuer.isEmpty() ? "Unknown" : issuer;
            a.account = (account == null || account.isEmpty()) ? a.issuer : account;
            a.secret = secret.replaceAll("\\s", "").toUpperCase();
            a.algorithm = (algoParam == null ? "SHA1" : algoParam).toUpperCase();
            a.digits = digits;
            a.period = period;
            return a;
        } catch (Exception e) {
            return null;
        }
    }

    /** Generate a random secret, returned as canonical Base32. */
    public static String generateSecret(int bytes) {
        byte[] arr = new byte[bytes];
        RANDOM.nextBytes(arr);
        return base32Encode(arr);
    }

    // ---- helpers ----

    private static String mapAlgo(String algorithm) throws Exception {
        String up = algorithm == null ? "SHA1" : algorithm.toUpperCase();
        switch (up) {
            case "SHA1": return "SHA-1";
            case "SHA256": return "SHA-256";
            case "SHA512": return "SHA-512";
            default: throw new Exception("Unsupported algorithm: " + algorithm);
        }
    }

    private static java.util.Map<String, String> parseQuery(String query) {
        java.util.Map<String, String> map = new HashMap<>();
        if (query == null) return map;
        for (String pair : query.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                map.put(decodeURIComponent(pair.substring(0, idx)),
                        decodeURIComponent(pair.substring(idx + 1)));
            }
        }
        return map;
    }

    private static String encodeURIComponent(String s) {
        try {
            return java.net.URLEncoder.encode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static String decodeURIComponent(String s) {
        try {
            return java.net.URLDecoder.decode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static int parseIntOr(String s, int def) {
        try { return Integer.parseInt(s); } catch (Exception e) { return def; }
    }

    private static int clampInt(int n, int lo, int hi) {
        return Math.max(lo, Math.min(hi, n));
    }
}
