package com.aegis.authenticator.importparser;

import com.aegis.authenticator.model.Account;
import com.aegis.authenticator.totp.Totp;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Import accounts from other authenticator apps' export files.
 * Supported formats (auto-detected):
 *   - otpauth:// URIs (one per line)
 *   - Google Authenticator export: "Label,SECRET" lines
 *   - CSV: "name,issuer,secret" (with or without header)
 *   - JSON: arrays from FreeOTP / Bitwarden / 1Password-style exports
 */
public final class ImportParser {

    private ImportParser() {}

    public static class Result {
        public final List<Account> accounts;
        public final int skipped;

        public Result(List<Account> accounts, int skipped) {
            this.accounts = accounts;
            this.skipped = skipped;
        }
    }

    private static boolean validSecret(String s) {
        return s != null && s.matches("[A-Z2-7=\\s]+") && s.replaceAll("\\s", "").length() >= 8;
    }

    private static String normalizeAlgorithm(String a) {
        String up = (a == null ? "" : a).toUpperCase().replaceAll("[-\\s]", "");
        switch (up) {
            case "SHA256": return "SHA256";
            case "SHA512": return "SHA512";
            default: return "SHA1";
        }
    }

    private static int normalizeDigits(String d) {
        int n = parseIntOr(d, 6);
        return n == 8 ? 8 : 6;
    }

    private static int normalizePeriod(String p) {
        int n = parseIntOr(p, 30);
        return (n >= 10 && n <= 240) ? n : 30;
    }

    private static Account fromJsonEntry(JSONObject entry) {
        if (entry == null) return null;
        // Some exporters nest the otpauth URI instead of a raw secret
        String uri = entry.optString("otpauth", "");
        if (uri.isEmpty()) uri = entry.optString("uri", "");
        if (uri.isEmpty()) uri = entry.optString("otpauthUri", "");
        if (!uri.isEmpty()) {
            Account fromUri = Totp.parseOtpAuthUri(uri);
            if (fromUri != null) return fromUri;
        }
        String secret = entry.optString("secret", entry.optString("totpSecret", ""));
        if (!validSecret(secret)) return null;
        String account = entry.optString("name",
                entry.optString("label",
                        entry.optString("account",
                                entry.optString("username", "Account"))));
        String issuer = entry.optString("issuer", "");
        Account a = new Account();
        a.issuer = issuer;
        a.account = account;
        a.secret = secret.replaceAll("\\s", "").toUpperCase();
        a.algorithm = normalizeAlgorithm(entry.optString("algorithm",
                entry.optString("algo", "SHA1")));
        a.digits = normalizeDigits(entry.optString("digits",
                entry.optString("numDigits", "6")));
        a.period = normalizePeriod(entry.optString("period",
                entry.optString("interval", "30")));
        return a;
    }

    private static Account fromLine(String line) {
        String trimmed = line.trim();
        if (trimmed.isEmpty()) return null;
        if (trimmed.startsWith("otpauth://")) {
            Account acct = Totp.parseOtpAuthUri(trimmed);
            return acct; // parseOtpAuthUri already sets a fresh id
        }
        String[] fields = trimmed.split("[,\\t;]");
        for (int i = 0; i < fields.length; i++) fields[i] = fields[i].trim();
        String secret = fields[fields.length - 1];
        if (!validSecret(secret)) return null;

        Account a = new Account();
        if (fields.length == 2) {
            // Google Authenticator style: "Label,SECRET"
            a.issuer = "";
            a.account = fields[0].isEmpty() ? "Account" : fields[0];
            a.secret = secret.replaceAll("\\s", "").toUpperCase();
            a.algorithm = "SHA1";
            a.digits = 6;
            a.period = 30;
        } else if (fields.length >= 3) {
            // CSV: name,issuer,secret (extra columns ignored)
            a.issuer = fields[1];
            a.account = fields[0].isEmpty() ? "Account" : fields[0];
            a.secret = secret.replaceAll("\\s", "").toUpperCase();
            a.algorithm = "SHA1";
            a.digits = 6;
            a.period = 30;
        } else {
            return null;
        }
        return a;
    }

    /** Parse an export file's text into account descriptors. */
    public static Result parseImportText(String text) {
        String trimmed = text == null ? "" : text.trim();
        if (trimmed.isEmpty()) return new Result(new ArrayList<>(), 0);

        List<Account> accounts = new ArrayList<>();
        int skipped = 0;

        if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
            try {
                Object data = new JSONTokener(trimmed).nextValue();
                JSONArray entries;
                if (data instanceof JSONArray) {
                    entries = (JSONArray) data;
                } else {
                    entries = new JSONArray();
                    entries.put(data);
                }
                for (int i = 0; i < entries.length(); i++) {
                    Account acct = fromJsonEntry(entries.getJSONObject(i));
                    if (acct != null) accounts.add(acct);
                    else skipped++;
                }
                return new Result(accounts, skipped);
            } catch (Exception e) {
                // Not valid JSON — fall through to line-based parsing
            }
        }

        for (String line : trimmed.split("\\r?\\n")) {
            String trimmedLine = line.trim();
            // Skip header rows and obvious non-data lines
            if (trimmedLine.isEmpty()
                    || trimmedLine.matches("(?i)^(name|label|account|issuer)\\s*[,\\t]")) {
                if (trimmedLine.matches("(?i).*(secret|account).*")) skipped++;
                continue;
            }
            Account acct = fromLine(trimmedLine);
            if (acct != null) accounts.add(acct);
            else skipped++;
        }
        return new Result(accounts, skipped);
    }

    private static int parseIntOr(String s, int def) {
        try { return Integer.parseInt(s); } catch (Exception e) { return def; }
    }

    /** Minimal JSON tokener wrapper so we can parse either an array or object. */
    private static class JSONTokener {
        private final String s;
        JSONTokener(String s) { this.s = s; }
        Object nextValue() throws Exception {
            return new org.json.JSONTokener(s).nextValue();
        }
    }
}
