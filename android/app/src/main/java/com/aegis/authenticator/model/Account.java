package com.aegis.authenticator.model;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.UUID;

/**
 * A single TOTP account. Mirrors the web app's account shape so backups
 * stay compatible: { id, issuer, account, secret, algorithm, digits, period }.
 */
public class Account {
    public String id;
    public String issuer;
    public String account;
    public String secret;       // Base32, uppercase
    public String algorithm;    // SHA1 | SHA256 | SHA512
    public int digits;          // 6 or 8
    public int period;          // seconds, 10..240

    // Transient display state (not persisted, not serialized).
    public String _code;        // current TOTP code
    public Integer _secondsLeft; // seconds until next rollover

    public Account() {
        this.id = UUID.randomUUID().toString();
        this.issuer = "";
        this.account = "";
        this.secret = "";
        this.algorithm = "SHA1";
        this.digits = 6;
        this.period = 30;
    }

    public Account(String issuer, String account, String secret,
                   String algorithm, int digits, int period) {
        this.id = UUID.randomUUID().toString();
        this.issuer = issuer == null ? "" : issuer;
        this.account = account == null ? "" : account;
        this.secret = secret == null ? "" : secret.replaceAll("\\s", "").toUpperCase();
        this.algorithm = algorithm == null ? "SHA1" : algorithm.toUpperCase();
        this.digits = digits == 8 ? 8 : 6;
        this.period = (period >= 10 && period <= 240) ? period : 30;
    }

    public JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("issuer", issuer);
        o.put("account", account);
        o.put("secret", secret);
        o.put("algorithm", algorithm);
        o.put("digits", digits);
        o.put("period", period);
        return o;
    }

    public static Account fromJson(JSONObject o) throws JSONException {
        Account a = new Account();
        a.id = o.optString("id", UUID.randomUUID().toString());
        a.issuer = o.optString("issuer", "");
        a.account = o.optString("account", "");
        a.secret = o.optString("secret", "").replaceAll("\\s", "").toUpperCase();
        a.algorithm = o.optString("algorithm", "SHA1").toUpperCase();
        a.digits = o.optInt("digits", 6) == 8 ? 8 : 6;
        a.period = o.optInt("period", 30);
        if (a.period < 10 || a.period > 240) a.period = 30;
        return a;
    }

    /** A stable identity used to detect duplicates on import. */
    public String identity() {
        return (issuer + "|" + account).toLowerCase();
    }
}
