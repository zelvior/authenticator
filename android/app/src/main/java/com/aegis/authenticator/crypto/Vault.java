package com.aegis.authenticator.crypto;

import com.aegis.authenticator.model.Account;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * Vault persistence — the encrypted blob lives in a file and never contains
 * plaintext secrets. The wire format is identical to the web app so backups
 * remain interchangeable.
 */
public final class Vault {

    private static final String STORAGE_FILE = "vault.json";

    private final File file;

    public Vault(File filesDir) {
        this.file = new File(filesDir, STORAGE_FILE);
    }

    public boolean vaultExists() {
        return file.exists();
    }

    /** Create a brand-new encrypted vault with the given 4-digit passcode. */
    public Crypto.Blob createVault(String passcode, List<Account> accounts) throws Exception {
        Crypto.Blob blob = Crypto.encrypt(passcode, serialize(accounts));
        write(blob);
        return blob;
    }

    /** Attempt to unlock. Throws on a wrong passcode. */
    public List<Account> unlockVault(String passcode) throws Exception {
        String raw = readRaw();
        if (raw == null) throw new Exception("No vault exists");
        Crypto.Blob blob = parseBlob(raw);
        String json = Crypto.decrypt(passcode, blob);
        return deserialize(json);
    }

    /** Re-encrypt and persist the current accounts. */
    public Crypto.Blob saveVault(String passcode, List<Account> accounts) throws Exception {
        Crypto.Blob blob = Crypto.encrypt(passcode, serialize(accounts));
        write(blob);
        return blob;
    }

    /** The blob as stored — this is exactly what a backup file contains. */
    public JSONObject getVaultBlob() throws Exception {
        String raw = readRaw();
        if (raw == null) return null;
        Crypto.Blob blob = parseBlob(raw);
        JSONObject o = new JSONObject();
        o.put("salt", blob.salt);
        o.put("iv", blob.iv);
        o.put("data", blob.data);
        return o;
    }

    /** Import a backup blob (must match the current passcode). */
    public List<Account> importVaultBlob(String passcode, JSONObject blob) throws Exception {
        Crypto.Blob c = new Crypto.Blob(blob.getString("salt"),
                blob.getString("iv"), blob.getString("data"));
        String json = Crypto.decrypt(passcode, c); // throws if passcode wrong
        // Persist the imported blob verbatim so the on-device vault matches.
        JSONObject stored = new JSONObject();
        stored.put("salt", c.salt);
        stored.put("iv", c.iv);
        stored.put("data", c.data);
        Files.write(file.toPath(), stored.toString().getBytes(StandardCharsets.UTF_8));
        return deserialize(json);
    }

    public void destroyVault() {
        if (file.exists()) file.delete();
    }

    // ---- serialization helpers ----

    private static String serialize(List<Account> accounts) throws Exception {
        JSONObject root = new JSONObject();
        root.put("version", 1);
        JSONArray arr = new JSONArray();
        for (Account a : accounts) arr.put(a.toJson());
        root.put("accounts", arr);
        return root.toString();
    }

    private static List<Account> deserialize(String json) throws Exception {
        JSONObject root = new JSONObject(json);
        JSONArray arr = root.optJSONArray("accounts");
        List<Account> list = new ArrayList<>();
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                list.add(Account.fromJson(arr.getJSONObject(i)));
            }
        }
        return list;
    }

    private static Crypto.Blob parseBlob(String raw) throws Exception {
        JSONObject o = new JSONObject(raw);
        return new Crypto.Blob(o.getString("salt"), o.getString("iv"), o.getString("data"));
    }

    private void write(Crypto.Blob blob) throws IOException {
        JSONObject o = new JSONObject();
        o.put("salt", blob.salt);
        o.put("iv", blob.iv);
        o.put("data", blob.data);
        Files.write(file.toPath(), o.toString().getBytes(StandardCharsets.UTF_8));
    }

    private String readRaw() throws IOException {
        if (!file.exists()) return null;
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    }
}
