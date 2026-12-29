package com.aegis.authenticator.backup;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Google account backup — OAuth 2.0 (PKCE) + Google Drive.
 *
 * No backend: the app talks to Google directly. PKCE keeps it a public
 * client (no secret). The drive.file scope only sees files the app itself
 * created, and the uploaded vault is encrypted with the user's passcode, so
 * Google cannot read the secrets.
 */
public final class GoogleBackup {

    private static final String AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
    private static final String TOKEN_URL = "https://oauth2.googleapis.com/token";
    private static final String DRIVE_URL = "https://www.googleapis.com/drive/v3";
    private static final String USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo";

    public static final String SCOPES =
            "openid email profile https://www.googleapis.com/auth/drive.file";
    public static final String BACKUP_FILENAME = "aegis-backup.json";

    /**
     * OAuth Client ID — set once by the developer, baked into the app so the
     * end user gets one-click connect (no pasting). Create a "Web application"
     * OAuth client in Google Cloud Console and register the redirect URI:
     *   https://appassets.androidplatform.net/
     * Then replace the placeholder below.
     */
    public static final String CLIENT_ID = "YOUR_CLIENT_ID.apps.googleusercontent.com";

    /** True when the app still ships with the unconfigured placeholder. */
    public static boolean clientIdConfigured() {
        return CLIENT_ID != null && !CLIENT_ID.startsWith("YOUR_CLIENT_ID");
    }

    /** The exact redirect URI registered in the OAuth client (intercepted by the app). */
    public static final String REDIRECT_URI = "https://appassets.androidplatform.net/";

    private static final SecureRandom RANDOM = new SecureRandom();

    private GoogleBackup() {}

    // ---- PKCE + auth URL ----

    public static String buildAuthUrl(String challenge, String state) {
        String params = "response_type=code"
                + "&client_id=" + enc(CLIENT_ID)
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&scope=" + enc(SCOPES)
                + "&state=" + enc(state)
                + "&code_challenge=" + enc(challenge)
                + "&code_challenge_method=S256"
                + "&prompt=consent"
                + "&access_type=offline";
        return AUTH_URL + "?" + params;
    }

    /** PKCE pair: random verifier + its S256 challenge. */
    public static String[] buildPkcePair() throws Exception {
        String verifier = base64Url(randomBytes(48));
        String challenge = base64Url(sha256(verifier.getBytes(StandardCharsets.UTF_8)));
        return new String[]{ verifier, challenge };
    }

    public static String randomState() {
        return base64Url(randomBytes(16));
    }

    // ---- token endpoint ----

    /** Exchange the authorization code for tokens (PKCE). */
    public static JSONObject exchangeCode(String code, String verifier) throws Exception {
        String body = "code=" + enc(code)
                + "&client_id=" + enc(CLIENT_ID)
                + "&code_verifier=" + enc(verifier)
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&grant_type=authorization_code";
        return tokenRequest(body);
    }

    /** Exchange a refresh token for a fresh access token. */
    public static JSONObject refreshAccessToken(String refreshToken) throws Exception {
        String body = "refresh_token=" + enc(refreshToken)
                + "&client_id=" + enc(CLIENT_ID)
                + "&grant_type=refresh_token";
        return tokenRequest(body);
    }

    /** Fetch the signed-in user's email. */
    public static String getUserEmail(String accessToken) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(USERINFO_URL).openConnection();
        conn.setRequestMethod("GET");
        conn.setRequestProperty("Authorization", "Bearer " + accessToken);
        int code = conn.getResponseCode();
        String resp = readBody(code < 400 ? conn.getInputStream() : conn.getErrorStream());
        if (code >= 400) throw new Exception("Could not read Google account (" + code + ")");
        return new JSONObject(resp).getString("email");
    }

    private static JSONObject tokenRequest(String body) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(TOKEN_URL).openConnection();
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        }
        int status = conn.getResponseCode();
        String resp = readBody(status < 400 ? conn.getInputStream() : conn.getErrorStream());
        if (status >= 400) {
            String msg = "Google token error (" + status + ")";
            try { msg = new JSONObject(resp).optString("error_description", msg); }
            catch (Exception ignored) {}
            throw new Exception(msg);
        }
        return new JSONObject(resp);
    }

    // ---- Drive ----

    /** List app-created files (drive.file scope sees only these). */
    private static String findBackupId(String accessToken) throws Exception {
        String url = DRIVE_URL + "/files?spaces=appFolder&pageSize=100&fields=files(id,name)";
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setRequestMethod("GET");
        conn.setRequestProperty("Authorization", "Bearer " + accessToken);
        int status = conn.getResponseCode();
        String resp = readBody(status < 400 ? conn.getInputStream() : conn.getErrorStream());
        if (status >= 400) throw driveError(status, resp);
        org.json.JSONArray files = new JSONObject(resp).optJSONArray("files");
        if (files != null) {
            for (int i = 0; i < files.length(); i++) {
                JSONObject f = files.getJSONObject(i);
                if (BACKUP_FILENAME.equals(f.optString("name"))) return f.getString("id");
            }
        }
        return null;
    }

    /** Upload (or replace) the encrypted backup under a fixed name. */
    public static void backupToDrive(String accessToken, String content) throws Exception {
        String id = findBackupId(accessToken);
        if (id != null) {
            HttpURLConnection conn = (HttpURLConnection)
                    new URL(DRIVE_URL + "/files/" + id + "?uploadType=media").openConnection();
            conn.setRequestMethod("PATCH");
            conn.setRequestProperty("Authorization", "Bearer " + accessToken);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setDoOutput(true);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(content.getBytes(StandardCharsets.UTF_8));
            }
            int status = conn.getResponseCode();
            if (status >= 400) throw driveError(status, readBody(conn.getErrorStream()));
            return;
        }
        // Multipart upload to create the file.
        String boundary = "aauth" + base64Url(randomBytes(12));
        String metadata = "{\"name\":\"" + BACKUP_FILENAME + "\"}";
        String multipart = "--" + boundary + "\r\n"
                + "Content-Type: application/json; charset=UTF-8\r\n\r\n"
                + metadata + "\r\n"
                + "--" + boundary + "\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + content + "\r\n"
                + "--" + boundary + "--";
        HttpURLConnection conn = (HttpURLConnection)
                new URL(DRIVE_URL + "/upload/drive/v3/files?uploadType=multipart").openConnection();
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Authorization", "Bearer " + accessToken);
        conn.setRequestProperty("Content-Type", "multipart/related; boundary=" + boundary);
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(multipart.getBytes(StandardCharsets.UTF_8));
        }
        int status = conn.getResponseCode();
        if (status >= 400) throw driveError(status, readBody(conn.getErrorStream()));
    }

    /** Download the encrypted backup blob. */
    public static String restoreFromDrive(String accessToken) throws Exception {
        String id = findBackupId(accessToken);
        if (id == null) throw new Exception("No backup found in this Google account");
        HttpURLConnection conn = (HttpURLConnection)
                new URL(DRIVE_URL + "/files/" + id + "?alt=media").openConnection();
        conn.setRequestMethod("GET");
        conn.setRequestProperty("Authorization", "Bearer " + accessToken);
        int status = conn.getResponseCode();
        if (status >= 400) throw driveError(status, readBody(conn.getErrorStream()));
        return readBody(conn.getInputStream());
    }

    // ---- HTTP + encoding helpers ----

    private static Exception driveError(int status, String resp) {
        String msg = "Drive error (" + status + ")";
        try {
            JSONObject o = new JSONObject(resp);
            JSONObject err = o.optJSONObject("error");
            if (err != null) msg = err.optString("message", msg);
        } catch (Exception ignored) {}
        return new Exception(msg);
    }

    private static String readBody(InputStream is) throws Exception {
        if (is == null) return "";
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
        }
        return sb.toString();
    }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String enc(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }
}
