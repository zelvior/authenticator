package com.aegis.authenticator.crypto;

import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Vault cryptography — JCE only (no WebView, no Web Crypto).
 *
 * The 4-digit passcode is never stored; a PBKDF2-derived AES-GCM key
 * encrypts the entire vault blob. Because a passcode has only 10,000
 * possible values, the PBKDF2 work factor is deliberately high to make
 * offline brute-forcing the stored blob impractical.
 *
 * The wire format is identical to the web app's { salt, iv, data } blob so
 * backups remain interchangeable.
 */
public final class Crypto {

    // Matches the web app. A passcode has only 10,000 values, so the work
    // factor must be high to resist offline brute force of the stored blob.
    private static final int PBKDF2_ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final String PBKDF2_ALGO = "PBKDF2WithHmacSHA256";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64E = Base64.getEncoder();
    private static final Base64.Decoder B64D = Base64.getDecoder();

    private Crypto() {}

    /** The stored blob shape: { salt, iv, data } as Base64 strings. */
    public static class Blob {
        public String salt;
        public String iv;
        public String data;

        public Blob(String salt, String iv, String data) {
            this.salt = salt;
            this.iv = iv;
            this.data = data;
        }
    }

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    /** Derive an AES-GCM key from a passcode and salt bytes. */
    public static SecretKeySpec deriveKey(String passcode, byte[] salt) throws Exception {
        char[] chars = passcode.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, PBKDF2_ITERATIONS, 256);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGO);
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
            java.util.Arrays.fill(chars, '\0');
        }
    }

    /** Encrypt a plaintext string. Returns a { salt, iv, data } blob. */
    public static Blob encrypt(String passcode, String plaintext) throws Exception {
        byte[] salt = randomBytes(SALT_BYTES);
        byte[] iv = randomBytes(IV_BYTES);
        SecretKeySpec key = deriveKey(passcode, salt);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes("UTF-8"));
        return new Blob(B64E.encodeToString(salt), B64E.encodeToString(iv),
                B64E.encodeToString(ciphertext));
    }

    /**
     * Decrypt a { salt, iv, data } blob. Throws on a wrong passcode — the
     * AES-GCM authentication tag check fails.
     */
    public static String decrypt(String passcode, Blob blob) throws Exception {
        byte[] salt = B64D.decode(blob.salt);
        byte[] iv = B64D.decode(blob.iv);
        byte[] data = B64D.decode(blob.data);
        SecretKeySpec key = deriveKey(passcode, salt);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plaintext = cipher.doFinal(data);
        return new String(plaintext, "UTF-8");
    }
}
