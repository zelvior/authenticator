package com.aegis.authenticator;

import com.aegis.authenticator.model.Account;
import com.aegis.authenticator.totp.Totp;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** TOTP engine tests — RFC 6238 / RFC 4648. */
public class TotpTest {

    @Test
    public void base32RoundTrip() throws Exception {
        byte[] data = {0x01, 0x02, 0x03, 0x04, 0x05};
        String enc = Totp.base32Encode(data);
        byte[] dec = Totp.base32Decode(enc);
        assertEquals(5, dec.length);
        for (int i = 0; i < data.length; i++) assertEquals(data[i], dec[i]);
    }

    @Test
    public void base32KnownVector() throws Exception {
        // "JBSWY3DPEHPK3PXP" is the classic test secret.
        byte[] dec = Totp.base32Decode("JBSWY3DPEHPK3PXP");
        assertEquals(10, dec.length);
    }

    @Test
    public void totpMatchesRfcExample() throws Exception {
        // RFC 6238 SHA-1 test secret (Base32 of the 20-byte seed "12345678901234567890").
        byte[] secret = Totp.base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        // RFC 6238 test time is 59s, SHA-1, 8 digits -> 94287082
        String code = Totp.generateTotp(secret, 59_000L, 30, 8, "SHA1");
        assertEquals("94287082", code);
    }

    @Test
    public void totpSha256MatchesRfc() throws Exception {
        // RFC 6238 SHA-256 test secret (32-byte seed).
        byte[] secret = Totp.base32Decode(
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA");
        // RFC 6238 test time is 59s, SHA-256, 8 digits -> 46119246
        String code = Totp.generateTotp(secret, 59_000L, 30, 8, "SHA256");
        assertEquals("46119246", code);
    }

    @Test
    public void totpSha512MatchesRfc() throws Exception {
        // RFC 6238 SHA-512 test secret (64-byte seed).
        byte[] secret = Totp.base32Decode(
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
                        + "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA");
        // RFC 6238 test time is 59s, SHA-512, 8 digits -> 90693936
        String code = Totp.generateTotp(secret, 59_000L, 30, 8, "SHA512");
        assertEquals("90693936", code);
    }

    @Test
    public void secondsLeftRollover() {
        assertEquals(30, Totp.secondsLeft(0L, 30));
        assertEquals(15, Totp.secondsLeft(15_000L, 30));
        assertEquals(1, Totp.secondsLeft(29_000L, 30));
    }

    @Test
    public void buildAndParseOtpAuthUri() throws Exception {
        Account a = new Account("GitHub", "alice", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30);
        String uri = Totp.buildOtpAuthUri(a);
        assertTrue(uri.startsWith("otpauth://totp/"));

        Account parsed = Totp.parseOtpAuthUri(uri);
        assertNotNull(parsed);
        assertEquals("GitHub", parsed.issuer);
        assertEquals("alice", parsed.account);
        assertEquals("JBSWY3DPEHPK3PXP", parsed.secret);
        assertEquals("SHA1", parsed.algorithm);
        assertEquals(6, parsed.digits);
        assertEquals(30, parsed.period);
    }

    @Test
    public void parseOtpAuthRejectsInvalid() {
        assertNull(Totp.parseOtpAuthUri("https://example.com"));
        assertNull(Totp.parseOtpAuthUri("otpauth://hotp/label?secret=ABC"));
        assertNull(Totp.parseOtpAuthUri("otpauth://totp/label?secret=short"));
    }

    @Test
    public void generateSecretIsBase32() {
        String s = Totp.generateSecret(20);
        assertTrue(s.matches("[A-Z2-7]+"));
        assertEquals(32, s.length()); // 20 bytes -> 32 base32 chars
    }
}
