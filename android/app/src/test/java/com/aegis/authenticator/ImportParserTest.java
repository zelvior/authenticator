package com.aegis.authenticator;

import com.aegis.authenticator.importparser.ImportParser;
import com.aegis.authenticator.model.Account;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** Import parsing tests — otpauth URIs, GA text, CSV, JSON. */
public class ImportParserTest {

    @Test
    public void parsesOtpAuthUris() {
        String text = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n"
                + "otpauth://totp/Google:bob?secret=GEZDGNBVGY3TQOJQ&issuer=Google&algorithm=SHA256&digits=8";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(2, r.accounts.size());
        assertEquals("GitHub", r.accounts.get(0).issuer);
        assertEquals("alice", r.accounts.get(0).account);
        assertEquals("SHA256", r.accounts.get(1).algorithm);
        assertEquals(8, r.accounts.get(1).digits);
    }

    @Test
    public void parsesGoogleAuthenticatorText() {
        String text = "GitHub:alice,JBSWY3DPEHPK3PXP\nGoogle:bob,GEZDGNBVGY3TQOJQ";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(2, r.accounts.size());
        assertEquals("GitHub:alice", r.accounts.get(0).account);
        assertEquals("JBSWY3DPEHPK3PXP", r.accounts.get(0).secret);
        assertEquals("SHA1", r.accounts.get(0).algorithm);
        assertEquals(6, r.accounts.get(0).digits);
    }

    @Test
    public void parsesCsv() {
        String text = "name,issuer,secret\n"
                + "alice,GitHub,JBSWY3DPEHPK3PXP\n"
                + "bob,Google,GEZDGNBVGY3TQOJQ";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(2, r.accounts.size());
        assertEquals("alice", r.accounts.get(0).account);
        assertEquals("GitHub", r.accounts.get(0).issuer);
    }

    @Test
    public void parsesJsonArray() {
        String text = "[{\"name\":\"alice\",\"issuer\":\"GitHub\",\"secret\":\"JBSWY3DPEHPK3PXP\"},"
                + "{\"name\":\"bob\",\"issuer\":\"Google\",\"secret\":\"GEZDGNBVGY3TQOJQ\"}]";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(2, r.accounts.size());
        assertEquals("alice", r.accounts.get(0).account);
    }

    @Test
    public void parsesJsonWithOtpauthUri() {
        String text = "[{\"otpauth\":\"otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\"}]";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(1, r.accounts.size());
        assertEquals("GitHub", r.accounts.get(0).issuer);
    }

    @Test
    public void emptyInput() {
        ImportParser.Result r = ImportParser.parseImportText("");
        assertEquals(0, r.accounts.size());
        assertEquals(0, r.skipped);
    }

    @Test
    public void skipsInvalidLines() {
        String text = "garbage line\n"
                + "GitHub:alice,JBSWY3DPEHPK3PXP\n"
                + "shortsecret,ABC";
        ImportParser.Result r = ImportParser.parseImportText(text);
        assertEquals(1, r.accounts.size());
        assertTrue(r.skipped >= 1);
    }
}
