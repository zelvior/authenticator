package com.aegis.authenticator;

import com.aegis.authenticator.crypto.Crypto;
import com.aegis.authenticator.crypto.Vault;
import com.aegis.authenticator.model.Account;

import org.json.JSONObject;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Vault encryption smoke test — create/unlock/save/import round-trips. */
public class VaultTest {

    private File tempDir;
    private Vault vault;

    private void setUp() throws Exception {
        tempDir = Files.createTempDirectory("aauth-vault").toFile();
        vault = new Vault(tempDir);
    }

    private List<Account> sampleAccounts() {
        List<Account> list = new ArrayList<>();
        list.add(new Account("GitHub", "alice", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30));
        list.add(new Account("Google", "bob", "GEZDGNBVGY3TQOJQ", "SHA256", 8, 60));
        return list;
    }

    private String readStoredFile() throws Exception {
        File f = new File(tempDir, "vault.json");
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    @Test
    public void createAndUnlock() throws Exception {
        setUp();
        assertFalse(vault.vaultExists());

        vault.createVault("1234", sampleAccounts());
        assertTrue(vault.vaultExists());

        List<Account> data = vault.unlockVault("1234");
        assertEquals(2, data.size());
        assertEquals("JBSWY3DPEHPK3PXP", data.get(0).secret);
    }

    @Test
    public void rawStorageHasNoPlaintext() throws Exception {
        setUp();
        vault.createVault("1234", sampleAccounts());

        // The stored file must not contain plaintext secrets or the passcode.
        String raw = readStoredFile();
        assertFalse(raw.contains("JBSWY3DPEHPK3PXP"));
        assertFalse(raw.contains("alice"));
        assertFalse(raw.contains("1234"));
    }

    @Test
    public void wrongPasscodeThrows() throws Exception {
        setUp();
        vault.createVault("1234", sampleAccounts());
        assertThrows(Exception.class, () -> vault.unlockVault("9999"));
    }

    @Test
    public void saveRoundTrip() throws Exception {
        setUp();
        vault.createVault("1234", sampleAccounts());
        List<Account> one = new ArrayList<>();
        one.add(sampleAccounts().get(0));
        vault.saveVault("1234", one);

        List<Account> reloaded = vault.unlockVault("1234");
        assertEquals(1, reloaded.size());
        assertEquals("alice", reloaded.get(0).account);
    }

    @Test
    public void backupImportRoundTrip() throws Exception {
        setUp();
        vault.createVault("1234", sampleAccounts());
        JSONObject blob = vault.getVaultBlob();
        assertNotNull(blob);

        // Simulate restoring into a fresh device.
        Vault fresh = new Vault(Files.createTempDirectory("aauth-fresh").toFile());
        List<Account> imported = fresh.importVaultBlob("1234", blob);
        assertEquals(2, imported.size());
        assertEquals("alice", imported.get(0).account);
        assertTrue(fresh.vaultExists());
    }

    @Test
    public void destroyVault() throws Exception {
        setUp();
        vault.createVault("1234", sampleAccounts());
        vault.destroyVault();
        assertFalse(vault.vaultExists());
    }

    @Test
    public void cryptoBlobShape() throws Exception {
        // The wire format must stay { salt, iv, data } for backup compatibility.
        Crypto.Blob blob = Crypto.encrypt("1234", "hello");
        assertNotNull(blob.salt);
        assertNotNull(blob.iv);
        assertNotNull(blob.data);
        assertEquals("hello", Crypto.decrypt("1234", blob));
        assertThrows(Exception.class, () -> Crypto.decrypt("0000", blob));
    }
}
