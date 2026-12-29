package com.aegis.authenticator;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.AutoCompleteTextView;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.aegis.authenticator.backup.GoogleBackup;
import com.aegis.authenticator.crypto.Vault;
import com.aegis.authenticator.importparser.ImportParser;
import com.aegis.authenticator.model.Account;
import com.aegis.authenticator.totp.Totp;
import com.aegis.authenticator.ui.AccountAdapter;
import com.aegis.authenticator.ui.QrGenerator;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.android.material.tabs.TabLayout;
import com.google.zxing.integration.android.IntentIntegrator;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Aegis Authenticator — native Android UI controller.
 *
 * Hosts the lock screen (4-digit passcode) and the main app (live TOTP
 * codes, account management, QR scanning, encrypted backups, Google Drive
 * backup). No WebView: all rendering and crypto are native.
 */
public class MainActivity extends AppCompatActivity {

    private static final String PREFS = "aauth";
    public static final String KEY_THEME = "theme";
    public static final String KEY_AUTOLOCK = "autoLock";
    public static final String KEY_GDRIVE_CLIENT = "gdrive.clientId";
    public static final String KEY_GDRIVE_REFRESH = "gdrive.refreshToken";
    public static final String KEY_GDRIVE_EMAIL = "gdrive.email";
    public static final String KEY_GDRIVE_ACCESS = "gdrive.accessToken";
    public static final String KEY_GDRIVE_EXPIRES = "gdrive.expiresAt";

    private static final int RC_IMPORT_BACKUP = 1001;
    private static final int RC_IMPORT_CODES = 1002;

    private Vault vault;
    private boolean unlocked = false;
    private String sessionPasscode = "";
    private List<Account> accounts = new ArrayList<>();
    private String search = "";
    private boolean autoLock;
    private boolean darkTheme;
    private int failedAttempts = 0;

    private String gdriveClientId = "";
    private String gdriveRefreshToken = "";
    private String gdriveEmail = "";
    private String gdriveAccessToken = "";
    private long gdriveExpiresAt = 0;

    private AccountAdapter adapter;
    private Handler tickHandler;

    // Lock screen views
    private View lockScreen;
    private EditText digit1, digit2, digit3, digit4;
    private EditText digit5, digit6, digit7, digit8;
    private View passcodeGroup2;
    private TextView lockSubtitle, lockError;
    private MaterialButton lockSubmit, resetVaultBtn;

    // Main views
    private View app;
    private EditText searchView;
    private RecyclerView accountGrid;
    private TextView emptyState;
    private MaterialButton addBtn;
    private Toast toastObj;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        applyTheme();
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_root);

        lockScreen = findViewById(R.id.lockScreen);
        app = findViewById(R.id.app);

        digit1 = findViewById(R.id.digit1);
        digit2 = findViewById(R.id.digit2);
        digit3 = findViewById(R.id.digit3);
        digit4 = findViewById(R.id.digit4);
        digit5 = findViewById(R.id.digit5);
        digit6 = findViewById(R.id.digit6);
        digit7 = findViewById(R.id.digit7);
        digit8 = findViewById(R.id.digit8);
        passcodeGroup2 = findViewById(R.id.passcodeGroup2);
        lockSubtitle = findViewById(R.id.lockSubtitle);
        lockError = findViewById(R.id.lockError);
        lockSubmit = findViewById(R.id.lockSubmit);
        resetVaultBtn = findViewById(R.id.resetVaultBtn);

        searchView = findViewById(R.id.search);
        accountGrid = findViewById(R.id.accountGrid);
        emptyState = findViewById(R.id.emptyState);
        addBtn = findViewById(R.id.addBtn);

        vault = new Vault(getFilesDir());

        wireLockScreen();
        wireMainScreen();
        loadPrefs();
        tickHandler = new Handler(Looper.getMainLooper());

        if (vault.vaultExists()) {
            showLockScreen(false);
        } else {
            showLockScreen(true);
        }
    }

    // ===================== Lock screen =====================

    private void wireLockScreen() {
        wireDigit(digit1, digit2);
        wireDigit(digit2, digit3);
        wireDigit(digit3, digit4);
        wireDigit(digit4, null);
        wireDigit(digit5, digit6);
        wireDigit(digit6, digit7);
        wireDigit(digit7, digit8);
        wireDigit(digit8, null);

        lockSubmit.setOnClickListener((v) -> handleLockSubmit());
        resetVaultBtn.setOnClickListener((v) -> {
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.lock_delete_vault)
                    .setMessage(R.string.lock_delete_confirm)
                    .setPositiveButton(android.R.string.yes, (d, w) -> {
                        vault.destroyVault();
                        showLockScreen(true);
                    })
                    .setNegativeButton(android.R.string.no, null)
                    .show();
        });
    }

    private void wireDigit(EditText current, EditText next) {
        current.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                String val = s.toString().replaceAll("\\D", "").substring(0, 1);
                if (!val.equals(s.toString())) current.setText(val);
                if (!val.isEmpty() && next != null) {
                    next.requestFocus();
                    if (next.getText().length() > 0) next.setText("");
                }
            }
            @Override public void afterTextChanged(android.text.Editable s) {}
        });
        current.setOnKeyListener((v, keyCode, event) -> {
            if (keyCode == android.view.KeyEvent.KEYCODE_DEL
                    && current.getText().length() == 0 && next != null) {
                next.requestFocus();
            }
            return false;
        });
    }

    private String readPasscode(EditText d1, EditText d2, EditText d3, EditText d4) {
        return d1.getText().toString() + d2.getText().toString()
                + d3.getText().toString() + d4.getText().toString();
    }

    private void clearPasscode(EditText... digits) {
        for (EditText d : digits) d.setText("");
    }

    private void focusFirst(EditText... digits) {
        for (EditText d : digits) {
            if (d.getText().length() == 0) { d.requestFocus(); return; }
        }
        digits[digits.length - 1].requestFocus();
    }

    private void shake(EditText... digits) {
        for (EditText d : digits) {
            d.animate().translationX(-8f).setDuration(50).withEndAction(() ->
                    d.animate().translationX(8f).setDuration(100).withEndAction(() ->
                            d.animate().translationX(-5f).setDuration(100).withEndAction(() ->
                                    d.animate().translationX(0f).setDuration(100).start()))).start();
        }
    }

    private void showLockError(String msg) {
        lockError.setText(msg);
        lockError.setVisibility(View.VISIBLE);
    }

    private void hideLockError() {
        lockError.setVisibility(View.GONE);
    }

    private void showLockScreen(boolean creating) {
        unlocked = false;
        sessionPasscode = "";
        accounts.clear();
        stopTicking();
        app.setVisibility(View.GONE);
        lockScreen.setVisibility(View.VISIBLE);
        passcodeGroup2.setVisibility(creating ? View.VISIBLE : View.GONE);
        lockSubmit.setText(creating ? getString(R.string.lock_create) : getString(R.string.lock_unlock));
        lockSubtitle.setText(creating ? getString(R.string.lock_subtitle_create)
                : getString(R.string.lock_subtitle_unlock));
        resetVaultBtn.setVisibility(creating ? View.GONE : View.VISIBLE);
        hideLockError();
        clearPasscode(digit1, digit2, digit3, digit4);
        clearPasscode(digit5, digit6, digit7, digit8);
        focusFirst(digit1, digit2, digit3, digit4);
    }

    private void handleLockSubmit() {
        hideLockError();
        String passcode = readPasscode(digit1, digit2, digit3, digit4);
        boolean creating = !vault.vaultExists();

        if (!passcode.matches("\\d{4}")) {
            shake(digit1, digit2, digit3, digit4);
            showLockError(getString(R.string.lock_error_short));
            return;
        }

        if (creating) {
            String passcode2 = readPasscode(digit5, digit6, digit7, digit8);
            if (!passcode2.matches("\\d{4}")) {
                shake(digit5, digit6, digit7, digit8);
                showLockError(getString(R.string.lock_error_confirm));
                return;
            }
            if (!passcode.equals(passcode2)) {
                shake(digit5, digit6, digit7, digit8);
                showLockError(getString(R.string.lock_error_mismatch));
                return;
            }
            lockSubmit.setEnabled(false);
            lockSubmit.setText(getString(R.string.lock_creating));
            new Thread(() -> {
                try {
                    vault.createVault(passcode, new ArrayList<>());
                    runOnUiThread(() -> enterVault(passcode, new ArrayList<>()));
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        showLockError(getString(R.string.lock_error_create));
                        lockSubmit.setEnabled(true);
                        lockSubmit.setText(getString(R.string.lock_create));
                    });
                }
            }).start();
            return;
        }

        lockSubmit.setEnabled(false);
        lockSubmit.setText(getString(R.string.lock_unlocking));
        new Thread(() -> {
            try {
                List<Account> data = vault.unlockVault(passcode);
                failedAttempts = 0;
                sessionPasscode = passcode;
                runOnUiThread(() -> enterVault(passcode, data));
            } catch (Exception e) {
                failedAttempts++;
                long delay = Math.min(60L, (long) failedAttempts * failedAttempts + 1);
                try { Thread.sleep(delay * 1000); } catch (Exception ignored) {}
                runOnUiThread(() -> {
                    shake(digit1, digit2, digit3, digit4);
                    showLockError(failedAttempts >= 5
                            ? getString(R.string.lock_error_wrong) + " " + (30 * failedAttempts) + "s"
                            : getString(R.string.lock_error_wrong));
                    clearPasscode(digit1, digit2, digit3, digit4);
                    focusFirst(digit1, digit2, digit3, digit4);
                    lockSubmit.setEnabled(true);
                    lockSubmit.setText(getString(R.string.lock_unlock));
                });
            }
        }).start();
    }

    private void enterVault(String passcode, List<Account> data) {
        accounts = data;
        sessionPasscode = passcode;
        unlocked = true;
        lockScreen.setVisibility(View.GONE);
        app.setVisibility(View.VISIBLE);
        searchView.setText("");
        search = "";
        renderAccounts();
        startTicking();
    }

    private void doLock() {
        stopTicking();
        unlocked = false;
        showLockScreen(false);
        showToast(getString(R.string.vault_locked));
    }

    // ===================== Main screen =====================

    private void wireMainScreen() {
        adapter = new AccountAdapter(new ArrayList<>(), new AccountAdapter.Listener() {
            @Override public void onOpen(Account account) { openDetail(account); }
            @Override public void onCopy(Account account, String code) {
                if (code != null) {
                    copyToClipboard(code);
                    showToast(getString(R.string.code_copied));
                }
            }
        });
        accountGrid.setLayoutManager(new LinearLayoutManager(this));
        accountGrid.setAdapter(adapter);

        searchView.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                search = s == null ? "" : s.toString().trim().toLowerCase();
                renderAccounts();
            }
            @Override public void afterTextChanged(android.text.Editable s) {}
        });

        addBtn.setOnClickListener((v) -> openAddDialog(null));

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        toolbar.inflateMenu(R.menu.menu_main);
        toolbar.setNavigationOnClickListener((v) -> openBackupDialog());
        toolbar.setOnMenuItemClickListener((item) -> {
            if (item.getItemId() == R.id.menu_settings) {
                openSettings();
                return true;
            }
            return false;
        });
    }

    private void renderAccounts() {
        List<Account> filtered = new ArrayList<>();
        for (Account a : accounts) {
            if (search.isEmpty()
                    || (a.account != null && a.account.toLowerCase().contains(search))
                    || (a.issuer != null && a.issuer.toLowerCase().contains(search))) {
                filtered.add(a);
            }
        }
        adapter.update(filtered);
        emptyState.setVisibility(filtered.isEmpty() ? View.VISIBLE : View.GONE);
        accountGrid.setVisibility(filtered.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void startTicking() {
        stopTicking();
        tickHandler.post(this::tick);
    }

    private void stopTicking() {
        if (tickHandler != null) tickHandler.removeCallbacksAndMessages(null);
    }

    private void tick() {
        if (!unlocked) return;
        long now = System.currentTimeMillis();
        for (Account a : accounts) {
            try {
                a._code = Totp.generateTotp(a);
                a._secondsLeft = Totp.secondsLeft(now, a.period);
            } catch (Exception e) {
                a._code = "—";
                a._secondsLeft = null;
            }
        }
        adapter.notifyDataSetChanged();
        tickHandler.postDelayed(this::tick, 1000);
    }

    // ===================== Add / edit account =====================

    private void openAddDialog(Account existing) {
        View view = getLayoutInflater().inflate(R.layout.dialog_account, null);
        AlertDialog dialog = new MaterialAlertDialogBuilder(this).setView(view).create();

        TabLayout tabs = view.findViewById(R.id.tabs);
        View panelScan = view.findViewById(R.id.panelScan);
        View panelManual = view.findViewById(R.id.panelManual);
        View panelUri = view.findViewById(R.id.panelUri);
        TextView dialogTitle = view.findViewById(R.id.dialogTitle);
        TextView addError = view.findViewById(R.id.addError);

        dialogTitle.setText(existing != null ? getString(R.string.edit) : getString(R.string.add));

        tabs.addTab(tabs.newTab().setText(R.string.tab_scan));
        tabs.addTab(tabs.newTab().setText(R.string.tab_manual));
        tabs.addTab(tabs.newTab().setText(R.string.tab_uri));
        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(TabLayout.Tab t) {
                int i = t.getPosition();
                panelScan.setVisibility(i == 0 ? View.VISIBLE : View.GONE);
                panelManual.setVisibility(i == 1 ? View.VISIBLE : View.GONE);
                panelUri.setVisibility(i == 2 ? View.VISIBLE : View.GONE);
            }
            @Override public void onTabUnselected(TabLayout.Tab t) {}
            @Override public void onTabReselected(TabLayout.Tab t) {}
        });

        EditText manName = view.findViewById(R.id.manName);
        EditText manIssuer = view.findViewById(R.id.manIssuer);
        EditText manSecret = view.findViewById(R.id.manSecret);
        AutoCompleteTextView manAlgorithm = view.findViewById(R.id.manAlgorithm);
        AutoCompleteTextView manDigits = view.findViewById(R.id.manDigits);
        EditText manPeriod = view.findViewById(R.id.manPeriod);

        if (existing != null) {
            manName.setText(existing.account);
            manIssuer.setText(existing.issuer);
            manSecret.setText(existing.secret);
            manAlgorithm.setText(existing.algorithm);
            manDigits.setText(String.valueOf(existing.digits));
            manPeriod.setText(String.valueOf(existing.period));
        }

        manAlgorithm.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_list_item_1,
                new String[]{"SHA1", "SHA256", "SHA512"}));
        manDigits.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_list_item_1,
                new String[]{"6", "8"}));

        view.findViewById(R.id.manGenerate).setOnClickListener((v) ->
                manSecret.setText(Totp.generateSecret(20)));

        view.findViewById(R.id.scanStart).setOnClickListener((v) -> {
            dialog.dismiss();
            new IntentIntegrator(this).initiateScan();
        });

        view.findViewById(R.id.addConfirm).setOnClickListener((v) -> {
            String uri = ((EditText) view.findViewById(R.id.uriInput)).getText().toString().trim();
            Account created = null;
            int selected = tabs.getSelectedTabPosition();

            if (selected == 1) {
                String name = manName.getText().toString().trim();
                String issuer = manIssuer.getText().toString().trim();
                String secret = manSecret.getText().toString().trim();
                if (name.isEmpty() || secret.isEmpty()) {
                    addError.setVisibility(View.VISIBLE);
                    addError.setText(getString(R.string.lock_error_short));
                    return;
                }
                String algo = manAlgorithm.getText().toString().trim().isEmpty()
                        ? "SHA1" : manAlgorithm.getText().toString().trim();
                int digits = "8".equals(manDigits.getText().toString().trim()) ? 8 : 6;
                int period = parsePeriod(manPeriod.getText().toString().trim());
                created = new Account(issuer, name, secret, algo, digits, period);
            } else if (selected == 2) {
                if (uri.isEmpty()) {
                    addError.setVisibility(View.VISIBLE);
                    return;
                }
                created = Totp.parseOtpAuthUri(uri);
                if (created == null) {
                    addError.setVisibility(View.VISIBLE);
                    addError.setText("Invalid otpauth URI");
                    return;
                }
            }

            if (created == null) return;
            if (existing != null) {
                created.id = existing.id;
                replaceAccount(existing.id, created);
            } else {
                accounts.add(created);
            }
            persist();
            renderAccounts();
            dialog.dismiss();
        });

        view.findViewById(R.id.addCancel).setOnClickListener((v) -> dialog.dismiss());
        dialog.show();
    }

    private int parsePeriod(String s) {
        try {
            int n = Integer.parseInt(s);
            return (n >= 10 && n <= 240) ? n : 30;
        } catch (Exception e) {
            return 30;
        }
    }

    private void replaceAccount(String id, Account updated) {
        for (int i = 0; i < accounts.size(); i++) {
            if (accounts.get(i).id.equals(id)) {
                accounts.set(i, updated);
                return;
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        // QR scan result (IntentIntegrator).
        com.google.zxing.integration.android.IntentResult scanResult =
                IntentIntegrator.parseActivityResult(requestCode, resultCode, data);
        if (scanResult != null && scanResult.getContents() != null) {
            Account a = Totp.parseOtpAuthUri(scanResult.getContents());
            if (a != null) {
                accounts.add(a);
                persist();
                renderAccounts();
                showToast(getString(R.string.confirm_add));
            } else {
                showToast("Scanned value is not a valid otpauth URI");
            }
            return;
        }

        // Backup / codes file import.
        if (resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (uri == null) return;
        try {
            String text = readFileText(uri);
            if (requestCode == RC_IMPORT_BACKUP) {
                handleImportBackup(text);
            } else if (requestCode == RC_IMPORT_CODES) {
                handleImportCodes(text);
            }
        } catch (Exception e) {
            showToast(getString(R.string.toast_import_failed));
        }
    }

    // ===================== Detail / edit / delete =====================

    private void openDetail(Account account) {
        View view = getLayoutInflater().inflate(R.layout.dialog_detail, null);
        AlertDialog dialog = new MaterialAlertDialogBuilder(this).setView(view).create();

        ((TextView) view.findViewById(R.id.detailTitle)).setText(account.account);
        ((TextView) view.findViewById(R.id.detailCode)).setText(
                account._code == null ? "—" : account._code);
        ((TextView) view.findViewById(R.id.detailIssuer)).setText(
                account.issuer == null || account.issuer.isEmpty() ? "Unknown" : account.issuer);

        TextView secretView = view.findViewById(R.id.detailSecret);
        secretView.setText(account.secret.replaceAll(".", "•"));
        boolean[] revealed = {false};
        view.findViewById(R.id.toggleSecret).setOnClickListener((v) -> {
            revealed[0] = !revealed[0];
            secretView.setText(revealed[0] ? account.secret : account.secret.replaceAll(".", "•"));
        });

        ((TextView) view.findViewById(R.id.detailAlgorithm)).setText(
                account.algorithm + " · " + account.digits + " digits · " + account.period + "s");

        ImageView qrBox = view.findViewById(R.id.qrBox);
        Bitmap qr = QrGenerator.generate(Totp.buildOtpAuthUri(account), 600);
        if (qr != null) qrBox.setImageBitmap(qr);

        view.findViewById(R.id.copyCodeDetail).setOnClickListener((v) -> {
            if (account._code != null) {
                copyToClipboard(account._code);
                showToast(getString(R.string.code_copied));
            }
        });
        view.findViewById(R.id.editAccount).setOnClickListener((v) -> {
            dialog.dismiss();
            openAddDialog(account);
        });
        view.findViewById(R.id.deleteAccount).setOnClickListener((v) -> {
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.delete)
                    .setMessage(R.string.delete_account_confirm)
                    .setPositiveButton(android.R.string.yes, (d, w) -> {
                        accounts.remove(account);
                        persist();
                        renderAccounts();
                        dialog.dismiss();
                    })
                    .setNegativeButton(android.R.string.no, null)
                    .show();
        });

        dialog.show();
    }

    // ===================== Backup =====================

    private void openBackupDialog() {
        View view = getLayoutInflater().inflate(R.layout.dialog_backup, null);
        AlertDialog dialog = new MaterialAlertDialogBuilder(this).setView(view).create();

        view.findViewById(R.id.backupExport).setOnClickListener((v) -> { dialog.dismiss(); exportBackup(); });
        view.findViewById(R.id.backupImport).setOnClickListener((v) -> {
            dialog.dismiss();
            pickFile(RC_IMPORT_BACKUP);
        });
        view.findViewById(R.id.importCodes).setOnClickListener((v) -> {
            dialog.dismiss();
            pickFile(RC_IMPORT_CODES);
        });
        view.findViewById(R.id.backupClose).setOnClickListener((v) -> dialog.dismiss());
        dialog.show();
    }

    private void pickFile(int requestCode) {
        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
        intent.setType("*/*");
        startActivityForResult(intent, requestCode);
    }

    private void exportBackup() {
        try {
            JSONObject blob = vault.getVaultBlob();
            JSONObject export = new JSONObject();
            export.put("app", "aegis-authenticator");
            export.put("version", 1);
            export.put("exportedAt", new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'").format(new Date()));
            export.put("vault", blob);

            File file = new File(getExternalFilesDir(null),
                    "aegis-backup-" + new SimpleDateFormat("yyyy-MM-dd").format(new Date()) + ".json");
            try (FileOutputStream fos = new FileOutputStream(file)) {
                fos.write(export.toString(2).getBytes(StandardCharsets.UTF_8));
            }
            Intent share = new Intent(Intent.ACTION_SEND);
            share.setType("application/json");
            share.putExtra(Intent.EXTRA_STREAM, Uri.fromFile(file));
            share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(share, getString(R.string.backup_export)));
            showToast(getString(R.string.toast_backup_exported));
        } catch (Exception e) {
            showToast(getString(R.string.toast_backup_failed));
        }
    }

    private void handleImportBackup(String text) throws Exception {
        JSONObject parsed = new JSONObject(text);
        JSONObject backupVault = parsed.optJSONObject("vault") != null
                ? parsed.getJSONObject("vault") : parsed;

        View inputView = getLayoutInflater().inflate(R.layout.item_passcode_input, null);
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.backup_import)
                .setMessage("Enter your 4-digit passcode to import the backup:")
                .setView(inputView)
                .setPositiveButton(android.R.string.ok, (d, w) -> {
                    EditText input = inputView.findViewById(R.id.passcodeInput);
                    String passcode = input.getText().toString().trim();
                    if (!passcode.matches("\\d{4}")) {
                        showToast(getString(R.string.toast_import_passcode_invalid));
                        return;
                    }
                    try {
                        List<Account> imported = vault.importVaultBlob(passcode, backupVault);
                        accounts = imported;
                        enterVault(passcode, imported);
                        showToast(getString(R.string.toast_backup_imported));
                    } catch (Exception e) {
                        showToast(getString(R.string.toast_import_failed));
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void handleImportCodes(String text) {
        ImportParser.Result result = ImportParser.parseImportText(text);
        if (result.accounts.isEmpty()) {
            showToast(getString(R.string.toast_no_accounts_found));
            return;
        }
        Set<String> existing = new HashSet<>();
        for (Account a : accounts) existing.add(a.identity());
        List<Account> fresh = new ArrayList<>();
        for (Account a : result.accounts) {
            if (!existing.contains(a.identity())) fresh.add(a);
        }
        if (fresh.isEmpty()) {
            showToast(getString(R.string.toast_all_duplicates));
            return;
        }
        accounts.addAll(fresh);
        persist();
        renderAccounts();
        showToast(getString(R.string.toast_accounts_imported, fresh.size()));
    }

    private String readFileText(Uri uri) throws Exception {
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(getContentResolver().openInputStream(uri), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            return sb.toString();
        }
    }

    private void persist() {
        new Thread(() -> {
            try { vault.saveVault(sessionPasscode, accounts); } catch (Exception ignored) {}
        }).start();
    }

    // ===================== Settings =====================

    private void loadPrefs() {
        SharedPreferences p = getSharedPreferences(PREFS, MODE_PRIVATE);
        darkTheme = p.getBoolean(KEY_THEME, false);
        autoLock = p.getBoolean(KEY_AUTOLOCK, false);
        gdriveClientId = p.getString(KEY_GDRIVE_CLIENT, "");
        gdriveRefreshToken = p.getString(KEY_GDRIVE_REFRESH, "");
        gdriveEmail = p.getString(KEY_GDRIVE_EMAIL, "");
        gdriveAccessToken = p.getString(KEY_GDRIVE_ACCESS, "");
        gdriveExpiresAt = p.getLong(KEY_GDRIVE_EXPIRES, 0);
    }

    private void savePrefs() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean(KEY_THEME, darkTheme)
                .putBoolean(KEY_AUTOLOCK, autoLock)
                .putString(KEY_GDRIVE_CLIENT, gdriveClientId)
                .putString(KEY_GDRIVE_REFRESH, gdriveRefreshToken)
                .putString(KEY_GDRIVE_EMAIL, gdriveEmail)
                .putString(KEY_GDRIVE_ACCESS, gdriveAccessToken)
                .putLong(KEY_GDRIVE_EXPIRES, gdriveExpiresAt)
                .apply();
    }

    private void applyTheme() {
        setTheme(darkTheme ? R.style.Theme_Aegis_Dark : R.style.Theme_Aegis);
    }

    private void openSettings() {
        View view = getLayoutInflater().inflate(R.layout.dialog_settings, null);
        AlertDialog dialog = new MaterialAlertDialogBuilder(this).setView(view).create();

        SwitchMaterial themeToggle = view.findViewById(R.id.themeToggle);
        SwitchMaterial autoLockToggle = view.findViewById(R.id.autoLockToggle);
        themeToggle.setChecked(darkTheme);
        autoLockToggle.setChecked(autoLock);

        themeToggle.setOnCheckedChangeListener((b, checked) -> {
            darkTheme = checked;
            savePrefs();
            applyTheme();
            recreate();
        });
        autoLockToggle.setOnCheckedChangeListener((b, checked) -> {
            autoLock = checked;
            savePrefs();
        });

        TextView gdriveStatus = view.findViewById(R.id.gdriveStatus);
        MaterialButton gdriveConnect = view.findViewById(R.id.gdriveConnect);
        MaterialButton gdriveDisconnect = view.findViewById(R.id.gdriveDisconnect);
        renderGdriveStatus(gdriveStatus, gdriveConnect, gdriveDisconnect);

        view.findViewById(R.id.gdriveConnect).setOnClickListener((v) -> connectGoogle());
        view.findViewById(R.id.gdriveDisconnect).setOnClickListener((v) -> disconnectGoogle());
        view.findViewById(R.id.gdriveBackup).setOnClickListener((v) -> backupToGoogle());
        view.findViewById(R.id.gdriveRestore).setOnClickListener((v) -> restoreFromGoogle());
        view.findViewById(R.id.settingsClose).setOnClickListener((v) -> dialog.dismiss());
        dialog.show();
    }

    private void renderGdriveStatus(TextView status, MaterialButton connect, MaterialButton disconnect) {
        boolean connected = !gdriveEmail.isEmpty();
        status.setText(connected ? "Connected as " + gdriveEmail
                : getString(R.string.gdrive_status_not_connected));
        connect.setVisibility(connected ? View.GONE : View.VISIBLE);
        disconnect.setVisibility(connected ? View.VISIBLE : View.GONE);
    }

    // ===================== Google backup =====================

    private void connectGoogle() {
        if (!GoogleBackup.clientIdConfigured()) {
            showToast(getString(R.string.gdrive_not_configured));
            return;
        }
        try {
            String[] pair = GoogleBackup.buildPkcePair();
            String verifier = pair[0];
            String challenge = pair[1];
            String state = GoogleBackup.randomState();

            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                    .putString("oauth_state", state)
                    .putString("oauth_verifier", verifier)
                    .apply();

            gdriveClientId = GoogleBackup.CLIENT_ID;
            savePrefs();

            Intent browser = new Intent(Intent.ACTION_VIEW,
                    Uri.parse(GoogleBackup.buildAuthUrl(challenge, state)));
            startActivity(browser);
        } catch (Exception e) {
            showToast("Could not start Google sign-in");
        }
    }

    private void disconnectGoogle() {
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.gdrive_disconnect)
                .setMessage("Disconnect the Google account? Your Drive backup stays there, untouched.")
                .setPositiveButton(android.R.string.yes, (d, w) -> {
                    gdriveRefreshToken = "";
                    gdriveEmail = "";
                    gdriveAccessToken = "";
                    gdriveExpiresAt = 0;
                    savePrefs();
                    showToast("Google account disconnected");
                })
                .setNegativeButton(android.R.string.no, null)
                .show();
    }

    private String getGdriveAccessToken() throws Exception {
        if (gdriveAccessToken != null && !gdriveAccessToken.isEmpty()
                && System.currentTimeMillis() < gdriveExpiresAt) {
            return gdriveAccessToken;
        }
        if (gdriveRefreshToken == null || gdriveRefreshToken.isEmpty()) {
            throw new Exception("Not connected to Google");
        }
        JSONObject tokens = GoogleBackup.refreshAccessToken(gdriveRefreshToken);
        gdriveAccessToken = tokens.optString("access_token", "");
        long expiresIn = tokens.optLong("expires_in", 3600);
        gdriveExpiresAt = System.currentTimeMillis() + (expiresIn - 60) * 1000;
        String newRefresh = tokens.optString("refresh_token", "");
        if (!newRefresh.isEmpty()) gdriveRefreshToken = newRefresh;
        savePrefs();
        return gdriveAccessToken;
    }

    private void backupToGoogle() {
        new Thread(() -> {
            try {
                String token = getGdriveAccessToken();
                JSONObject blob = vault.getVaultBlob();
                GoogleBackup.backupToDrive(token, blob.toString());
                runOnUiThread(() -> showToast(getString(R.string.toast_vault_backed_up)));
            } catch (Exception e) {
                runOnUiThread(() -> showToast(getString(R.string.toast_backup_failed) + ": " + e.getMessage()));
            }
        }).start();
    }

    private void restoreFromGoogle() {
        new Thread(() -> {
            try {
                String token = getGdriveAccessToken();
                String text = GoogleBackup.restoreFromDrive(token);
                JSONObject parsed = new JSONObject(text);
                JSONObject backupBlob = parsed.optJSONObject("vault") != null
                        ? parsed.getJSONObject("vault") : parsed;

                runOnUiThread(() -> {
                    View inputView = getLayoutInflater().inflate(R.layout.item_passcode_input, null);
                    new MaterialAlertDialogBuilder(this)
                            .setTitle(R.string.gdrive_restore)
                            .setMessage("Enter your 4-digit passcode to restore the backup:")
                            .setView(inputView)
                            .setPositiveButton(android.R.string.ok, (d, w) -> {
                                EditText input = inputView.findViewById(R.id.passcodeInput);
                                String passcode = input.getText().toString().trim();
                                if (!passcode.matches("\\d{4}")) {
                                    showToast(getString(R.string.toast_import_passcode_invalid));
                                    return;
                                }
                                try {
                                    List<Account> imported = vault.importVaultBlob(passcode, backupBlob);
                                    accounts = imported;
                                    enterVault(passcode, imported);
                                    showToast("Vault restored from Google Drive");
                                } catch (Exception ex) {
                                    showToast(getString(R.string.toast_restore_failed));
                                }
                            })
                            .setNegativeButton(android.R.string.cancel, null)
                            .show();
                });
            } catch (Exception e) {
                runOnUiThread(() -> showToast(getString(R.string.toast_restore_failed) + ": " + e.getMessage()));
            }
        }).start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Pick up Google account details saved by OAuthCallbackActivity.
        SharedPreferences p = getSharedPreferences(PREFS, MODE_PRIVATE);
        String email = p.getString(KEY_GDRIVE_EMAIL, "");
        if (!email.isEmpty() && !email.equals(gdriveEmail)) {
            gdriveEmail = email;
            gdriveRefreshToken = p.getString(KEY_GDRIVE_REFRESH, gdriveRefreshToken);
            gdriveAccessToken = p.getString(KEY_GDRIVE_ACCESS, "");
            gdriveExpiresAt = p.getLong(KEY_GDRIVE_EXPIRES, 0);
            savePrefs();
            showToast("Connected to " + gdriveEmail);
        }
        String oauthError = p.getString("oauth_error", "");
        if (!oauthError.isEmpty()) {
            p.edit().remove("oauth_error").apply();
            showToast("Google sign-in failed: " + oauthError);
        }
        if (autoLock && unlocked && wasInBackground) {
            doLock();
        }
        wasInBackground = false;
    }

    private boolean wasInBackground = false;

    @Override
    protected void onPause() {
        wasInBackground = true;
        super.onPause();
    }

    // ===================== Helpers =====================

    private void copyToClipboard(String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("code", text));
    }

    private void showToast(String msg) {
        if (toastObj != null) toastObj.cancel();
        toastObj = Toast.makeText(this, msg, Toast.LENGTH_SHORT);
        toastObj.show();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        stopTicking();
    }
}
