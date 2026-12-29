package com.aegis.authenticator;

import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;

import androidx.appcompat.app.AppCompatActivity;

import com.aegis.authenticator.backup.GoogleBackup;

import org.json.JSONObject;

/**
 * Intercepts the Google OAuth PKCE redirect
 * (https://appassets.androidplatform.net/?...).
 *
 * Exchanges the authorization code for tokens (on a background thread),
 * saves them to preferences, and MainActivity picks them up in onResume.
 */
public class OAuthCallbackActivity extends AppCompatActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handle(intent);
    }

    private void handle(Intent intent) {
        Uri uri = intent.getData();
        if (uri == null) {
            finishAffinity();
            return;
        }

        String code = uri.getQueryParameter("code");
        String state = uri.getQueryParameter("state");
        String error = uri.getQueryParameter("error");

        SharedPreferences prefs = getSharedPreferences("aauth", MODE_PRIVATE);
        SharedPreferences.Editor ed = prefs.edit();
        String expectedState = prefs.getString("oauth_state", "");
        String verifier = prefs.getString("oauth_verifier", "");

        if (error != null || code == null || state == null
                || !state.equals(expectedState) || verifier.isEmpty()) {
            ed.putString("oauth_error", error == null ? "Invalid OAuth response" : error);
            ed.remove("oauth_state");
            ed.remove("oauth_verifier");
            ed.apply();
            finishAffinity();
            return;
        }

        // Network call — run off the main thread.
        new Thread(() -> {
            try {
                JSONObject tokens = GoogleBackup.exchangeCode(code, verifier);
                ed.putString(MainActivity.KEY_GDRIVE_ACCESS, tokens.optString("access_token", ""));
                long expiresIn = tokens.optLong("expires_in", 3600);
                ed.putLong(MainActivity.KEY_GDRIVE_EXPIRES,
                        System.currentTimeMillis() + (expiresIn - 60) * 1000);
                String refreshToken = tokens.optString("refresh_token", "");
                if (!refreshToken.isEmpty()) {
                    ed.putString(MainActivity.KEY_GDRIVE_REFRESH, refreshToken);
                }
                String accessToken = tokens.optString("access_token", "");
                if (!accessToken.isEmpty()) {
                    try {
                        String email = GoogleBackup.getUserEmail(accessToken);
                        if (email != null) ed.putString(MainActivity.KEY_GDRIVE_EMAIL, email);
                    } catch (Exception ignored) {
                    }
                }
            } catch (Exception e) {
                ed.putString("oauth_error", e.getMessage());
            }
            ed.remove("oauth_state");
            ed.remove("oauth_verifier");
            ed.apply();
            finishAffinity();
        }).start();
    }
}
