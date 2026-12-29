package com.aegis.authenticator;

import android.annotation.SuppressLint;
import android.os.Bundle;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.webkit.WebViewAssetLoader;

/**
 * Hosts the Aegis web app in a WebView.
 *
 * The whole site is served from a virtual https://appassets.android.com origin
 * via WebViewAssetLoader, which keeps the page a secure context (Web Crypto
 * works) and allows ES module imports (file:// would block them with CORS).
 */
public class MainActivity extends android.app.Activity {

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .addHandler("/", new WebViewAssetLoader.AssetsHandler(this, ""))
                .build();

        WebView webView = new WebView(this);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return assetLoader.shouldInterceptRequest(request.getUrl());
            }
        });

        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDatabaseEnabled(true);
        webView.getSettings().setAllowFileAccess(false);
        webView.getSettings().setAllowContentAccess(false);

        webView.loadUrl("https://appassets.android.com/");
        setContentView(webView);
    }
}
