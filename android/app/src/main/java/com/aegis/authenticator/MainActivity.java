package com.aegis.authenticator;

import android.annotation.SuppressLint;
import android.content.res.AssetManager;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.webkit.ConsoleMessage;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.webkit.WebViewAssetLoader;

/**
 * Hosts the Aegis web app in a WebView.
 *
 * The whole site is served from a virtual https://appassets.androidplatform.net
 * origin via WebViewAssetLoader, which keeps the page a secure context (Web
 * Crypto works) and allows ES module imports (file:// would block them with
 * CORS). Web assets live in the APK's assets/ folder and are exposed under
 * the /assets/ path handler.
 *
 * We use a custom PathHandler instead of the stock AssetsPathHandler because
 * AssetsPathHandler can serve .js with the wrong MIME type (e.g.
 * application/octet-stream) on some Android versions. A wrong MIME type makes
 * the browser refuse to execute the ES module entry point, so initApp() never
 * runs, every screen stays hidden, and the app shows a blank white screen.
 * Mapping extensions explicitly guarantees .js is always text/javascript.
 */
public class MainActivity extends android.app.Activity {

    private static final String ASSETS_PATH = "/assets/";
    private static final String TAG = "Aegis";

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .addPathHandler(ASSETS_PATH, new AssetsHandler(this))
                .build();

        WebView webView = new WebView(this);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return assetLoader.shouldInterceptRequest(request.getUrl());
            }
        });

        // Forward browser console output to logcat so JS errors are visible
        // during debugging instead of failing silently on a blank screen.
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(ConsoleMessage message) {
                Log.i(TAG, "console: " + message.message() + " @ " + message.lineNumber());
                return true;
            }
        });

        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDatabaseEnabled(true);
        webView.getSettings().setAllowFileAccess(false);
        webView.getSettings().setAllowContentAccess(false);

        webView.loadUrl("https://appassets.androidplatform.net/assets/index.html");
        setContentView(webView);
    }

    /**
     * Serves APK assets with explicit, correct MIME types. The stock
     * AssetsPathHandler relies on MimeTypeMap, which can return the wrong type
     * for .js on some devices — breaking ES module execution and leaving a
     * blank white screen. We map each extension explicitly.
     */
    private static class AssetsHandler implements WebViewAssetLoader.PathHandler {
        private final AssetManager assets;

        AssetsHandler(android.app.Activity activity) {
            this.assets = activity.getAssets();
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(Uri uri) {
            String path = uri.getPath();
            if (path == null || !path.startsWith(ASSETS_PATH)) {
                return null;
            }
            String assetPath = path.substring(ASSETS_PATH.length());
            try {
                return new WebResourceResponse(mimeType(assetPath), "UTF-8", assets.open(assetPath));
            } catch (Exception e) {
                return null;
            }
        }

        private static String mimeType(String path) {
            String lower = path.toLowerCase();
            if (lower.endsWith(".html") || lower.endsWith(".htm")) return "text/html";
            if (lower.endsWith(".css")) return "text/css";
            if (lower.endsWith(".js")) return "text/javascript";
            if (lower.endsWith(".json")) return "application/json";
            if (lower.endsWith(".png")) return "image/png";
            if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
            if (lower.endsWith(".svg")) return "image/svg+xml";
            if (lower.endsWith(".ico")) return "image/x-icon";
            if (lower.endsWith(".woff2")) return "font/woff2";
            if (lower.endsWith(".woff")) return "font/woff";
            return "application/octet-stream";
        }
    }
}
