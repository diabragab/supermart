package com.bm.supermarket;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.os.CancellationSignal;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.provider.MediaStore;
import androidx.core.content.FileProvider;
import java.io.File;
import androidx.credentials.Credential;
import androidx.credentials.CredentialManager;
import androidx.credentials.CredentialManagerCallback;
import androidx.credentials.CustomCredential;
import androidx.credentials.GetCredentialRequest;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.exceptions.GetCredentialCancellationException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.exceptions.NoCredentialException;
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption;
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential;
import org.json.JSONObject;
import androidx.credentials.ClearCredentialStateRequest;
import androidx.credentials.CreateCredentialResponse;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CreateRestoreCredentialResponse;
import androidx.credentials.CreateRestoreCredentialRequest;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.GetRestoreCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.RestoreCredential;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialCancellationException;
import androidx.credentials.exceptions.CreateCredentialException;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executor;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.GeolocationPermissions;
import android.content.pm.PackageManager;
import java.util.Map;
import com.google.firebase.messaging.FirebaseMessaging;
import com.google.mlkit.vision.barcode.common.Barcode;
import com.google.mlkit.vision.codescanner.GmsBarcodeScanner;
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions;
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning;

public class MainActivity extends Activity {
    private WebView web;
    private static final int REQ_FILE = 7101;
    private ValueCallback<Uri[]> fileCb;
    private Uri camUri;
    private static final int REQ_LOC = 7102, REQ_NOTIF = 7103;
    private GeolocationPermissions.Callback geoCb;
    private String geoOrigin;
    private static MainActivity live;
    private String pendingOpen;   // "go|id" from a tapped notification, sent to the page once it has loaded

    /* ---- push notifications (PushService calls these) ---- */
    static void onPushToken(String t) {
        MainActivity a = live;
        if (a != null) a.web.post(() -> a.web.evaluateJavascript("window.bmPushToken&&window.bmPushToken(" + JSONObject.quote(t) + ")", null));
    }
    static void onPushMessage(Map<String, String> d) {
        MainActivity a = live;
        if (a != null) a.web.post(() -> a.web.evaluateJavascript("window.bmPushMsg&&window.bmPushMsg(" + JSONObject.quote(new JSONObject(d).toString()) + ")", null));
    }
    private void readOpen(Intent i) {
        if (i != null && i.getStringExtra("go") != null) {
            pendingOpen = i.getStringExtra("go") + "|" + (i.getStringExtra("id") == null ? "" : i.getStringExtra("id"));
            sendOpen();
        }
    }
    private void sendOpen() {
        if (pendingOpen == null || web == null) return;
        String js = "window.bmOpen?(window.bmOpen(" + JSONObject.quote(pendingOpen) + "),true):false";
        web.post(() -> web.evaluateJavascript(js, v -> { if ("true".equals(v)) pendingOpen = null; }));
    }
    @Override
    protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); readOpen(i); }
    @Override
    protected void onResume() { super.onResume(); live = this; }
    @Override
    protected void onDestroy() { if (live == this) live = null; super.onDestroy(); }
    private void sendScan(String code, String err) {
        String js = "window.bmScan&&window.bmScan(" + (code == null ? "null" : JSONObject.quote(code)) + "," + (err == null ? "null" : JSONObject.quote(err)) + ")";
        web.post(() -> web.evaluateJavascript(js, null));
    }
    private void startScan() {
        try {
            GmsBarcodeScannerOptions o = new GmsBarcodeScannerOptions.Builder()
                .setBarcodeFormats(Barcode.FORMAT_EAN_13, Barcode.FORMAT_EAN_8, Barcode.FORMAT_UPC_A, Barcode.FORMAT_UPC_E,
                    Barcode.FORMAT_CODE_128, Barcode.FORMAT_CODE_39, Barcode.FORMAT_ITF, Barcode.FORMAT_QR_CODE)
                .enableAutoZoom()
                .build();
            GmsBarcodeScanner sc = GmsBarcodeScanning.getClient(this, o);
            sc.startScan()
                .addOnSuccessListener(b -> sendScan(b.getRawValue(), null))
                .addOnCanceledListener(() -> sendScan(null, "cancel"))
                .addOnFailureListener(e -> sendScan(null, e.getClass().getSimpleName() + " " + e.getMessage()));
        } catch (Exception e) {
            sendScan(null, e.getClass().getSimpleName());
        }
    }
    private void getPushToken() {
        try {
            FirebaseMessaging.getInstance().getToken().addOnCompleteListener(t -> {
                if (t.isSuccessful() && t.getResult() != null) onPushToken(t.getResult());
            });
        } catch (Exception ignored) {}
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        super.onRequestPermissionsResult(code, perms, res);
        boolean ok = res.length > 0 && res[0] == PackageManager.PERMISSION_GRANTED;
        if (code == REQ_LOC && geoCb != null) { geoCb.invoke(geoOrigin, ok, false); geoCb = null; }
        if (code == REQ_NOTIF) getPushToken();
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window w = getWindow();
        w.setStatusBarColor(Color.parseColor("#089468"));
        w.setNavigationBarColor(Color.parseColor("#F4F6F5"));
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            w.getDecorView().setSystemUiVisibility(android.view.View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        }

        web = new WebView(this);
        web.setBackgroundColor(Color.parseColor("#0AA06E"));
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setTextZoom(100);
        s.setGeolocationEnabled(true);
        web.setOverScrollMode(WebView.OVER_SCROLL_NEVER);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                String scheme = u.getScheme();
                if ("tel".equals(scheme) || "mailto".equals(scheme) || "http".equals(scheme) || "https".equals(scheme)) {
                    try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception ignored) {}
                    return true;
                }
                return false;
            }
        });
        // <input type="file">: product photos from the gallery, or from the camera when the input has capture
        web.setWebChromeClient(new WebChromeClient() {
            // map: "use my location" asks Android for the location permission first
            @Override
            public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback cb) {
                if (android.os.Build.VERSION.SDK_INT >= 23 && checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                    geoCb = cb; geoOrigin = origin;
                    requestPermissions(new String[]{android.Manifest.permission.ACCESS_FINE_LOCATION, android.Manifest.permission.ACCESS_COARSE_LOCATION}, REQ_LOC);
                } else cb.invoke(origin, true, false);
            }
            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
                if (fileCb != null) fileCb.onReceiveValue(null);
                fileCb = cb;
                camUri = null;
                Intent i = null;
                if (p.isCaptureEnabled()) {
                    try {
                        File dir = new File(getCacheDir(), "cam");
                        dir.mkdirs();
                        File[] old = dir.listFiles();
                        if (old != null) for (File o : old) o.delete();
                        File f = new File(dir, "p" + System.currentTimeMillis() + ".jpg");
                        camUri = FileProvider.getUriForFile(MainActivity.this, getPackageName() + ".files", f);
                        i = new Intent(MediaStore.ACTION_IMAGE_CAPTURE);
                        i.putExtra(MediaStore.EXTRA_OUTPUT, camUri);
                        i.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION | Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    } catch (Exception e) {
                        camUri = null;
                        i = null;
                    }
                }
                if (i == null) {
                    i = new Intent(Intent.ACTION_GET_CONTENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("image/*");
                }
                try {
                    startActivityForResult(i, REQ_FILE);
                } catch (Exception e) {
                    fileCb = null;
                    camUri = null;
                    return false;
                }
                return true;
            }
        });
        // Android 15+ draws apps edge-to-edge: keep the page out from under the status bar,
        // navigation bar and keyboard by padding a brand-coloured container with the insets.
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#089468"));
        root.addView(web, new FrameLayout.LayoutParams(-1, -1));
        root.setOnApplyWindowInsetsListener((v, ins) -> {
            int l, t, r, b;
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets i = ins.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                l = i.left; t = i.top; r = i.right; b = i.bottom;
            } else {
                l = ins.getSystemWindowInsetLeft(); t = ins.getSystemWindowInsetTop();
                r = ins.getSystemWindowInsetRight(); b = ins.getSystemWindowInsetBottom();
            }
            if (android.os.Build.VERSION.SDK_INT >= 35) v.setPadding(l, t, r, b);
            return ins;
        });
        web.addJavascriptInterface(new NativeBridge(), "BMNative");
        setContentView(root);
        if (savedInstanceState != null) web.restoreState(savedInstanceState);
        else web.loadUrl("file:///android_asset/www/index.html");
        live = this;
        readOpen(getIntent());
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_FILE || fileCb == null) return;
        Uri[] r = null;
        if (resultCode == RESULT_OK) {
            if (camUri != null) r = new Uri[]{camUri};
            else if (data != null && data.getData() != null) r = new Uri[]{data.getData()};
        }
        fileCb.onReceiveValue(r);
        fileCb = null;
        camUri = null;
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        web.saveState(out);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        web.evaluateJavascript("window.appBack?window.appBack():false", value -> {
            if (!"true".equals(value)) MainActivity.super.onBackPressed();
        });
    }

    /** Called from the web app: window.BMNative.* */
    private class NativeBridge {
        @JavascriptInterface
        public void googleSignIn(final String webClientId) {
            runOnUiThread(() -> startGoogleSignIn(webClientId));
        }

        /* ---- passkeys + Restore Credentials. The server (Cloudflare Worker) makes the WebAuthn options and checks
           the answers; results come back through window.bmCred(kind, ok, data) with data = the response JSON. ---- */
        @JavascriptInterface
        public String credInfo() {
            try {
                return new JSONObject().put("sdk", android.os.Build.VERSION.SDK_INT)
                    .put("restore", android.os.Build.VERSION.SDK_INT >= 28)
                    .put("passkey", android.os.Build.VERSION.SDK_INT >= 28)
                    .put("rk", readMarker()).toString();
            } catch (Exception e) { return "{}"; }
        }
        @JavascriptInterface
        public void passkeyCreate(String optionsJson) { runOnUiThread(() -> createPasskey(optionsJson)); }
        @JavascriptInterface
        public void passkeyGet(String optionsJson) { runOnUiThread(() -> getPasskey(optionsJson)); }
        @JavascriptInterface
        public void restoreCreate(String optionsJson, String uid) { runOnUiThread(() -> createRestoreKey(optionsJson, uid, true)); }
        @JavascriptInterface
        public void restoreGet(String optionsJson) { runOnUiThread(() -> getRestoreKey(optionsJson)); }
        @JavascriptInterface
        public void restoreClear() { runOnUiThread(MainActivity.this::clearRestoreKey); }
        /** after sign-in: asks for the notification permission (Android 13+) and sends the push token to window.bmPushToken */
        @JavascriptInterface
        public void pushInit() {
            runOnUiThread(() -> {
                if (android.os.Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                    requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
                else getPushToken();
            });
        }
        /** camera barcode scan; the result comes back through window.bmScan(code, error) */
        @JavascriptInterface
        public void scanBarcode() { runOnUiThread(MainActivity.this::startScan); }
        /** the page is ready: deliver a notification tap that opened the app */
        @JavascriptInterface
        public void ready() { runOnUiThread(MainActivity.this::sendOpen); }
    }

    private final Executor mainExec = r -> new android.os.Handler(android.os.Looper.getMainLooper()).post(r);

    private void sendCred(String kind, boolean ok, String data) {
        String js = "window.bmCred&&window.bmCred(" + JSONObject.quote(kind) + "," + ok + ","
            + (data == null ? "null" : JSONObject.quote(data)) + ")";
        web.post(() -> web.evaluateJavascript(js, null));
    }
    private static String errName(Exception e) { return e.getClass().getSimpleName() + " " + e.getMessage(); }
    private static String regJson(CreateCredentialResponse r) {
        if (r instanceof CreatePublicKeyCredentialResponse) return ((CreatePublicKeyCredentialResponse) r).getRegistrationResponseJson();
        if (r instanceof CreateRestoreCredentialResponse) return ((CreateRestoreCredentialResponse) r).getResponseJson();
        return "";
    }

    private void createRestoreKey(String optionsJson, String uid, boolean cloud) {
        try {
            CreateRestoreCredentialRequest req = new CreateRestoreCredentialRequest(optionsJson, cloud);
            CredentialManager.create(this).createCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse r) {
                        writeMarker(uid);
                        sendCred("rkc", true, regJson(r));
                    }
                    @Override public void onError(CreateCredentialException e) {
                        // no cloud backup / screen lock: keep a key that still moves phone-to-phone (cable / Wi-Fi transfer)
                        if (cloud && e.getClass().getSimpleName().contains("E2ee")) {
                            createRestoreKey(optionsJson, uid, false);
                            return;
                        }
                        sendCred("rkc", false, errName(e));
                    }
                });
        } catch (Throwable e) {
            sendCred("rkc", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private void getRestoreKey(String optionsJson) {
        try {
            GetCredentialRequest req = new GetCredentialRequest.Builder()
                .addCredentialOption(new GetRestoreCredentialOption(optionsJson)).build();
            CredentialManager.create(this).getCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse r) {
                        Credential c = r.getCredential();
                        if (c instanceof RestoreCredential) sendCred("rkg", true, ((RestoreCredential) c).getAuthenticationResponseJson());
                        else sendCred("rkg", false, "unexpected credential");
                    }
                    @Override public void onError(GetCredentialException e) {
                        sendCred("rkg", false, e instanceof NoCredentialException ? "none" : errName(e));
                    }
                });
        } catch (Throwable e) {
            sendCred("rkg", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private void clearRestoreKey() {
        writeMarker("");
        try {
            CredentialManager.create(this).clearCredentialStateAsync(
                new ClearCredentialStateRequest(ClearCredentialStateRequest.TYPE_CLEAR_RESTORE_CREDENTIAL),
                new CancellationSignal(), mainExec,
                new CredentialManagerCallback<Void, ClearCredentialException>() {
                    @Override public void onResult(Void v) { sendCred("rkx", true, null); }
                    @Override public void onError(ClearCredentialException e) { sendCred("rkx", false, e.getMessage()); }
                });
        } catch (Throwable e) {
            sendCred("rkx", false, e.getMessage());
        }
    }

    private void createPasskey(String optionsJson) {
        try {
            CreatePublicKeyCredentialRequest req = new CreatePublicKeyCredentialRequest(optionsJson);
            CredentialManager.create(this).createCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse r) { sendCred("pkc", true, regJson(r)); }
                    @Override public void onError(CreateCredentialException e) {
                        sendCred("pkc", false, e instanceof CreateCredentialCancellationException ? "cancel" : errName(e));
                    }
                });
        } catch (Throwable e) {
            sendCred("pkc", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private void getPasskey(String optionsJson) {
        try {
            GetCredentialRequest req = new GetCredentialRequest.Builder()
                .addCredentialOption(new GetPublicKeyCredentialOption(optionsJson)).build();
            CredentialManager.create(this).getCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse r) {
                        Credential c = r.getCredential();
                        if (c instanceof PublicKeyCredential) sendCred("pkg", true, ((PublicKeyCredential) c).getAuthenticationResponseJson());
                        else sendCred("pkg", false, "unexpected credential");
                    }
                    @Override public void onError(GetCredentialException e) {
                        sendCred("pkg", false, e instanceof GetCredentialCancellationException ? "cancel"
                            : e instanceof NoCredentialException ? "none" : errName(e));
                    }
                });
        } catch (Throwable e) {
            sendCred("pkg", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    /* "this phone already made its restore key for <uid>" – kept in no_backup so it never travels to a new phone */
    private File markerFile() { return new File(getNoBackupFilesDir(), "restore_key_uid"); }
    private String readMarker() {
        try (FileInputStream in = new FileInputStream(markerFile())) {
            byte[] b = new byte[256];
            int n = in.read(b);
            return n > 0 ? new String(b, 0, n, StandardCharsets.UTF_8) : "";
        } catch (Exception e) { return ""; }
    }
    private void writeMarker(String uid) {
        if (uid == null || uid.isEmpty()) { markerFile().delete(); return; }
        try (FileOutputStream out = new FileOutputStream(markerFile())) {
            out.write(uid.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {}
    }

    private void startGoogleSignIn(String webClientId) {
        GetSignInWithGoogleOption option = new GetSignInWithGoogleOption.Builder(webClientId).build();
        GetCredentialRequest request = new GetCredentialRequest.Builder().addCredentialOption(option).build();
        CredentialManager.create(this).getCredentialAsync(this, request, new CancellationSignal(),
            new android.os.Handler(android.os.Looper.getMainLooper())::post,
            new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                @Override
                public void onResult(GetCredentialResponse response) {
                    Credential c = response.getCredential();
                    if (c instanceof CustomCredential
                            && GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL.equals(c.getType())) {
                        try {
                            sendGoogle(GoogleIdTokenCredential.createFrom(c.getData()).getIdToken(), null);
                        } catch (Exception e) {
                            sendGoogle(null, "bad token");
                        }
                    } else {
                        sendGoogle(null, "unexpected credential");
                    }
                }

                @Override
                public void onError(GetCredentialException e) {
                    String code = e instanceof GetCredentialCancellationException ? "cancel"
                        : e instanceof NoCredentialException ? "noaccount"
                        : e.getClass().getSimpleName() + " " + e.getMessage();
                    sendGoogle(null, code);
                }
            });
    }

    private void sendGoogle(String token, String error) {
        String js = "window.bmGoogle&&window.bmGoogle(" + (token == null ? "null" : JSONObject.quote(token))
            + "," + (error == null ? "null" : JSONObject.quote(error)) + ")";
        web.post(() -> web.evaluateJavascript(js, null));
    }
}
