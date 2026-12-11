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
import androidx.credentials.CreateRestoreCredentialRequest;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.GetRestoreCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.RestoreCredential;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialCancellationException;
import androidx.credentials.exceptions.CreateCredentialException;
import android.util.Base64;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.concurrent.Executor;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class MainActivity extends Activity {
    private WebView web;
    private static final int REQ_FILE = 7101;
    private ValueCallback<Uri[]> fileCb;
    private Uri camUri;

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

        /* ---- passkeys + Restore Credentials (results come back through window.bmCred(kind, ok, data)) ---- */
        @JavascriptInterface
        public String credInfo() {
            try {
                return new JSONObject().put("sdk", android.os.Build.VERSION.SDK_INT)
                    .put("restore", android.os.Build.VERSION.SDK_INT >= 28)
                    .put("passkey", android.os.Build.VERSION.SDK_INT >= 28)
                    .put("rk", readMarker()).put("rp", RP_ID).toString();
            } catch (Exception e) { return "{}"; }
        }
        @JavascriptInterface
        public String newSecret() { return b64(randomBytes(64)); }
        @JavascriptInterface
        public String kid(String secret) {
            try { return hex(sha256("bm-kid:", unb64(secret))); } catch (Exception e) { return ""; }
        }
        @JavascriptInterface
        public String seal(String secret, String text) {
            try {
                byte[] iv = randomBytes(12);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sha256("bm-key:", unb64(secret)), "AES"), new GCMParameterSpec(128, iv));
                return b64(iv) + "." + b64(c.doFinal(text.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception e) { return ""; }
        }
        @JavascriptInterface
        public String open(String secret, String blob) {
            try {
                String[] p = blob.split("\\.");
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(sha256("bm-key:", unb64(secret)), "AES"), new GCMParameterSpec(128, unb64(p[0])));
                return new String(c.doFinal(unb64(p[1])), StandardCharsets.UTF_8);
            } catch (Exception e) { return ""; }
        }
        @JavascriptInterface
        public void restoreCreate(String secret, String uid, String name, String display) {
            runOnUiThread(() -> createRestoreKey(secret, uid, name, display, true));
        }
        @JavascriptInterface
        public void restoreGet() { runOnUiThread(MainActivity.this::getRestoreKey); }
        @JavascriptInterface
        public void restoreClear() { runOnUiThread(MainActivity.this::clearRestoreKey); }
        @JavascriptInterface
        public void passkeyCreate(String secret, String name, String display) {
            runOnUiThread(() -> createPasskey(secret, name, display));
        }
        @JavascriptInterface
        public void passkeyGet() { runOnUiThread(MainActivity.this::getPasskey); }
    }

    /* The app has no WebAuthn server (Firebase Spark plan). Each passkey / restore key carries a
       random 64-byte secret as its user.id; the key's provider only hands it back after the user
       unlocks it. The secret names a Firestore doc (keys/{sha256}) and decrypts the sign-in it holds. */
    static final String RP_ID = "bm-markett.web.app";
    private final Executor mainExec = r -> new android.os.Handler(android.os.Looper.getMainLooper()).post(r);

    private void sendCred(String kind, boolean ok, String data) {
        String js = "window.bmCred&&window.bmCred(" + JSONObject.quote(kind) + "," + ok + ","
            + (data == null ? "null" : JSONObject.quote(data)) + ")";
        web.post(() -> web.evaluateJavascript(js, null));
    }

    private String creationJson(String secret, String name, String display, boolean restore) throws Exception {
        JSONObject sel = new JSONObject().put("requireResidentKey", true).put("residentKey", "required")
            .put("userVerification", "required");
        if (!restore) sel.put("authenticatorAttachment", "platform");
        return new JSONObject()
            .put("challenge", b64(randomBytes(32)))
            .put("rp", new JSONObject().put("id", RP_ID).put("name", "B&M"))
            .put("user", new JSONObject().put("id", secret).put("name", name).put("displayName", display))
            .put("pubKeyCredParams", new org.json.JSONArray()
                .put(new JSONObject().put("type", "public-key").put("alg", -7))
                .put(new JSONObject().put("type", "public-key").put("alg", -257)))
            .put("timeout", 120000)
            .put("attestation", "none")
            .put("authenticatorSelection", sel).toString();
    }

    private String requestJson(String uv) throws Exception {
        return new JSONObject().put("challenge", b64(randomBytes(32))).put("rpId", RP_ID)
            .put("allowCredentials", new org.json.JSONArray()).put("timeout", 120000)
            .put("userVerification", uv).toString();
    }

    private static String userHandleOf(String responseJson) throws Exception {
        String h = new JSONObject(responseJson).getJSONObject("response").optString("userHandle", "");
        if (h.isEmpty()) throw new Exception("no userHandle");
        return h.replace('+', '-').replace('/', '_').replace("=", "");
    }

    private void createRestoreKey(String secret, String uid, String name, String display, boolean cloud) {
        try {
            CreateRestoreCredentialRequest req = new CreateRestoreCredentialRequest(creationJson(secret, name, display, true), cloud);
            CredentialManager.create(this).createCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse r) {
                        writeMarker(uid);
                        sendCred("rkc", true, cloud ? "cloud" : "d2d");
                    }
                    @Override public void onError(CreateCredentialException e) {
                        // no cloud backup / screen lock: keep a key that still moves phone-to-phone (cable / Wi-Fi transfer)
                        if (cloud && e.getClass().getSimpleName().contains("E2ee")) {
                            createRestoreKey(secret, uid, name, display, false);
                            return;
                        }
                        sendCred("rkc", false, e.getClass().getSimpleName() + " " + e.getMessage());
                    }
                });
        } catch (Throwable e) {
            sendCred("rkc", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private void getRestoreKey() {
        try {
            GetCredentialRequest req = new GetCredentialRequest.Builder()
                .addCredentialOption(new GetRestoreCredentialOption(requestJson("preferred"))).build();
            CredentialManager.create(this).getCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse r) {
                        Credential c = r.getCredential();
                        try {
                            if (!(c instanceof RestoreCredential)) throw new Exception("unexpected credential");
                            sendCred("rkg", true, userHandleOf(((RestoreCredential) c).getAuthenticationResponseJson()));
                        } catch (Exception e) { sendCred("rkg", false, e.getMessage()); }
                    }
                    @Override public void onError(GetCredentialException e) {
                        sendCred("rkg", false, e instanceof NoCredentialException ? "none" : e.getClass().getSimpleName() + " " + e.getMessage());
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

    private void createPasskey(String secret, String name, String display) {
        try {
            CreatePublicKeyCredentialRequest req = new CreatePublicKeyCredentialRequest(creationJson(secret, name, display, false));
            CredentialManager.create(this).createCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse r) { sendCred("pkc", true, null); }
                    @Override public void onError(CreateCredentialException e) {
                        sendCred("pkc", false, e instanceof CreateCredentialCancellationException ? "cancel"
                            : e.getClass().getSimpleName() + " " + e.getMessage());
                    }
                });
        } catch (Throwable e) {
            sendCred("pkc", false, e.getClass().getSimpleName() + " " + e.getMessage());
        }
    }

    private void getPasskey() {
        try {
            GetCredentialRequest req = new GetCredentialRequest.Builder()
                .addCredentialOption(new GetPublicKeyCredentialOption(requestJson("required"))).build();
            CredentialManager.create(this).getCredentialAsync(this, req, new CancellationSignal(), mainExec,
                new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse r) {
                        Credential c = r.getCredential();
                        try {
                            if (!(c instanceof PublicKeyCredential)) throw new Exception("unexpected credential");
                            sendCred("pkg", true, userHandleOf(((PublicKeyCredential) c).getAuthenticationResponseJson()));
                        } catch (Exception e) { sendCred("pkg", false, e.getMessage()); }
                    }
                    @Override public void onError(GetCredentialException e) {
                        sendCred("pkg", false, e instanceof GetCredentialCancellationException ? "cancel"
                            : e instanceof NoCredentialException ? "none"
                            : e.getClass().getSimpleName() + " " + e.getMessage());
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

    private static final SecureRandom RNG = new SecureRandom();
    private static byte[] randomBytes(int n) { byte[] b = new byte[n]; RNG.nextBytes(b); return b; }
    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP); }
    private static byte[] unb64(String s) { return Base64.decode(s, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP); }
    private static byte[] sha256(String prefix, byte[] data) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        d.update(prefix.getBytes(StandardCharsets.UTF_8));
        return d.digest(data);
    }
    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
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
