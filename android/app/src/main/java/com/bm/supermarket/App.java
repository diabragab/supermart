package com.bm.supermarket;

import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;

/** Sets up Firebase Cloud Messaging by hand (no google-services plugin) and the "orders" notification channel. */
public class App extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        try {
            if (FirebaseApp.getApps(this).isEmpty()) {
                FirebaseApp.initializeApp(this, new FirebaseOptions.Builder()
                    .setApplicationId("1:240920035101:android:1e6973f783da0deab72bf4")
                    .setApiKey("AIzaSyC6svOfklM6KBVE3XgtcN1L5oHBBYCfvv8")
                    .setProjectId("bm-markett")
                    .setGcmSenderId("240920035101")
                    .build());
            }
        } catch (Exception ignored) {}
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel("orders", "الطلبات", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("طلبات جديدة وحالة طلبك");
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
    }
}
