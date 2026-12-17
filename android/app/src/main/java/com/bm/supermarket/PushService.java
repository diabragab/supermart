package com.bm.supermarket;

import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import androidx.core.app.NotificationCompat;
import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;
import java.util.Map;

/** Order notifications. In the background Android shows them by itself; while the app is open we show them here. */
public class PushService extends FirebaseMessagingService {
    @Override
    public void onNewToken(String token) {
        getSharedPreferences("bm", MODE_PRIVATE).edit().putString("push", token).apply();
        MainActivity.onPushToken(token);
    }

    @Override
    public void onMessageReceived(RemoteMessage m) {
        RemoteMessage.Notification n = m.getNotification();
        if (n == null) return;
        Map<String, String> d = m.getData();
        Intent i = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        for (Map.Entry<String, String> e : d.entrySet()) i.putExtra(e.getKey(), e.getValue());
        PendingIntent pi = PendingIntent.getActivity(this, (int) System.currentTimeMillis(), i,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        NotificationCompat.Builder b = new NotificationCompat.Builder(this, "orders")
            .setSmallIcon(R.drawable.ic_notify)
            .setColor(0xFFC8102E)
            .setContentTitle(n.getTitle())
            .setContentText(n.getBody())
            .setStyle(new NotificationCompat.BigTextStyle().bigText(n.getBody()))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pi);
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify((int) (System.currentTimeMillis() % 100000), b.build());
        MainActivity.onPushMessage(d);
    }
}
