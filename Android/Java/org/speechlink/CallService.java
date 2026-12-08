// SpeechLink - keeps a call running while the app is in the background. SPDX-License-Identifier: GPL-3.0-or-later
//
// Android silences the microphone and closes the camera of background apps unless a foreground service
// of that type is running; this one only shows the "call in progress" notification. The call itself
// stays in the C++ code.
package org.speechlink;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

public class CallService extends Service {
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel("call", "Calls in progress", NotificationManager.IMPORTANCE_LOW));
        PendingIntent openApp = PendingIntent.getActivity(this, 0, new Intent(this, SpeechLinkActivity.class),
                                                          PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(this, "call")
                                        .setSmallIcon(android.R.drawable.ic_btn_speak_now)
                                        .setContentTitle("SpeechLink call in progress")
                                        .setContentIntent(openApp)
                                        .setOngoing(true)
                                        .build();
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                // A type may only be claimed once its permission is granted.
                int types = 0;
                if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                    types |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
                }
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    types |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
                }
                if (types == 0) {
                    stopSelf();
                    return START_NOT_STICKY;
                }
                startForeground(1, notification, types);
            } else {
                startForeground(1, notification);
            }
        } catch (RuntimeException refused) {  // e.g. started while not allowed; the call goes on in the foreground
            Log.w("SpeechLink", "Cannot keep the call running in the background: " + refused);
            stopSelf();
        }
        return START_NOT_STICKY;
    }
}
