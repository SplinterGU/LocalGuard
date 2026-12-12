package dev.localguard;

import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.util.Log;

// Botón de ajustes rápidos para activar o detener la protección sin abrir la app.
public final class GuardTileService extends TileService {

    private static final String TAG = "LocalGuard";

    private final Handler handler = new Handler(Looper.getMainLooper());

    // Mientras el panel está visible, refleja también los cambios hechos desde
    // la app o la notificación, y corrige el estado si el arranque falla.
    private final Runnable refresh = new Runnable() {
        @Override
        public void run() {
            show(AppState.running || AppState.starting);
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    public void onStartListening() {
        handler.removeCallbacks(refresh);
        handler.post(refresh);
    }

    @Override
    public void onStopListening() {
        handler.removeCallbacks(refresh);
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(refresh);
        super.onDestroy();
    }

    @Override
    public void onClick() {
        boolean active = AppState.running || AppState.starting;

        // Sin autorización VPN hay que pasar por la app, que muestra el diálogo.
        if (!active && VpnService.prepare(this) != null) {
            openApp();
            return;
        }

        Intent intent = new Intent(this, GuardService.class)
                .setAction(active ? GuardService.STOP : GuardService.START);

        try {
            if (active) {
                AppState.get(this).setProtectionRequested(false);
                startService(intent);
            } else {
                startForegroundService(intent);
            }
            show(!active);
        } catch (RuntimeException exception) {
            Log.w(TAG, "No se pudo cambiar la protección desde el botón", exception);
            openApp();
        }
    }

    private void show(boolean active) {
        Tile tile = getQsTile();

        if (tile == null) {
            return;
        }

        tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.updateTile();
    }

    @SuppressWarnings("deprecation")
    private void openApp() {
        Intent intent = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);

        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(
                    this, 2, intent, PendingIntent.FLAG_IMMUTABLE));
        } else {
            startActivityAndCollapse(intent);
        }
    }
}
