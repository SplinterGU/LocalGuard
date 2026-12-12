package dev.localguard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

// Reactiva la protección al encender el teléfono, solo si estaba activada y la
// autorización VPN sigue vigente.
public final class BootReceiver extends BroadcastReceiver {

    private static final String TAG = "LocalGuard";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }

        if (!AppState.get(context).isProtectionRequested()) {
            return;
        }

        if (VpnService.prepare(context) != null) {
            Log.w(TAG, "Arranque: falta autorizar la VPN; abrí la app");
            return;
        }

        try {
            context.startForegroundService(
                    new Intent(context, GuardService.class)
                            .setAction(GuardService.START)
            );
            Log.i(TAG, "Arranque: reactivando la protección");
        } catch (RuntimeException exception) {
            Log.w(TAG, "Arranque: no se pudo iniciar el servicio", exception);
        }
    }
}
