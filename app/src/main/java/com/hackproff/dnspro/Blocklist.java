package com.hackproff.dnspro;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import java.util.HashSet;
import java.util.Set;

/** Lista de apps bloqueadas + modo firewall (guardado em "p", junto com "enabled"). */
public class Blocklist {
    static SharedPreferences p(Context c) { return c.getSharedPreferences("p", 0); }
    public static Set<String> get(Context c) { return new HashSet<String>(p(c).getStringSet("blocked", new HashSet<String>())); }
    public static void set(Context c, Set<String> s) { p(c).edit().putStringSet("blocked", new HashSet<String>(s)).apply(); }
    public static boolean firewall(Context c) { return p(c).getBoolean("fw", false); }
    public static void setFirewall(Context c, boolean v) { p(c).edit().putBoolean("fw", v).apply(); }

    /** Pede ao serviço para refazer o túnel com a configuração atual. */
    public static void reload(Context c) {
        if (!p(c).getBoolean("enabled", true) || VpnService.prepare(c) != null) return;
        Intent i = new Intent(c, DnsVpnService.class).setAction(DnsVpnService.ACTION_RELOAD);
        if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i); else c.startService(i);
    }
}
