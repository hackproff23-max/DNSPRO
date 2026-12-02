package com.hackproff.dnspro;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.util.*;

/** Escolha das apps que ficam sem internet (modo firewall). */
public class AppsActivity extends Activity {
    static class A { String label, pkg; Drawable icon; boolean sys; }
    final List<A> all = new ArrayList<A>(), shown = new ArrayList<A>();
    Set<String> blocked;
    EditText search; CheckBox sysCb; BaseAdapter adapter;

    int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }

    @Override protected void onCreate(Bundle s) {
        super.onCreate(s);
        blocked = Blocklist.get(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFF0B1E3A);
        root.setPadding(dp(12), dp(16), dp(12), dp(8));

        final Switch fw = new Switch(this);
        fw.setText("Modo firewall: cortar a internet das apps marcadas");
        fw.setTextColor(0xFFFFFFFF); fw.setChecked(Blocklist.firewall(this));
        fw.setPadding(dp(8), dp(8), dp(8), dp(4));
        root.addView(fw);
        TextView note = new TextView(this);
        note.setText("O Android só permite uma VPN de cada vez: com o firewall ligado, as apps marcadas ficam sem internet "
                + "e o AdGuard DNS fica em pausa para as outras. Desligado, o AdGuard DNS protege todas as apps.");
        note.setTextColor(0xFF8FA6C8); note.setTextSize(12); note.setPadding(dp(8), 0, dp(8), dp(8));
        root.addView(note);
        fw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            public void onCheckedChanged(CompoundButton b, boolean on) { Blocklist.setFirewall(AppsActivity.this, on); Blocklist.reload(AppsActivity.this); }
        });

        search = new EditText(this);
        search.setHint("Pesquisar app"); search.setHintTextColor(0xFF8FA6C8); search.setTextColor(0xFFFFFFFF); search.setSingleLine(true);
        sysCb = new CheckBox(this); sysCb.setText("Sistema"); sysCb.setTextColor(0xFFFFFFFF);
        LinearLayout bar = new LinearLayout(this);
        bar.addView(search, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        bar.addView(sysCb);
        root.addView(bar);

        ListView list = new ListView(this);
        adapter = new BaseAdapter() {
            public int getCount() { return shown.size(); }
            public Object getItem(int p) { return shown.get(p); }
            public long getItemId(int p) { return p; }
            public View getView(int p, View v, ViewGroup g) {
                LinearLayout row;
                if (v instanceof LinearLayout) row = (LinearLayout) v;
                else {
                    row = new LinearLayout(AppsActivity.this);
                    row.setGravity(Gravity.CENTER_VERTICAL); row.setPadding(dp(8), dp(8), dp(8), dp(8));
                    row.addView(new ImageView(AppsActivity.this), new LinearLayout.LayoutParams(dp(40), dp(40)));
                    TextView t = new TextView(AppsActivity.this); t.setTextColor(0xFFFFFFFF); t.setTextSize(15); t.setPadding(dp(12), 0, 0, 0);
                    row.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                    CheckBox c = new CheckBox(AppsActivity.this); c.setFocusable(false); c.setClickable(false);
                    row.addView(c);
                }
                A a = shown.get(p);
                ((ImageView) row.getChildAt(0)).setImageDrawable(a.icon);
                ((TextView) row.getChildAt(1)).setText(a.label + "\n" + a.pkg);
                ((CheckBox) row.getChildAt(2)).setChecked(blocked.contains(a.pkg));
                return row;
            }
        };
        list.setAdapter(adapter);
        list.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            public void onItemClick(AdapterView<?> a, View v, int p, long id) {
                String k = shown.get(p).pkg;
                if (!blocked.remove(k)) blocked.add(k);
                Blocklist.set(AppsActivity.this, blocked);
                adapter.notifyDataSetChanged();
            }
        });
        root.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        search.addTextChangedListener(new TextWatcher() {
            public void afterTextChanged(Editable e) { filter(); }
            public void beforeTextChanged(CharSequence c, int a, int b, int d) { }
            public void onTextChanged(CharSequence c, int a, int b, int d) { }
        });
        sysCb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            public void onCheckedChanged(CompoundButton b, boolean on) { filter(); }
        });

        new Thread(new Runnable() { public void run() {
            PackageManager pm = getPackageManager();
            final List<A> l = new ArrayList<A>();
            for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
                if (ai.packageName.equals(getPackageName())) continue;
                A a = new A(); a.label = ai.loadLabel(pm).toString(); a.pkg = ai.packageName;
                a.icon = ai.loadIcon(pm); a.sys = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                l.add(a);
            }
            Collections.sort(l, new Comparator<A>() { public int compare(A x, A y) { return x.label.compareToIgnoreCase(y.label); } });
            runOnUiThread(new Runnable() { public void run() { all.clear(); all.addAll(l); filter(); } });
        } }).start();
    }

    void filter() {
        String q = search.getText().toString().trim().toLowerCase();
        shown.clear();
        for (A a : all) {
            if (!sysCb.isChecked() && a.sys) continue;
            if (q.length() > 0 && !a.label.toLowerCase().contains(q) && !a.pkg.contains(q)) continue;
            shown.add(a);
        }
        adapter.notifyDataSetChanged();
    }

    /** Ao sair, aplica a nova lista. */
    @Override protected void onPause() { super.onPause(); Blocklist.reload(this); }
}
