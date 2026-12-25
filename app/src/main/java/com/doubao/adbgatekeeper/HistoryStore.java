package com.doubao.adbgatekeeper;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** 在应用私有存储里保存最近 50 次检查/执行记录。 */
public final class HistoryStore {

    private static final String PREFS = "gatekeeper_history";
    private static final String KEY = "items";
    private static final int MAX_ITEMS = 50;

    /** 跨 Service / Activity 实例共享的静态锁，覆盖完整读—改—写区间。 */
    private static final Object LOCK = new Object();

    private final SharedPreferences prefs;

    public HistoryStore(Context context) {
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public void add(String levelLabel, String decision, String command) {
        synchronized (LOCK) {
            JSONArray old = load();
            JSONArray out = new JSONArray();
            try {
                JSONObject item = new JSONObject();
                item.put("time", new SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(new Date()));
                item.put("level", levelLabel);
                item.put("decision", decision);
                item.put("command", shorten(oneLine(command), 300));
                out.put(item);
                for (int i = 0; i < old.length() && out.length() < MAX_ITEMS; i++) {
                    JSONObject prev = old.optJSONObject(i);
                    if (prev != null) {
                        out.put(prev);
                    }
                }
                prefs.edit().putString(KEY, out.toString()).apply();
            } catch (Exception ignored) {
                // 记录失败不影响命令检查和执行
            }
        }
    }

    public String displayText() {
        synchronized (LOCK) {
            JSONArray arr = load();
            if (arr.length() == 0) {
                return "暂无记录";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) {
                    continue;
                }
                if (sb.length() > 0) {
                    sb.append("\n\n");
                }
                sb.append("[")
                        .append(item.optString("time", ""))
                        .append("] ")
                        .append(item.optString("level", ""))
                        .append(" · ")
                        .append(item.optString("decision", ""))
                        .append("\n")
                        .append(item.optString("command", ""));
            }
            return sb.length() == 0 ? "暂无记录" : sb.toString();
        }
    }

    public void clear() {
        synchronized (LOCK) {
            prefs.edit().remove(KEY).apply();
        }
    }

    private JSONArray load() {
        String s = prefs.getString(KEY, "[]");
        try {
            return new JSONArray(s);
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    private static String oneLine(String s) {
        if (s == null) {
            return "";
        }
        return s.replace('\n', ' ').replace('\r', ' ').trim();
    }

    private static String shorten(String s, int max) {
        if (s.length() <= max) {
            return s;
        }
        return s.substring(0, max) + "…";
    }
}
