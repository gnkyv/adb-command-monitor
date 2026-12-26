package com.doubao.adbgatekeeper;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 应用日志门面：在 {@link AppLogStore} 纯 Java 缓冲之上提供 Android 私有持久化。
 *
 * <p>写入失败只记录到 logcat，不影响命令处理或代理服务；缓冲按容量滚动淘汰最旧记录。
 * 运行在 Shizuku 用户服务进程中的 {@link ShellRunnerService} 不直接写这里，
 * 其错误信息通过返回结果带回主进程，由主进程记录。</p>
 */
public final class AppLog {

    private static final String PREFS = "gatekeeper_app_logs";
    private static final String KEY = "items";

    private static AppLogStore store;
    private static SharedPreferences prefs;

    private AppLog() {
    }

    /** 必须在应用进程启动时调用一次；重复调用安全。 */
    public static synchronized void init(Context context) {
        if (store != null) {
            return;
        }
        if (context == null) {
            store = new AppLogStore();
            return;
        }
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        store = new AppLogStore();
        loadPersisted();
    }

    public static void info(AppLogStore.Category category, String message) {
        add(AppLogStore.Level.INFO, category, message);
    }

    public static void warn(AppLogStore.Category category, String message) {
        add(AppLogStore.Level.WARN, category, message);
    }

    public static void error(AppLogStore.Category category, String message) {
        add(AppLogStore.Level.ERROR, category, message);
    }

    /** 记录一条异常：类别固定为 EXCEPTION，内容含异常类型与消息。 */
    public static void exception(Throwable t) {
        if (t == null) {
            return;
        }
        String msg = t.getClass().getSimpleName() + "：" + (t.getMessage() == null ? "" : t.getMessage());
        add(AppLogStore.Level.ERROR, AppLogStore.Category.EXCEPTION, msg);
    }

    /**
     * 记录一条带线程名的未捕获异常：堆栈保留完整换行，按堆栈上限截断；
     * 供全局未捕获异常处理器调用。
     */
    public static void exception(String threadName, Throwable t) {
        if (t == null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        if (threadName != null && !threadName.isEmpty()) {
            sb.append("线程：").append(threadName).append('\n');
        }
        sb.append(stackTraceToString(t));
        addStack(AppLogStore.Level.ERROR, AppLogStore.Category.EXCEPTION, sb.toString());
        flushSync();
    }

    private static String stackTraceToString(Throwable t) {
        java.io.StringWriter sw = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(sw));
        return sw.toString();
    }

    private static synchronized void add(AppLogStore.Level level, AppLogStore.Category category,
                                         String message) {
        if (store == null) {
            store = new AppLogStore();
        }
        // 写入前统一脱敏兜底：调用方即使忘记预处理，也不会把敏感值写进日志。
        store.add(level, category, AppLogStore.redact(message));
        persist();
    }

    private static synchronized void addStack(AppLogStore.Level level,
                                              AppLogStore.Category category, String message) {
        if (store == null) {
            store = new AppLogStore();
        }
        // 堆栈同样先脱敏；脱敏不改动换行与缩进。
        store.addStack(level, category, AppLogStore.redact(message));
        persist();
    }

    /** 崩溃路径同步落盘：进程退出前尽量保证日志已写入私有存储。 */
    public static void flushSync() {
        persistSync();
    }

    public static List<AppLogStore.Entry> snapshot() {
        return store == null ? java.util.Collections.<AppLogStore.Entry>emptyList() : store.snapshot();
    }

    public static synchronized void clear() {
        if (store != null) {
            store.clear();
        }
        if (prefs != null) {
            prefs.edit().remove(KEY).apply();
        }
    }

    /** 生成导出文本（含版本与导出时间头部）。 */
    public static String exportText(String appVersion) {
        String exportedAt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
                .format(new java.util.Date());
        return store == null ? "" : store.buildExportText(appVersion, exportedAt, store.snapshot());
    }

    /** 生成导出文本：附带设备、版本、Shizuku 与端口状态等诊断元信息。 */
    public static String exportText(Context context) {
        Map<String, String> metadata = DiagnosticCollector.collect(context);
        String exportedAt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
                .format(new java.util.Date());
        return store == null ? "" : store.buildExportText(metadata, exportedAt, store.snapshot());
    }

    /** 供主界面显示的最近日志文本（最新在末尾，最多展示缓冲内全部条目）。 */
    public static String displayText() {
        if (store == null) {
            return "暂无日志";
        }
        List<AppLogStore.Entry> list = store.snapshot();
        if (list.isEmpty()) {
            return "暂无日志";
        }
        StringBuilder sb = new StringBuilder();
        for (AppLogStore.Entry e : list) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(store.formatEntry(e));
        }
        return sb.toString();
    }

    private static void loadPersisted() {
        if (prefs == null) {
            return;
        }
        String raw = prefs.getString(KEY, "[]");
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject obj = arr.optJSONObject(i);
                if (obj == null) {
                    continue;
                }
                long time = obj.optLong("time", System.currentTimeMillis());
                AppLogStore.Level level = parseLevel(obj.optString("level", "INFO"));
                AppLogStore.Category category = parseCategory(obj.optString("category", "EXCEPTION"));
                String message = obj.optString("message", "");
                store.restore(time, level, category, message);
            }
        } catch (Throwable ignored) {
            // 持久化损坏时从空缓冲开始，不影响运行
        }
    }

    private static void persist() {
        if (prefs == null || store == null) {
            return;
        }
        try {
            prefs.edit().putString(KEY, serializeSnapshot().toString()).apply();
        } catch (Throwable ignored) {
            // 持久化失败不影响命令与服务
        }
    }

    private static void persistSync() {
        if (prefs == null || store == null) {
            return;
        }
        try {
            // commit 为同步写入，供崩溃路径在进程退出前落盘；失败同样静默降级。
            prefs.edit().putString(KEY, serializeSnapshot().toString()).commit();
        } catch (Throwable ignored) {
            // 同步落盘失败不覆盖运行时行为
        }
    }

    private static JSONArray serializeSnapshot() throws org.json.JSONException {
        JSONArray arr = new JSONArray();
        for (AppLogStore.Entry e : store.snapshot()) {
            JSONObject obj = new JSONObject();
            obj.put("time", e.time);
            obj.put("level", e.level.name());
            obj.put("category", e.category.name());
            obj.put("message", e.message);
            arr.put(obj);
        }
        return arr;
    }

    private static AppLogStore.Level parseLevel(String name) {
        try {
            return AppLogStore.Level.valueOf(name);
        } catch (Throwable ignored) {
            return AppLogStore.Level.INFO;
        }
    }

    private static AppLogStore.Category parseCategory(String name) {
        try {
            return AppLogStore.Category.valueOf(name);
        } catch (Throwable ignored) {
            return AppLogStore.Category.EXCEPTION;
        }
    }
}
