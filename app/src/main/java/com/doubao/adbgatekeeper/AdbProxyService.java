package com.doubao.adbgatekeeper;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Base64;
import android.util.Log;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import rikka.shizuku.Shizuku;

/**
 * 前台服务：监听本地 ADB 代理端口，对 adb shell 命令分析风险。
 * 安全、低风险和中风险命令自动经 Shizuku 用户服务执行并只在通知栏告知；
 * 高风险命令先弹对话框，用户确认后才执行。stdout/stderr/退出码都会回传给 adb 客户端。
 */
public class AdbProxyService extends Service {

    private static final String TAG = "AdbProxyService";

    public static final String ACTION_START = "com.doubao.adbgatekeeper.action.START_PROXY";
    public static final String ACTION_STOP = "com.doubao.adbgatekeeper.action.STOP_PROXY";
    public static final String ACTION_REFRESH_PROMPT =
            "com.doubao.adbgatekeeper.action.REFRESH_PROMPT";
    public static final String EXTRA_PORT = "port";
    public static final String EXTRA_ALLOW_LAN = "allow_lan";

    public static final String PREFS = "proxy_prefs";
    private static final String KEY_PORT = "port";
    private static final String KEY_ALLOW_LAN = "allow_lan";
    private static final String KEY_ENABLED = "enabled";
    public static final int DEFAULT_PORT = 15555;

    public static final int NOTIFY_RUNNING = 5111;
    public static final int NOTIFY_PROMPT = 5112;
    public static final int NOTIFY_EVENT = 5113;
    private static final String CHANNEL_RUNNING = "adb_proxy_running";
    private static final String CHANNEL_PROMPT = "adb_proxy_prompt";
    private static final String CHANNEL_EVENT = "adb_monitor_events";

    private static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";

    private static volatile boolean sRunning = false;
    private static volatile int sPort = 0;
    private static volatile String sBindHost = "";
    private static volatile String sLastError = "";

    public static boolean isRunning() {
        return sRunning;
    }

    public static int getRunningPort() {
        return sPort;
    }

    public static String getRunningBindHost() {
        return sBindHost == null ? "" : sBindHost;
    }

    public static String getLastError() {
        return sLastError == null ? "" : sLastError;
    }

    public static int getSavedPort(Context context) {
        return prefs(context).getInt(KEY_PORT, DEFAULT_PORT);
    }

    public static boolean isSavedAllowLan(Context context) {
        return prefs(context).getBoolean(KEY_ALLOW_LAN, false);
    }

    /** 用户是否仍处于“已启用”状态；默认 false，避免安装后被系统重建时自动起服务。 */
    public static boolean isEnabled(Context context) {
        return prefs(context).getBoolean(KEY_ENABLED, false);
    }

    /** 写入启用/停用标志；apply 异步提交，读取端以 prefs 缓存为准。 */
    public static void setEnabled(Context context, boolean enabled) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply();
    }

    public static void saveConfig(Context context, int port, boolean allowLan) {
        prefs(context).edit().putInt(KEY_PORT, port).putBoolean(KEY_ALLOW_LAN, allowLan).apply();
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** 取消“待确认”高优先级通知（例如用户已经回到应用界面时）。 */
    public static void cancelPromptNotification(Context context) {
        try {
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.cancel(NOTIFY_PROMPT);
            }
        } catch (Throwable ignored) {
            // ignore
        }
    }

    private Handler mainHandler;
    private HistoryStore history;
    private AdbProxyServer server;
    private final AtomicInteger eventNotifySeq = new AtomicInteger(0);
    private final Object proxyLock = new Object();
    private volatile boolean destroyed = false;

    private Shizuku.UserServiceArgs userServiceArgs;
    private final Object shizukuLock = new Object();
    private IShellRunner shellRunner;
    private boolean shizukuBinding = false;
    private CountDownLatch shizukuLatch = new CountDownLatch(0);
    private String lastShizukuError = "";

    private final AdbProxyServer.ShellHandler shellHandler = new AdbProxyServer.ShellHandler() {
        @Override
        public void onShellRequest(String command, boolean shellV2, String clientInfo,
                                   AdbProxyServer.ShellChannel channel) {
            handleIncomingShell(command, shellV2, clientInfo, channel);
        }
    };

    private final AdbProxyServer.Logger serverLogger = new AdbProxyServer.Logger() {
        @Override
        public void log(String message) {
            Log.i(TAG, message);
            AppLog.info(AppLogStore.Category.PORT_PROXY, message);
        }
    };

    private final Shizuku.OnBinderDeadListener binderDeadListener = new Shizuku.OnBinderDeadListener() {
        @Override
        public void onBinderDead() {
            synchronized (shizukuLock) {
                shellRunner = null;
                shizukuBinding = false;
                lastShizukuError = "Shizuku 服务已断开";
            }
            AppLog.warn(AppLogStore.Category.SHIZUKU, "Shizuku binder 已断开");
        }
    };

    private final ServiceConnection shizukuConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            IShellRunner runner = null;
            String error = null;
            if (binder != null && binder.pingBinder()) {
                runner = IShellRunner.Stub.asInterface(binder);
            } else {
                error = "Shizuku 用户服务返回了空的 Binder";
            }
            finishBind(runner, error);
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            synchronized (shizukuLock) {
                shellRunner = null;
                shizukuBinding = false;
                lastShizukuError = "Shizuku 用户服务已断开";
            }
            AppLog.warn(AppLogStore.Category.SHIZUKU, "Shizuku 用户服务已断开");
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        AppLog.info(AppLogStore.Category.PORT_PROXY, "代理服务已创建");
        mainHandler = new Handler(Looper.getMainLooper());
        history = new HistoryStore(this);
        createNotificationChannels();
        userServiceArgs = new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), ShellRunnerService.class.getName()))
                .daemon(false)
                .processNameSuffix("shell")
                .debuggable(false)
                .version(2)
                .tag("gate-shell");
        try {
            Shizuku.addBinderDeadListener(binderDeadListener);
        } catch (Throwable ignored) {
            // Shizuku 未安装/Provider 不可用时，代理仍能提示，但命令无法执行
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_REFRESH_PROMPT.equals(action)) {
            // 以 startForegroundService 调用时也必须重新声明前台通知。
            // 刷新提示不改变用户启用/停用标志。
            startForegroundCompat(buildRunningNotification(sRunning
                    ? "运行中 · " + sBindHost + ":" + sPort + " · 自动执行并检查风险"
                    : "ADB 代理端口已停止"));
            notifyPromptChanged();
            if (!sRunning) {
                stopSelf();
            }
            return START_STICKY;
        }
        if (ACTION_STOP.equals(action)) {
            sLastError = "";
            setEnabled(this, false);
            AppLog.info(AppLogStore.Category.PORT_PROXY, "代理端口已停止");
            stopSelf();
            return START_NOT_STICKY;
        }

        // 系统重建（intent 为 null）：仅当用户此前未主动停用才恢复；否则直接停止且不保留粘性。
        if (intent == null && !isEnabled(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }

        sLastError = "";
        int port;
        boolean allowLan;
        if (intent != null && intent.hasExtra(EXTRA_PORT)) {
            port = intent.getIntExtra(EXTRA_PORT, DEFAULT_PORT);
            allowLan = intent.getBooleanExtra(EXTRA_ALLOW_LAN, false);
        } else {
            // 被系统重启（intent 为 null）或从通知进入时，沿用上次保存的配置。
            port = getSavedPort(this);
            allowLan = isSavedAllowLan(this);
        }
        saveConfig(this, port, allowLan);
        setEnabled(this, true);

        startForegroundCompat(buildRunningNotification(
                "正在启动 ADB 代理端口（" + (allowLan ? "0.0.0.0" : "127.0.0.1") + ":" + port + "）…"));
        startServerAsync(port, allowLan);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        try {
            Shizuku.removeBinderDeadListener(binderDeadListener);
        } catch (Throwable ignored) {
            // ignore
        }
        stopServer();
        ProxyPromptManager.cancelAll();
        cancelPromptNotification(this);
        try {
            if (shellRunner != null || shizukuBinding) {
                Shizuku.unbindUserService(userServiceArgs, shizukuConnection, true);
            }
        } catch (Throwable ignored) {
            // ignore
        }
        finishBind(null, null);
        if (mainHandler != null) {
            mainHandler.removeCallbacksAndMessages(null);
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (Throwable ignored) {
            // ignore
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void startServerAsync(final int port, final boolean allowLan) {
        final String host = allowLan ? "0.0.0.0" : "127.0.0.1";
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                stopServer();
                sLastError = "";
                sRunning = false;
                sPort = 0;
                sBindHost = "";
                try {
                    AdbProxyServer s = new AdbProxyServer(host, port, shellHandler, serverLogger);
                    s.start();
                    synchronized (proxyLock) {
                        if (destroyed) {
                            s.stop();
                            return;
                        }
                        server = s;
                        sPort = s.getPort();
                        sBindHost = host;
                        sRunning = true;
                    }
                    AppLog.info(AppLogStore.Category.PORT_PROXY,
                            "代理端口已监听 " + host + ":" + s.getPort());
                    if ("0.0.0.0".equals(host)) {
                        AppLog.warn(AppLogStore.Category.PORT_PROXY,
                                "已开放局域网监听 " + host + ":" + s.getPort()
                                        + "；同一 Wi-Fi 下未配对设备均可连接，且为明文传输");
                    }
                    updateRunningNotification("运行中 · " + host + ":" + s.getPort()
                            + " · 自动执行并检查风险；高风险需确认");
                    warmUpShizuku();
                    notifyPromptChanged();
                } catch (Exception e) {
                    if (destroyed) {
                        return;
                    }
                    String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    if (message.contains("EADDRINUSE")) {
                        message = "端口 " + port + " 已被占用，请换一个端口";
                    } else if (message.contains("EACCES")) {
                        message = "没有权限监听端口 " + port + "（1024 以下端口不可用）";
                    } else {
                        message = "无法监听 " + host + ":" + port + "：" + message;
                    }
                    sLastError = message;
                    sRunning = false;
                    sPort = 0;
                    sBindHost = "";
                    setEnabled(AdbProxyService.this, false);
                    AppLog.error(AppLogStore.Category.PORT_PROXY, "代理端口启动失败：" + message);
                    Log.w(TAG, "代理端口启动失败：" + message);
                    notifyPromptChanged();
                    stopSelf();
                }
            }
        }, "adb-proxy-start");
        t.setDaemon(true);
        t.start();
    }

    private void stopServer() {
        AdbProxyServer old;
        synchronized (proxyLock) {
            old = server;
            server = null;
            sRunning = false;
            sPort = 0;
            sBindHost = "";
        }
        if (old != null) {
            old.stop();
        }
    }

    // ---------- Shizuku 用户服务 ----------

    private boolean isShizukuAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private int shizukuPermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private void warmUpShizuku() {
        boolean started = false;
        synchronized (shizukuLock) {
            if (shellRunner != null || shizukuBinding) {
                return;
            }
            if (!isShizukuAlive() || shizukuPermission() != PackageManager.PERMISSION_GRANTED) {
                return;
            }
            shizukuBinding = true;
            shizukuLatch = new CountDownLatch(1);
            started = true;
        }
        if (started && mainHandler != null) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    bindNow();
                }
            });
        }
    }

    private void bindNow() {
        if (!isShizukuAlive() || shizukuPermission() != PackageManager.PERMISSION_GRANTED) {
            finishBind(null, "Shizuku 未运行或未授权");
            return;
        }
        try {
            Shizuku.bindUserService(userServiceArgs, shizukuConnection);
        } catch (Throwable t) {
            AppLog.exception(t);
            finishBind(null, "绑定 Shizuku 用户服务失败：" + t.getClass().getSimpleName()
                    + "：" + t.getMessage());
        }
    }

    private void finishBind(IShellRunner runner, String error) {
        synchronized (shizukuLock) {
            shellRunner = runner;
            shizukuBinding = false;
            if (runner != null) {
                lastShizukuError = "";
            } else if (error != null) {
                lastShizukuError = error;
            }
            if (shizukuLatch != null) {
                shizukuLatch.countDown();
            }
        }
        if (runner != null) {
            AppLog.info(AppLogStore.Category.SHIZUKU, "Shizuku 用户服务已绑定，命令执行器可用");
        } else if (error != null) {
            AppLog.warn(AppLogStore.Category.SHIZUKU, "Shizuku 用户服务绑定失败：" + error);
        }
    }

    private IShellRunner acquireRunner(long timeoutMs) throws InterruptedException {
        if (shellRunner != null) {
            return shellRunner;
        }
        if (!isShizukuAlive() || shizukuPermission() != PackageManager.PERMISSION_GRANTED) {
            lastShizukuError = isShizukuAlive() ? "Shizuku 未授权本应用" : "Shizuku 未运行";
            return null;
        }
        boolean shouldBind = false;
        CountDownLatch latch;
        synchronized (shizukuLock) {
            if (shellRunner != null) {
                return shellRunner;
            }
            if (!shizukuBinding) {
                shizukuBinding = true;
                shizukuLatch = new CountDownLatch(1);
                shouldBind = true;
            }
            latch = shizukuLatch;
        }
        if (shouldBind && mainHandler != null) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    bindNow();
                }
            });
        }
        latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        return shellRunner;
    }

    // ---------- 处理 adb shell 请求 ----------

    private void handleIncomingShell(String command, boolean shellV2, String clientInfo,
                                     AdbProxyServer.ShellChannel channel) {
        final String rawCommand = command == null ? "" : command;
        if (rawCommand.trim().isEmpty()) {
            sendStderrQuietly(channel, "ADB 代理不支持交互式 shell；请发送完整命令，例如：adb shell pm list packages -3\n");
            finishQuietly(channel, 126);
            return;
        }
        if (!sRunning) {
            sendStderrQuietly(channel, "ADB 代理端口正在停止，命令没有执行。\n");
            finishQuietly(channel, 126);
            return;
        }

        final RiskAnalyzer.Assessment assessment = RiskAnalyzer.analyze(rawCommand);
        AppLog.info(AppLogStore.Category.COMMAND, "收到命令（风险等级 " + assessment.level.label
                + "，来源 " + clientInfo + "）：" + AppLogStore.sanitize(rawCommand, 200));
        if (assessment.level != RiskAnalyzer.Level.HIGH) {
            // 只监控模式：安全/低/中风险直接经 Shizuku 执行，完成后只在通知栏告知。
            handleAutoShell(rawCommand, assessment, clientInfo, channel);
            return;
        }

        // 高风险命令：先进入待确认队列，由界面弹出对话框；拒绝、超时都不会执行。
        String preview = previewForWaiting(rawCommand);
        try {
            channel.sendStderr(("【ADB 命令监控】发现高风险 ADB 命令，等待手机端确认："
                    + preview + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.i(TAG, "发送等待提示失败（客户端可能已断开）：" + e.getMessage());
            return;
        }

        final ProxyPromptManager.PendingRequest req =
                ProxyPromptManager.submit(rawCommand, assessment, clientInfo);
        if (req == null) {
            sendStderrQuietly(channel, "待确认的高风险命令过多，请稍后再试，本次命令没有执行。\n");
            finishQuietly(channel, 126);
            history.add(assessment.level.label, "代理端口：待确认过多，未执行",
                    assessment.normalizedCommand);
            AppLog.warn(AppLogStore.Category.COMMAND, "待确认高风险命令过多，本次命令未执行");
            notifyPromptChanged();
            return;
        }

        channel.setCloseListener(new Runnable() {
            @Override
            public void run() {
                if (ProxyPromptManager.isPending(req.id)) {
                    ProxyPromptManager.expire(req.id);
                }
            }
        });
        notifyPromptChanged();

        boolean handled = req.await(ProxyPromptManager.TIMEOUT_MS);
        boolean timedOut = false;
        if (!handled) {
            timedOut = ProxyPromptManager.expire(req.id);
            handled = req.isDecided();
            if (!handled) {
                // 极端情况下被中断又没能完成清理；按拒绝处理。
                timedOut = true;
            }
        }

        boolean allowed = req.isAllowed();
        if (!channel.isOpen()) {
            history.add(assessment.level.label, "代理端口：客户端已断开，未执行",
                    assessment.normalizedCommand);
            AppLog.warn(AppLogStore.Category.COMMAND, "客户端已断开，高风险命令未执行");
            notifyPromptChanged();
            Log.i(TAG, "adb 客户端已断开，未执行：" + preview);
            return;
        }

        if (!allowed) {
            String reason = timedOut
                    ? "等待确认超时（" + (ProxyPromptManager.TIMEOUT_MS / 1000) + " 秒），命令没有执行。\n"
                    : "已取消，高风险命令没有执行。\n";
            sendStderrQuietly(channel, reason);
            finishQuietly(channel, 126);
            history.add(assessment.level.label, timedOut ? "代理端口：高风险超时未执行" : "代理端口：高风险已拒绝",
                    assessment.normalizedCommand);
            AppLog.warn(AppLogStore.Category.COMMAND, timedOut
                    ? "高风险命令等待确认超时（120 秒），未执行"
                    : "用户拒绝高风险命令，未执行");
            notifyPromptChanged();
            Log.i(TAG, (timedOut ? "高风险超时拒绝：" : "用户拒绝高风险命令：") + preview);
            return;
        }

        if (!channel.isOpen()) {
            history.add(assessment.level.label, "代理端口：客户端已断开，未执行",
                    assessment.normalizedCommand);
            AppLog.warn(AppLogStore.Category.COMMAND, "客户端已断开，高风险命令未执行");
            notifyPromptChanged();
            return;
        }

        AppLog.info(AppLogStore.Category.COMMAND, "用户允许执行高风险命令（来源 " + clientInfo + "）");
        Log.i(TAG, "用户允许执行高风险命令（来自 " + clientInfo + "）：" + preview);
        ExecResult result = executeViaShizuku(rawCommand);
        if (!channel.isOpen()) {
            history.add(assessment.level.label, "代理端口：客户端已断开，结果未回传",
                    assessment.normalizedCommand);
            notifyPromptChanged();
            return;
        }
        try {
            if (result.stdout != null && result.stdout.length > 0) {
                channel.sendStdout(result.stdout);
            }
            if (result.stderr != null && result.stderr.length > 0) {
                channel.sendStderr(result.stderr);
            }
            channel.finish(result.exitCode);
            if (result.executed) {
                history.add(assessment.level.label,
                        "代理端口：高风险已执行（退出码 " + result.exitCode + "）",
                        assessment.normalizedCommand);
                AppLog.info(AppLogStore.Category.COMMAND,
                        "高风险命令已执行，退出码 " + result.exitCode
                                + "；stdout：" + outputSummary(result.stdout)
                                + "；stderr：" + outputSummary(result.stderr));
            } else {
                history.add(assessment.level.label, "代理端口：未执行（Shizuku 不可用）",
                        assessment.normalizedCommand);
                AppLog.warn(AppLogStore.Category.COMMAND,
                        "高风险命令未执行（Shizuku 执行器不可用）");
            }
        } catch (IOException e) {
            AppLog.exception(e);
            Log.i(TAG, "向 adb 客户端回传结果失败：" + e.getMessage());
            history.add(assessment.level.label, "代理端口：回传失败",
                    assessment.normalizedCommand);
        } finally {
            notifyPromptChanged();
        }
    }

    /** 非高风险命令：自动经 Shizuku 执行，完成后只在通知栏告知（不弹对话框）。 */
    private void handleAutoShell(String rawCommand, RiskAnalyzer.Assessment assessment,
                                 String clientInfo, AdbProxyServer.ShellChannel channel) {
        String preview = previewForWaiting(rawCommand);
        if (!channel.isOpen()) {
            history.add(assessment.level.label, "代理端口：客户端已断开，未执行",
                    assessment.normalizedCommand);
            try {
                postExecutionNotification(assessment, rawCommand,
                        notExecuted("客户端已断开，命令没有执行。\n"), preview);
            } catch (Throwable t) {
                Log.w(TAG, "发送命令监控通知失败", t);
            }
            notifyPromptChanged();
            return;
        }
        Log.i(TAG, "自动执行（" + assessment.level.label + "，来自 " + clientInfo + "）：" + preview);
        ExecResult result = executeViaShizuku(rawCommand);
        if (!channel.isOpen()) {
            history.add(assessment.level.label, "代理端口：客户端已断开，结果未回传",
                    assessment.normalizedCommand);
            try {
                postExecutionNotification(assessment, rawCommand, result, preview);
            } catch (Throwable t) {
                Log.w(TAG, "发送命令监控通知失败", t);
            }
            notifyPromptChanged();
            return;
        }
        try {
            if (result.stdout != null && result.stdout.length > 0) {
                channel.sendStdout(result.stdout);
            }
            if (result.stderr != null && result.stderr.length > 0) {
                channel.sendStderr(result.stderr);
            }
            channel.finish(result.exitCode);
            if (result.executed) {
                history.add(assessment.level.label,
                        "代理端口：已自动执行（退出码 " + result.exitCode + "）",
                        assessment.normalizedCommand);
                AppLog.info(AppLogStore.Category.COMMAND,
                        "命令自动执行完成，退出码 " + result.exitCode
                                + "；stdout：" + outputSummary(result.stdout)
                                + "；stderr：" + outputSummary(result.stderr));
            } else {
                history.add(assessment.level.label, "代理端口：未执行（Shizuku 不可用）",
                        assessment.normalizedCommand);
                AppLog.warn(AppLogStore.Category.COMMAND,
                        "命令未执行（Shizuku 执行器不可用）");
            }
        } catch (IOException e) {
            AppLog.exception(e);
            Log.i(TAG, "向 adb 客户端回传结果失败：" + e.getMessage());
            history.add(assessment.level.label, "代理端口：回传失败",
                    assessment.normalizedCommand);
        } finally {
            try {
                postExecutionNotification(assessment, rawCommand, result, preview);
            } catch (Throwable t) {
                Log.w(TAG, "发送命令监控通知失败", t);
            }
            notifyPromptChanged();
        }
    }

    /** 命令输出摘要：先脱敏再截断到约 200 字符；空输出标记为“（空）”，不记录完整大输出。 */
    private static String outputSummary(byte[] output) {
        if (output == null || output.length == 0) {
            return "（空）";
        }
        String text = new String(output, StandardCharsets.UTF_8);
        if (text.trim().isEmpty()) {
            return "（空）";
        }
        return AppLogStore.sanitize(text, 200);
    }

    private static String previewForWaiting(String command) {
        String oneLine = command.replace('\n', ' ').replace('\r', ' ').trim();
        if (oneLine.length() <= 120) {
            return oneLine;
        }
        return oneLine.substring(0, 120) + "…";
    }

    private static void sendStderrQuietly(AdbProxyServer.ShellChannel channel, String text) {
        try {
            if (channel.isOpen()) {
                channel.sendStderr(text.getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException ignored) {
            // 客户端已断开
        }
    }

    private static void finishQuietly(AdbProxyServer.ShellChannel channel, int exitCode) {
        try {
            if (channel.isOpen()) {
                channel.finish(exitCode);
            }
        } catch (IOException ignored) {
            // 客户端已断开
        }
    }

    private static final class ExecResult {
        final int exitCode;
        final byte[] stdout;
        final byte[] stderr;
        final boolean executed;

        ExecResult(int exitCode, byte[] stdout, byte[] stderr, boolean executed) {
            this.exitCode = exitCode;
            this.stdout = stdout == null ? new byte[0] : stdout;
            this.stderr = stderr == null ? new byte[0] : stderr;
            this.executed = executed;
        }
    }

    private ExecResult notExecuted(String message) {
        return new ExecResult(126, new byte[0], message.getBytes(StandardCharsets.UTF_8), false);
    }

    private ExecResult executeViaShizuku(String command) {
        if (!isShizukuAlive()) {
            return notExecuted("Shizuku 未运行，命令没有执行。请先启动 Shizuku 后再试。\n");
        }
        if (shizukuPermission() != PackageManager.PERMISSION_GRANTED) {
            return notExecuted("Shizuku 尚未授权本应用，命令没有执行。请回到应用授权后再试。\n");
        }
        IShellRunner runner;
        try {
            runner = acquireRunner(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return notExecuted("等待 Shizuku 服务连接时被中断，命令没有执行。\n");
        }
        if (runner == null) {
            String detail = lastShizukuError == null || lastShizukuError.isEmpty()
                    ? "" : "（" + lastShizukuError + "）";
            AppLog.warn(AppLogStore.Category.SHIZUKU, "命令执行器不可用："
                    + (lastShizukuError == null ? "未知原因" : lastShizukuError));
            return notExecuted("无法连接 Shizuku 用户服务" + detail + "，命令没有执行。\n");
        }
        try {
            String raw = runner.runV2(command);
            if (raw == null) {
                return notExecuted("Shizuku 返回了空结果，命令没有执行。\n");
            }
            int first = raw.indexOf('\n');
            int second = first < 0 ? -1 : raw.indexOf('\n', first + 1);
            if (first < 0 || second < 0) {
                return notExecuted("Shizuku 返回结果格式异常，命令没有执行。\n");
            }
            String codeText = raw.substring(0, first).trim();
            int code;
            try {
                code = Integer.parseInt(codeText);
            } catch (NumberFormatException e) {
                return notExecuted("Shizuku 返回退出码异常（" + codeText + "），命令没有执行。\n");
            }
            byte[] stdout = Base64.decode(raw.substring(first + 1, second), Base64.DEFAULT);
            byte[] stderr = Base64.decode(raw.substring(second + 1), Base64.DEFAULT);
            return new ExecResult(code, stdout, stderr, true);
        } catch (Throwable t) {
            AppLog.exception(t);
            Log.w(TAG, "通过 Shizuku 执行失败", t);
            synchronized (shizukuLock) {
                shellRunner = null;
                shizukuBinding = false;
                lastShizukuError = "Shizuku 调用异常：" + t.getClass().getSimpleName();
            }
            return notExecuted("通过 Shizuku 执行失败：" + t.getClass().getSimpleName()
                    + "：" + t.getMessage() + "\n");
        }
    }

    // ---------- 通知 ----------

    private void createNotificationChannels() {
        if (Build.VERSION.SDK_INT < 26) {
            return;
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        NotificationChannel running = new NotificationChannel(CHANNEL_RUNNING,
                "代理端口运行状态", NotificationManager.IMPORTANCE_LOW);
        running.setDescription("显示 ADB 代理端口正在运行");
        running.setShowBadge(false);
        nm.createNotificationChannel(running);

        NotificationChannel prompt = new NotificationChannel(CHANNEL_PROMPT,
                "ADB 命令确认提醒", NotificationManager.IMPORTANCE_HIGH);
        prompt.setDescription("通过代理端口收到 ADB 命令时提醒你打开应用确认");
        prompt.enableVibration(true);
        nm.createNotificationChannel(prompt);

        NotificationChannel events = new NotificationChannel(CHANNEL_EVENT,
                "ADB 命令监控提醒", NotificationManager.IMPORTANCE_DEFAULT);
        events.setDescription("低风险和中风险命令自动执行后，在通知栏告知用途、风险与结果");
        nm.createNotificationChannel(events);
    }

    private Notification.Builder newBuilder(String channelId) {
        if (Build.VERSION.SDK_INT >= 26) {
            return new Notification.Builder(this, channelId);
        }
        // minSdk 24/25：没有通知渠道，使用旧构造器并设置高优先级。
        @SuppressWarnings("deprecation")
        Notification.Builder legacy = new Notification.Builder(this);
        return legacy;
    }

    private Notification buildRunningNotification(String contentText) {
        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPi = PendingIntent.getActivity(this, 6001, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stop = new Intent(this, AdbProxyService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 6002, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder builder = newBuilder(CHANNEL_RUNNING)
                .setSmallIcon(R.drawable.ic_stat_gate)
                .setContentTitle("ADB 命令监控 · 代理端口")
                .setContentText(contentText)
                .setStyle(new Notification.BigTextStyle().bigText(contentText))
                .setContentIntent(openPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, R.drawable.ic_stat_gate),
                        "停止端口", stopPi).build());
        if (Build.VERSION.SDK_INT < 26) {
            builder.setPriority(Notification.PRIORITY_LOW);
        }
        return builder.build();
    }

    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFY_RUNNING, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFY_RUNNING, notification);
        }
    }

    private void updateRunningNotification(String contentText) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.notify(NOTIFY_RUNNING, buildRunningNotification(contentText));
            }
        } catch (Throwable ignored) {
            // 通知失败不影响代理运行
        }
    }

    /** 任意线程可调用：根据当前待确认队列更新通知或通知界面。 */
    private void notifyPromptChanged() {
        ProxyPromptManager.Listener listener = ProxyPromptManager.getListener();
        if (listener != null) {
            cancelPromptNotification(this);
            try {
                listener.onPendingPromptsChanged();
            } catch (Throwable ignored) {
                // ignore
            }
            return;
        }
        List<ProxyPromptManager.PendingRequest> pending = ProxyPromptManager.snapshot();
        if (pending.isEmpty()) {
            cancelPromptNotification(this);
        } else {
            postPromptNotification(pending.get(pending.size() - 1), pending.size());
        }
    }

    private void postPromptNotification(ProxyPromptManager.PendingRequest req, int count) {
        try {
            Intent open = new Intent(this, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    .putExtra("open_proxy_prompt", true);
            PendingIntent openPi = PendingIntent.getActivity(this, 6010, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            String preview = previewForWaiting(req.command);
            String title = "发现高风险 ADB 命令，等待确认"
                    + (count > 1 ? "（另有 " + (count - 1) + " 条高风险待确认）" : "");
            String purpose = CommandExplainer.oneLine(
                    CommandExplainer.describePurpose(req.assessment), 120);
            String loss = CommandExplainer.oneLine(
                    CommandExplainer.describeLoss(req.assessment), 140);
            String text = "风险：" + req.assessment.level.label + " · 命令：" + preview
                    + "\n用途：" + purpose
                    + "\n可能损失：" + loss
                    + "\n点此打开 ADB 命令监控，在对话框中决定是否执行。";

            Notification.Builder builder = newBuilder(CHANNEL_PROMPT)
                    .setSmallIcon(R.drawable.ic_stat_gate)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setStyle(new Notification.BigTextStyle().bigText(text))
                    .setContentIntent(openPi)
                    .setAutoCancel(true)
                    .setOnlyAlertOnce(false);
            if (Build.VERSION.SDK_INT < 26) {
                builder.setPriority(Notification.PRIORITY_HIGH);
                builder.setDefaults(Notification.DEFAULT_ALL);
            }
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.notify(NOTIFY_PROMPT, builder.build());
            }
        } catch (Throwable t) {
            Log.w(TAG, "发送命令确认通知失败", t);
        }
    }

    /** 非高风险命令自动执行后的通知栏告知：用途、风险与损失、退出码或失败原因。 */
    private void postExecutionNotification(RiskAnalyzer.Assessment assessment, String rawCommand,
                                           ExecResult result, String preview) {
        String title = (result.executed ? "ADB 命令已执行 · " : "ADB 命令未执行 · ")
                + assessment.level.label;
        String purpose = CommandExplainer.oneLine(
                CommandExplainer.describePurpose(assessment), 120);
        String risk = CommandExplainer.oneLine(
                CommandExplainer.describeRisk(assessment), 140);
        String loss = CommandExplainer.oneLine(
                CommandExplainer.describeLoss(assessment), 140);
        StringBuilder text = new StringBuilder();
        text.append("命令：").append(preview)
                .append("\n用途：").append(purpose)
                .append("\n风险：").append(risk)
                .append("\n可能损失：").append(loss);
        if (result.executed) {
            text.append("\n退出码：").append(result.exitCode);
            if (result.stdout.length > 0) {
                String out = new String(result.stdout, StandardCharsets.UTF_8);
                text.append("\n输出：").append(CommandExplainer.oneLine(out, 160));
            }
        } else {
            String err = result.stderr.length > 0
                    ? new String(result.stderr, StandardCharsets.UTF_8) : "未知原因";
            text.append("\n原因：").append(CommandExplainer.oneLine(err, 160));
        }

        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPi = PendingIntent.getActivity(this, 6020, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = newBuilder(CHANNEL_EVENT)
                .setSmallIcon(R.drawable.ic_stat_gate)
                .setContentTitle(title)
                .setContentText("命令：" + preview + "；用途：" + purpose)
                .setStyle(new Notification.BigTextStyle().bigText(text.toString()))
                .setContentIntent(openPi)
                .setAutoCancel(true)
                .setOnlyAlertOnce(false);
        if (Build.VERSION.SDK_INT < 26) {
            builder.setPriority(Notification.PRIORITY_DEFAULT);
            builder.setDefaults(Notification.DEFAULT_ALL);
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            // 每条自动执行的命令单独占一个通知位，最多保留最近 24 条，避免后一条覆盖前一条。
            int slot = Math.floorMod(eventNotifySeq.getAndIncrement(), 24);
            nm.notify(NOTIFY_EVENT + 1 + slot, builder.build());
        }
    }
}
