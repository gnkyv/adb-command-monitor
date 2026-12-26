package com.doubao.adbgatekeeper;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.TextUtils;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/**
 * 监控模式主界面：只负责启动/停止 ADB 代理监控端口、显示 Shizuku 状态和最近记录；
 * 高风险命令才会在这里弹出居中对话框，低/中风险由代理服务自动执行并通过通知栏告知。
 */
public class MainActivity extends Activity {

    private static final int REQUEST_CODE_SHIZUKU = 4001;
    private static final int REQUEST_CODE_NOTIFY = 4002;
    private static final int REQUEST_CODE_EXPORT_LOG = 4003;
    private static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";

    private TextView statusText;
    private TextView historyText;
    private TextView proxyStatusText;
    private EditText proxyPortInput;
    private CheckBox proxyLanCheckBox;
    private Button shizukuButton;
    private Button proxyToggleButton;
    private Button clearHistoryButton;
    private Button helpButton;

    private TextView permissionStatusText;
    private Button notifyPermissionButton;
    private Button batteryOptimizationButton;
    private TextView logText;
    private Button refreshLogButton;
    private Button exportLogButton;
    private Button shareLogButton;
    private Button clearLogButton;

    private String lastPermissionSummary = "";
    private boolean lanConfirmedThisSession = false;
    private boolean lanIpWarningLogged = false;

    private HistoryStore history;
    private Handler mainHandler;
    private boolean proxyDialogShowing = false;
    private AlertDialog proxyDialog;
    private long currentProxyRequestId = 0;
    private boolean pendingStartProxyAfterNotifyPermission = false;
    private long proxyStartRequestedAt = 0;

    private final ProxyPromptManager.Listener proxyPromptListener = new ProxyPromptManager.Listener() {
        @Override
        public void onPendingPromptsChanged() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    dismissExpiredProxyDialog();
                    maybeShowPendingProxyPrompt();
                    refreshProxyUi();
                    updateHistory();
                }
            });
        }
    };

    private final Shizuku.OnBinderReceivedListener binderReceivedListener = new Shizuku.OnBinderReceivedListener() {
        @Override
        public void onBinderReceived() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    refreshShizukuStatus();
                }
            });
        }
    };

    private final Shizuku.OnBinderDeadListener binderDeadListener = new Shizuku.OnBinderDeadListener() {
        @Override
        public void onBinderDead() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    refreshShizukuStatus();
                }
            });
        }
    };

    private final Shizuku.OnRequestPermissionResultListener permissionResultListener =
            new Shizuku.OnRequestPermissionResultListener() {
                @Override
                public void onRequestPermissionResult(int requestCode, int grantResult) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            handleShizukuPermissionResult(requestCode, grantResult);
                        }
                    });
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        statusText = findViewById(R.id.statusText);
        historyText = findViewById(R.id.historyText);
        proxyStatusText = findViewById(R.id.proxyStatusText);
        proxyPortInput = findViewById(R.id.proxyPortInput);
        proxyLanCheckBox = findViewById(R.id.proxyLanCheckBox);
        shizukuButton = findViewById(R.id.shizukuButton);
        proxyToggleButton = findViewById(R.id.proxyToggleButton);
        clearHistoryButton = findViewById(R.id.clearHistoryButton);
        helpButton = findViewById(R.id.helpButton);

        permissionStatusText = findViewById(R.id.permissionStatusText);
        notifyPermissionButton = findViewById(R.id.notifyPermissionButton);
        batteryOptimizationButton = findViewById(R.id.batteryOptimizationButton);
        logText = findViewById(R.id.logText);
        refreshLogButton = findViewById(R.id.refreshLogButton);
        exportLogButton = findViewById(R.id.exportLogButton);
        shareLogButton = findViewById(R.id.shareLogButton);
        clearLogButton = findViewById(R.id.clearLogButton);

        history = new HistoryStore(this);
        mainHandler = new Handler(Looper.getMainLooper());
        proxyPortInput.setText(String.valueOf(AdbProxyService.getSavedPort(this)));
        proxyLanCheckBox.setChecked(AdbProxyService.isSavedAllowLan(this));

        shizukuButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onShizukuButtonClick();
            }
        });
        proxyToggleButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onProxyToggleClicked();
            }
        });
        clearHistoryButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                history.clear();
                updateHistory();
                Toast.makeText(MainActivity.this, "记录已清空", Toast.LENGTH_SHORT).show();
            }
        });
        helpButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showHelpDialog();
            }
        });

        refreshLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                refreshLogs();
            }
        });
        exportLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                exportLogs();
            }
        });
        shareLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                shareLogs();
            }
        });
        clearLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmClearLogs();
            }
        });
        notifyPermissionButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openNotificationSettings();
            }
        });
        batteryOptimizationButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openBatterySettings();
            }
        });

        registerShizukuListeners();
        refreshShizukuStatus();
        refreshProxyUi();
        updateHistory();
        refreshLogs();
        refreshPermissionStatus();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        maybeShowPendingProxyPrompt();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshShizukuStatus();
        refreshProxyUi();
        updateHistory();
        refreshLogs();
        refreshPermissionStatus();
        ProxyPromptManager.setListener(proxyPromptListener);
        AdbProxyService.cancelPromptNotification(this);
        maybeShowPendingProxyPrompt();
    }

    @Override
    protected void onPause() {
        if (ProxyPromptManager.getListener() == proxyPromptListener) {
            ProxyPromptManager.setListener(null);
        }
        if (AdbProxyService.isRunning() && !ProxyPromptManager.snapshot().isEmpty()) {
            requestProxyPromptRefresh();
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (ProxyPromptManager.getListener() == proxyPromptListener) {
            ProxyPromptManager.setListener(null);
        }
        if (AdbProxyService.isRunning() && !ProxyPromptManager.snapshot().isEmpty()) {
            requestProxyPromptRefresh();
        }
        // 销毁前关闭高风险对话框并清空界面状态；待确认请求仍保留在 ProxyPromptManager 中，
        // 下次回到界面时由 maybeShowPendingProxyPrompt 重新弹出。
        dismissProxyDialogOnDestroy();
        if (mainHandler != null) {
            mainHandler.removeCallbacksAndMessages(null);
        }
        try {
            Shizuku.removeBinderReceivedListener(binderReceivedListener);
            Shizuku.removeBinderDeadListener(binderDeadListener);
            Shizuku.removeRequestPermissionResultListener(permissionResultListener);
        } catch (Throwable ignored) {
            // Shizuku 不可用时无需处理
        }
        super.onDestroy();
    }

    private void dismissProxyDialogOnDestroy() {
        AlertDialog dialog = proxyDialog;
        proxyDialogShowing = false;
        proxyDialog = null;
        currentProxyRequestId = 0;
        if (dialog != null) {
            try {
                dialog.dismiss();
            } catch (Throwable ignored) {
                // 窗口可能已被系统销毁，忽略即可
            }
        }
    }

    private void registerShizukuListeners() {
        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
            Shizuku.addBinderDeadListener(binderDeadListener);
            Shizuku.addRequestPermissionResultListener(permissionResultListener);
        } catch (Throwable ignored) {
            // Shizuku 未安装或 Provider 不可用时，界面仍会显示未连接
        }
    }

    private boolean isShizukuAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void refreshShizukuStatus() {
        if (statusText == null) {
            return;
        }
        if (!isShizukuAlive()) {
            statusText.setText("Shizuku：未运行。请先打开 Shizuku 应用并启动服务；代理端口需要 Shizuku 才能执行命令。");
            statusText.setTextColor(getColor(R.color.text_primary));
            shizukuButton.setText("刷新状态");
            return;
        }
        try {
            if (Shizuku.isPreV11()) {
                statusText.setText("Shizuku：版本过旧，需要 v11 或更高版本。");
                statusText.setTextColor(getColor(R.color.risk_high));
                shizukuButton.setText("刷新状态");
                return;
            }
            int granted = Shizuku.checkSelfPermission();
            if (granted == PackageManager.PERMISSION_GRANTED) {
                int uid = Shizuku.getUid();
                String mode = uid == 0 ? "Root 权限" : "ADB / shell 权限";
                statusText.setText("Shizuku：已连接，已授权（" + mode + "，uid " + uid + "）");
                statusText.setTextColor(getColor(R.color.risk_safe));
                shizukuButton.setText("重新检查 Shizuku 状态");
            } else if (Shizuku.shouldShowRequestPermissionRationale()) {
                statusText.setText("Shizuku：已连接，但本应用的权限此前被拒绝。");
                statusText.setTextColor(getColor(R.color.risk_medium));
                shizukuButton.setText("重新请求 Shizuku 授权");
            } else {
                statusText.setText("Shizuku：已连接，尚未授权本应用。");
                statusText.setTextColor(getColor(R.color.risk_medium));
                shizukuButton.setText("授权 Shizuku");
            }
        } catch (Throwable t) {
            statusText.setText("Shizuku：连接异常（" + t.getClass().getSimpleName() + "）");
            statusText.setTextColor(getColor(R.color.risk_high));
            shizukuButton.setText("刷新状态");
        }
    }

    private void onShizukuButtonClick() {
        if (!isShizukuAlive()) {
            refreshShizukuStatus();
            showShizukuGuideDialog();
            return;
        }
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                refreshShizukuStatus();
                Toast.makeText(this, "Shizuku 已授权", Toast.LENGTH_SHORT).show();
                return;
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                showPermissionBlockedDialog();
                return;
            }
            Shizuku.requestPermission(REQUEST_CODE_SHIZUKU);
            Toast.makeText(this, "已发送授权请求，请在 Shizuku 弹窗中允许本应用", Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            AppLog.exception(t);
            refreshShizukuStatus();
            Toast.makeText(this, "请求 Shizuku 授权失败：" + t.getClass().getSimpleName(), Toast.LENGTH_LONG).show();
        }
    }

    private void handleShizukuPermissionResult(int requestCode, int grantResult) {
        if (requestCode != REQUEST_CODE_SHIZUKU) {
            return;
        }
        refreshShizukuStatus();
        if (grantResult == PackageManager.PERMISSION_GRANTED) {
            AppLog.info(AppLogStore.Category.SHIZUKU, "Shizuku 授权成功，命令执行器可用");
            Toast.makeText(this, "Shizuku 授权成功，可以启动监控端口", Toast.LENGTH_SHORT).show();
        } else {
            AppLog.warn(AppLogStore.Category.SHIZUKU, "Shizuku 授权被拒绝，命令无法执行");
            Toast.makeText(this, "Shizuku 授权被拒绝，监控端口无法执行命令", Toast.LENGTH_LONG).show();
        }
    }

    // ---------------------------------------------------------------- 代理监控端口

    private void onProxyToggleClicked() {
        if (AdbProxyService.isRunning()) {
            stopProxyService();
            return;
        }
        if (!isShizukuAlive()) {
            showShizukuGuideDialog();
            return;
        }
        try {
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                Toast.makeText(this, "请先授权 Shizuku，再启动监控端口", Toast.LENGTH_LONG).show();
                onShizukuButtonClick();
                return;
            }
        } catch (Throwable t) {
            showDialog("无法检查 Shizuku 权限", "检查 Shizuku 授权状态失败："
                    + t.getClass().getSimpleName() + "：" + t.getMessage());
            return;
        }
        int port;
        try {
            port = Integer.parseInt(readProxyPortText());
        } catch (NumberFormatException e) {
            showProxyPortInvalid();
            return;
        }
        if (port < 1024 || port > 65535) {
            showProxyPortInvalid();
            return;
        }
        boolean allowLan = proxyLanCheckBox.isChecked();
        AdbProxyService.saveConfig(this, port, allowLan);

        if (allowLan && !lanConfirmedThisSession) {
            showLanRiskConfirm(port, allowLan);
            return;
        }
        continueStartProxy(port, allowLan);
    }

    private void continueStartProxy(int port, boolean allowLan) {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            pendingStartProxyAfterNotifyPermission = true;
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_CODE_NOTIFY);
            return;
        }
        startProxyService(port, allowLan);
    }

    private void showLanRiskConfirm(final int port, final boolean allowLan) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.lan_risk_title)
                .setMessage(R.string.lan_risk_message)
                .setNegativeButton("取消", null)
                .setPositiveButton(R.string.lan_risk_confirm, (d, which) -> {
                    lanConfirmedThisSession = true;
                    AppLog.warn(AppLogStore.Category.PORT_PROXY,
                            "用户确认开放局域网连接（监听 0.0.0.0）");
                    continueStartProxy(port, allowLan);
                })
                .show();
    }

    private String readProxyPortText() {
        return proxyPortInput.getText() == null ? "" : proxyPortInput.getText().toString().trim();
    }

    private void showProxyPortInvalid() {
        showDialog("端口无效", "请输入 1024 到 65535 之间的端口号，例如 15555。\n\n"
                + "普通应用没有权限监听 1024 以下的端口。");
        proxyPortInput.requestFocus();
    }

    private void showNotificationPermissionDialog() {
        AlertDialog.Builder b = new AlertDialog.Builder(this)
                .setTitle("需要通知权限")
                .setMessage("监控模式下，安全、低风险和中风险命令执行后只能通过通知栏告诉你用途、风险和结果；"
                        + "高风险命令在后台时也需要通知提醒你回来确认。\n\n如果没有通知权限，将无法启动监控端口。"
                        + "请在系统设置中允许本应用发送通知后再启动。")
                .setNegativeButton("知道了", null);
        if (Build.VERSION.SDK_INT >= 26) {
            b.setNeutralButton("去设置", (d, which) -> {
                try {
                    Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
                    startActivity(i);
                } catch (Throwable t) {
                    Toast.makeText(this, "无法打开通知设置，请手动到系统设置中开启", Toast.LENGTH_LONG).show();
                }
            });
        }
        b.show();
    }

    private void requestProxyPromptRefresh() {
        try {
            Intent refresh = new Intent(this, AdbProxyService.class)
                    .setAction(AdbProxyService.ACTION_REFRESH_PROMPT);
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(refresh);
            } else {
                startService(refresh);
            }
        } catch (Throwable ignored) {
            // 后台启动受限时，未确认的高风险命令会在 120 秒后自动拒绝
        }
    }

    private void startProxyService(int port, boolean allowLan) {
        AdbProxyService.saveConfig(this, port, allowLan);
        pendingStartProxyAfterNotifyPermission = false;
        proxyStartRequestedAt = System.currentTimeMillis();
        proxyToggleButton.setText("正在启动…");
        proxyToggleButton.setEnabled(false);
        proxyPortInput.setEnabled(false);
        proxyLanCheckBox.setEnabled(false);
        proxyStatusText.setText("正在启动 ADB 监控端口（"
                + (allowLan ? "0.0.0.0" : "127.0.0.1") + ":" + port + "）…");
        proxyStatusText.setTextColor(getColor(R.color.text_primary));
        Intent intent = new Intent(this, AdbProxyService.class)
                .setAction(AdbProxyService.ACTION_START)
                .putExtra(AdbProxyService.EXTRA_PORT, port)
                .putExtra(AdbProxyService.EXTRA_ALLOW_LAN, allowLan);
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
        } catch (Throwable t) {
            proxyStartRequestedAt = 0;
            showDialog("无法启动监控端口", "启动服务失败：" + t.getClass().getSimpleName()
                    + "：" + t.getMessage());
            refreshProxyUi();
            return;
        }
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refreshProxyUi();
            }
        }, 350);
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refreshProxyUi();
            }
        }, 1200);
    }

    private void stopProxyService() {
        proxyStartRequestedAt = 0;
        proxyToggleButton.setEnabled(false);
        proxyStatusText.setText("正在停止 ADB 监控端口…");
        // 先持久化“已停用”，避免系统后续重建服务时再次拉起代理端口。
        AdbProxyService.setEnabled(this, false);
        try {
            stopService(new Intent(this, AdbProxyService.class));
        } catch (Throwable ignored) {
            // ignore
        }
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refreshProxyUi();
            }
        }, 350);
    }

    private void refreshProxyUi() {
        if (proxyStatusText == null || proxyToggleButton == null) {
            return;
        }
        boolean running = AdbProxyService.isRunning();
        if (running) {
            proxyStartRequestedAt = 0;
            int port = AdbProxyService.getRunningPort();
            String bindHost = AdbProxyService.getRunningBindHost();
            boolean lan = "0.0.0.0".equals(bindHost);
            String connectHost = "127.0.0.1";
            String lanIpWarning = "";
            if (lan) {
                String ip = NetworkUtils.getLocalIPv4(this);
                if (ip != null) {
                    connectHost = ip;
                    lanIpWarningLogged = false;
                } else {
                    connectHost = null;
                    lanIpWarning = "\n当前未连接可用 Wi-Fi，局域网连接可能失败。";
                    if (!lanIpWarningLogged) {
                        lanIpWarningLogged = true;
                        AppLog.warn(AppLogStore.Category.PORT_PROXY,
                                "代理端口运行中，但未获取到可用局域网 IPv4 地址");
                    }
                }
            } else {
                lanIpWarningLogged = false;
            }
            StringBuilder textBuilder = new StringBuilder("ADB 监控端口运行中：监听 ")
                    .append(bindHost).append(":").append(port).append('\n');
            if (lan && connectHost != null) {
                textBuilder.append("局域网连接：在电脑或同一局域网的设备上执行 adb connect ")
                        .append(connectHost).append(":").append(port)
                        .append("（手机与电脑需在同一网络）\n");
            } else if (!lan) {
                textBuilder.append("本机连接：执行 adb connect 127.0.0.1:").append(port).append('\n');
            }
            if (connectHost != null) {
                textBuilder.append("发送命令：adb -s ").append(connectHost).append(":").append(port)
                        .append(" shell pm list packages -3\n");
            }
            textBuilder.append("监控规则：安全、低风险和中风险自动经 Shizuku 执行，完成后只在通知栏告知用途、风险和结果；")
                    .append("高风险命令会弹出对话框，等你允许后才执行。")
                    .append(lanIpWarning);
            proxyStatusText.setText(textBuilder.toString());
            proxyStatusText.setTextColor(getColor(R.color.risk_safe));
            proxyToggleButton.setText(R.string.proxy_stop);
            proxyToggleButton.setEnabled(true);
            proxyPortInput.setEnabled(false);
            proxyLanCheckBox.setEnabled(false);
            return;
        }

        String error = AdbProxyService.getLastError();
        long now = System.currentTimeMillis();
        if (proxyStartRequestedAt > 0 && TextUtils.isEmpty(error)
                && now - proxyStartRequestedAt < 4000) {
            proxyStatusText.setText("正在启动 ADB 监控端口…");
            proxyStatusText.setTextColor(getColor(R.color.text_primary));
            proxyToggleButton.setText("正在启动…");
            proxyToggleButton.setEnabled(false);
            proxyPortInput.setEnabled(false);
            proxyLanCheckBox.setEnabled(false);
            mainHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    refreshProxyUi();
                }
            }, 500);
            return;
        }
        proxyStartRequestedAt = 0;

        String text = "端口未启动。默认监听 127.0.0.1:15555，仅本机可连接；勾选“允许局域网连接”后，"
                + "可用电脑 adb connect 手机IP:端口。";
        int color = getColor(R.color.text_primary);
        if (!TextUtils.isEmpty(error)) {
            text = "启动失败：" + error + "\n\n请检查端口是否被占用或换一个端口后重试。";
            color = getColor(R.color.risk_high);
        }
        proxyStatusText.setText(text);
        proxyStatusText.setTextColor(color);
        proxyToggleButton.setText(R.string.proxy_start);
        proxyToggleButton.setEnabled(true);
        proxyPortInput.setEnabled(true);
        proxyLanCheckBox.setEnabled(true);
    }

    // ---------------------------------------------------------------- 高风险对话框

    private void dismissExpiredProxyDialog() {
        if (proxyDialogShowing && proxyDialog != null
                && (currentProxyRequestId == 0 || !ProxyPromptManager.isPending(currentProxyRequestId))) {
            AlertDialog dialog = proxyDialog;
            proxyDialogShowing = false;
            currentProxyRequestId = 0;
            proxyDialog = null;
            try {
                dialog.dismiss();
            } catch (Throwable ignored) {
                // ignore
            }
        }
    }

    private void maybeShowPendingProxyPrompt() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (proxyDialogShowing) {
            return;
        }
        ProxyPromptManager.PendingRequest req = ProxyPromptManager.oldest();
        if (req == null) {
            return;
        }
        if (!ProxyPromptManager.isPending(req.id)) {
            ProxyPromptManager.expire(req.id);
            return;
        }
        showHighRiskDialog(req);
    }

    private void showHighRiskDialog(final ProxyPromptManager.PendingRequest req) {
        final RiskAnalyzer.Assessment assessment = req.assessment;
        String preview = assessment.normalizedCommand;
        if (preview.length() > 700) {
            preview = preview.substring(0, 700) + "…";
        }
        String message = "来源：" + req.clientInfo + "（ADB 代理端口）\n"
                + "风险等级：" + assessment.level.label + "\n\n"
                + "【这条命令是干什么的】\n"
                + CommandExplainer.describePurpose(assessment) + "\n\n"
                + "【可能带来的风险】\n"
                + CommandExplainer.describeRisk(assessment) + "\n\n"
                + "【可能造成的损失】\n"
                + CommandExplainer.describeLoss(assessment) + "\n\n"
                + "【命令原文】\n" + (preview.isEmpty() ? "（空）" : preview) + "\n\n"
                + "如不确定来源，请点“取消并拒绝”。最多等待 120 秒，超时会自动拒绝。";

        proxyDialogShowing = true;
        currentProxyRequestId = req.id;
        // 明确使用悬浮的浅色对话框主题，避免铺满全屏；屏幕阅读器会自动读出标题和正文。
        AlertDialog dialog = new AlertDialog.Builder(this,
                android.R.style.Theme_Material_Light_Dialog_Alert)
                .setTitle("高风险命令 · 是否允许执行？")
                .setMessage(message)
                .setCancelable(false)
                .setNegativeButton("取消并拒绝", (d, which) -> decideHighRisk(req.id, false))
                .setPositiveButton("仍要执行", (d, which) -> decideHighRisk(req.id, true))
                .create();
        dialog.setOnShowListener(d -> {
            Button negative = dialog.getButton(AlertDialog.BUTTON_NEGATIVE);
            if (negative != null) {
                negative.requestFocus();
            }
        });
        dialog.setOnDismissListener(d -> {
            proxyDialogShowing = false;
            proxyDialog = null;
            currentProxyRequestId = 0;
            if (mainHandler != null) {
                mainHandler.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        maybeShowPendingProxyPrompt();
                        refreshProxyUi();
                        updateHistory();
                    }
                }, 150);
            }
        });
        proxyDialog = dialog;
        dialog.show();
        proxyStatusText.announceForAccessibility("发现高风险 ADB 命令，请阅读对话框并决定是否允许执行");
    }

    private void decideHighRisk(long requestId, boolean allow) {
        boolean ok = ProxyPromptManager.decide(requestId, allow);
        if (!ok) {
            Toast.makeText(this, "该命令已超时或已失效", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(this, allow ? "已允许，正在经 Shizuku 执行" : "已拒绝，命令没有执行",
                Toast.LENGTH_SHORT).show();
    }

    // ---------------------------------------------------------------- 对话框与说明

    private void showShizukuGuideDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Shizuku 未运行")
                .setMessage("本工具需要 Shizuku 提供 ADB / shell 权限，才能在监控端口收到命令时执行它。\n\n"
                        + "请先安装并打开 Shizuku，按应用内指引启动服务（Android 11 及以上可使用无线调试启动，不需要电脑），"
                        + "再回到这里点“刷新状态”。")
                .setNegativeButton("知道了", null)
                .setNeutralButton("打开 Shizuku", (d, which) -> launchShizuku())
                .show();
    }

    private void showPermissionBlockedDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Shizuku 权限被拒绝")
                .setMessage("本应用之前请求 Shizuku 授权时被拒绝且不再询问。\n\n"
                        + "请打开 Shizuku 应用，检查本应用的授权状态；也可以卸载后重新安装本应用再发起授权请求。")
                .setNegativeButton("知道了", null)
                .setNeutralButton("打开 Shizuku", (d, which) -> launchShizuku())
                .show();
    }

    private void launchShizuku() {
        Intent launch = getPackageManager().getLaunchIntentForPackage(SHIZUKU_PACKAGE);
        if (launch == null) {
            Toast.makeText(this, "没有找到 Shizuku 应用，请先安装 Shizuku", Toast.LENGTH_LONG).show();
            return;
        }
        try {
            startActivity(launch);
        } catch (Throwable t) {
            Toast.makeText(this, "无法打开 Shizuku：" + t.getClass().getSimpleName(), Toast.LENGTH_LONG).show();
        }
    }

    private void showHelpDialog() {
        String message = "1. 先安装并启动 Shizuku，点“连接 / 授权 Shizuku”，在 Shizuku 弹窗里选择允许。\n\n"
                + "2. 在“ADB 代理监控端口”区确认端口（默认 15555），点“启动 ADB 监控端口”。Android 13 及以上会请求通知权限；"
                + "监控模式依赖通知栏告知低风险命令，必须允许通知才能启动。\n\n"
                + "3. 在电脑或本机 Termux 中执行 adb connect 127.0.0.1:15555 连接，再用 adb -s 127.0.0.1:15555 shell 命令 发送命令。"
                + "勾选“允许局域网连接”后监听 0.0.0.0，同一 Wi-Fi 下的电脑可连接手机IP:端口。\n\n"
                + "4. 每条通过端口的 shell 命令都会先分析风险：安全、低风险和中风险命令自动经 Shizuku 执行，"
                + "完成后只在通知栏告知命令用途、风险和损失、退出码或失败原因，不弹对话框；"
                + "高风险命令会在应用内弹出居中对话框，说明这条命令是干什么的、可能带来什么风险和损失，由你选择“仍要执行”或“取消并拒绝”。"
                + "应用在后台时会发高优先级通知提醒你回来确认；最多等待 120 秒，超时或拒绝都不会执行。\n\n"
                + "5. 代理端口只支持完整的 shell 命令；不支持交互式空命令、adb exec-out、文件传输（push/pull/install）、端口转发、sync 和 stdin 输入。"
                + "每条命令最长执行 30 秒，stdout 最多 100 KB、stderr 最多 64 KB。\n\n"
                + "6. 端口只覆盖主动连到这个端口的客户端；其他应用直接调用 Shizuku、Runtime.exec 或系统 ADB 端口的命令，无 Root 下仍无法截获。\n\n"
                + "7. 最近 50 条监控记录保存在本应用私有目录，可一键清空。\n\n"
                + "8. “应用日志”区块记录端口/代理服务、Shizuku 绑定与授权、命令处理结果和关键异常，"
                + "可刷新查看、通过系统文件选择器导出为文本、分享或清空；导出不需要存储权限。";
        new AlertDialog.Builder(this)
                .setTitle("使用说明")
                .setMessage(message)
                .setPositiveButton("知道了", null)
                .show();
    }

    private void showDialog(String title, String message) {
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("知道了", null)
                .show();
    }

    private void updateHistory() {
        historyText.setText(history.displayText());
    }

    // ---------------------------------------------------------------- 应用日志 UI

    private void refreshLogs() {
        if (logText != null) {
            logText.setText(AppLog.displayText());
        }
    }

    private void confirmClearLogs() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.log_clear)
                .setMessage(R.string.log_clear_confirm)
                .setNegativeButton("取消", null)
                .setPositiveButton("清空", (d, which) -> {
                    AppLog.clear();
                    refreshLogs();
                    Toast.makeText(this, "日志已清空", Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private void exportLogs() {
        String timestamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.getDefault())
                .format(new Date());
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TITLE, "adb-monitor-log-" + timestamp + ".txt");
        try {
            startActivityForResult(intent, REQUEST_CODE_EXPORT_LOG);
        } catch (Throwable t) {
            AppLog.exception(t);
            Toast.makeText(this, R.string.log_export_failed, Toast.LENGTH_LONG).show();
        }
    }

    private void shareLogs() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.log_share)
                .setMessage(R.string.log_share_confirm_message)
                .setNegativeButton("取消", null)
                .setPositiveButton("继续分享", (d, which) -> doShareLogs())
                .show();
    }

    private void doShareLogs() {
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_TEXT, AppLog.exportText(this));
        try {
            startActivity(Intent.createChooser(send, getString(R.string.log_share)));
        } catch (Throwable t) {
            AppLog.exception(t);
            Toast.makeText(this, "无法分享日志", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_CODE_EXPORT_LOG) {
            return;
        }
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        String content = AppLog.exportText(this);
        OutputStream os = null;
        try {
            os = getContentResolver().openOutputStream(uri);
            if (os == null) {
                AppLog.exception(new IllegalStateException("打开日志输出流返回 null"));
                Toast.makeText(this, R.string.log_export_failed, Toast.LENGTH_LONG).show();
                return;
            }
            os.write(content.getBytes(StandardCharsets.UTF_8));
            os.flush();
            Toast.makeText(this, R.string.log_export_success, Toast.LENGTH_SHORT).show();
        } catch (Throwable t) {
            AppLog.exception(t);
            Toast.makeText(this, R.string.log_export_failed, Toast.LENGTH_LONG).show();
        } finally {
            if (os != null) {
                try {
                    os.close();
                } catch (Throwable ignored) {
                    // 关闭流失败不影响导出结果
                }
            }
        }
    }

    // ---------------------------------------------------------------- 权限与运行状态

    private void refreshPermissionStatus() {
        StringBuilder sb = new StringBuilder();
        try {
            boolean notifyGranted = true;
            if (Build.VERSION.SDK_INT >= 33) {
                notifyGranted = checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        == PackageManager.PERMISSION_GRANTED;
            }
            sb.append("通知权限：")
                    .append(notifyGranted ? "已允许" : "未允许（需通知权限告知命令结果）")
                    .append('\n');

            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            boolean ignoring = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
            sb.append("电池优化：")
                    .append(ignoring ? "已加入不优化白名单" : "系统可能在后台限制本应用")
                    .append('\n');

            String shizukuState;
            if (isShizukuAlive()) {
                shizukuState = Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
                        ? "已连接并授权" : "已连接，尚未授权";
            } else {
                shizukuState = "未运行";
            }
            sb.append("Shizuku：").append(shizukuState);

            String summary = sb.toString();
            if (!summary.equals(lastPermissionSummary)) {
                if (!lastPermissionSummary.isEmpty()) {
                    AppLog.info(AppLogStore.Category.SHIZUKU,
                            "权限/运行状态发生变化（Shizuku：" + shizukuState + "）");
                }
                lastPermissionSummary = summary;
            }
            permissionStatusText.setText(summary);
        } catch (Throwable t) {
            AppLog.exception(t);
            permissionStatusText.setText("权限状态检查异常：" + t.getClass().getSimpleName());
        }
    }

    private void openNotificationSettings() {
        try {
            Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            startActivity(i);
        } catch (Throwable t) {
            AppLog.exception(t);
            Toast.makeText(this, "无法打开通知设置，请手动到系统设置中开启", Toast.LENGTH_LONG).show();
        }
    }

    private void openBatterySettings() {
        try {
            Intent i = new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
            startActivity(i);
        } catch (Throwable t) {
            AppLog.exception(t);
            Toast.makeText(this, "无法打开电池优化设置", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQUEST_CODE_NOTIFY) {
            return;
        }
        boolean granted = grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
        AppLog.info(AppLogStore.Category.PORT_PROXY,
                granted ? "通知权限已允许" : "通知权限被拒绝，命令结果将无法通过通知告知");
        if (granted && pendingStartProxyAfterNotifyPermission) {
            int port;
            try {
                port = Integer.parseInt(readProxyPortText());
            } catch (NumberFormatException e) {
                pendingStartProxyAfterNotifyPermission = false;
                return;
            }
            boolean allowLan = proxyLanCheckBox.isChecked();
            startProxyService(port, allowLan);
        } else if (pendingStartProxyAfterNotifyPermission) {
            pendingStartProxyAfterNotifyPermission = false;
            showNotificationPermissionDialog();
        }
    }
}
