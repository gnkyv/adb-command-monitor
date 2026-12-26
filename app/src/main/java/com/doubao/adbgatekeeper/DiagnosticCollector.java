package com.doubao.adbgatekeeper;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.util.LinkedHashMap;
import java.util.Map;

import rikka.shizuku.Shizuku;

/**
 * 收集导出日志时附带的诊断元信息：版本、机型、Android 版本、ABI、Shizuku 与代理端口状态。
 * 任何一项取不到都安全降级为“未知”，不抛异常、不崩溃。
 */
final class DiagnosticCollector {

    private DiagnosticCollector() {
    }

    static Map<String, String> collect(Context context) {
        Map<String, String> metadata = new LinkedHashMap<>();

        String versionName = "未知";
        int versionCode = -1;
        try {
            PackageInfo info = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0);
            versionName = info.versionName != null ? info.versionName : "未知";
            versionCode = Build.VERSION.SDK_INT >= 28 ? (int) info.getLongVersionCode() : info.versionCode;
        } catch (Throwable ignored) {
            // 取不到版本信息时使用默认占位
        }
        metadata.put("应用版本", versionName + "（versionCode " + versionCode + "）");

        metadata.put("机型", safe(Build.MANUFACTURER) + " " + safe(Build.MODEL));
        metadata.put("Android", safe(Build.VERSION.RELEASE) + "（SDK " + Build.VERSION.SDK_INT + "）");
        String abi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
                ? Build.SUPPORTED_ABIS[0] : "未知";
        metadata.put("ABI", abi);
        metadata.put("Shizuku", shizukuStatus());
        metadata.put("代理端口", proxyStatus());
        return metadata;
    }

    private static String shizukuStatus() {
        try {
            if (!Shizuku.pingBinder()) {
                return "未运行";
            }
            boolean granted = Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
            return granted ? "已连接并授权" : "已连接，尚未授权";
        } catch (Throwable ignored) {
            return "未知";
        }
    }

    private static String proxyStatus() {
        try {
            if (AdbProxyService.isRunning()) {
                String host = AdbProxyService.getRunningBindHost();
                int port = AdbProxyService.getRunningPort();
                boolean lan = "0.0.0.0".equals(host);
                return "运行中 " + host + ":" + port + (lan ? "（局域网）" : "（仅本机）");
            }
            return "未启动";
        } catch (Throwable ignored) {
            return "未知";
        }
    }

    private static String safe(String value) {
        return value == null ? "未知" : value;
    }
}
