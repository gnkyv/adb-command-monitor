# ADB 命令监控

无 Root 的 Android ADB 命令监控工具：通过本地兼容 adb 的代理端口接收 shell 命令，先检查风险，再经 Shizuku 执行；低/中风险只在通知栏告知，高风险弹窗确认。

- 包名：`com.doubao.adbgatekeeper`
- 版本：1.3.0（versionCode 4）
- 系统：Android 7.0 及以上
- 安装包：`releases/ADB-Command-Monitor-v1.3.0.apk`（旧版本也在 `releases/`）
- APK SHA-256：`3987b662095053be6ab6a850e20484fb0a4919f92cccdedd616443c78f6f48ad`
- 签名证书 SHA-256：`7cc6cfe4626b4a84e84bc7eb5fbb6461e39e3776583d929ad1c84aa3078fb1e7`，各版本同一证书，可直接覆盖升级

## 工作方式

1. 启动“ADB 监控端口”（默认 `127.0.0.1:15555`，可改端口或允许局域网）。
2. 用 adb 连接并发送命令：

   ```bash
   adb connect 127.0.0.1:15555
   adb -s 127.0.0.1:15555 shell pm list packages -3
   ```

3. 每条命令先做风险分析：
   - **安全 / 低 / 中风险**：自动经 Shizuku 执行，完成后通知栏说明用途、风险和结果。
   - **高风险**：弹出居中的对话框说明用途、风险、损失，由你选择“仍要执行”或“取消并拒绝”；后台时先发通知提醒，120 秒未确认自动拒绝。

## 安装

1. 安装 `releases/ADB-Command-Monitor-v1.3.0.apk`。
2. 安装并启动 **Shizuku**，在应用中点“连接 / 授权 Shizuku”。
3. Android 13 及以上允许通知权限，然后点“启动 ADB 监控端口”。

## 注意事项

- 只监控主动连接到代理端口的 adb 客户端；不能拦截其他应用直连 Shizuku、系统 adbd 或 `Runtime.exec` 执行的命令。
- 只支持 `adb shell` 单条命令，不支持 `adb install`、`push/pull`、`exec-out` 等。
- 风险判断是静态规则，可能误报或漏报；中风险会自动执行。默认只监听本机，不建议随意开放局域网。
- 单条命令最长 30 秒；超时或等待确认超时不会继续执行。

## 构建

Android SDK、JDK 17 就绪后，在仓库根目录执行：

```bash
gradle testDebugUnitTest assembleRelease lintRelease --no-daemon
```

37 个单元测试全部通过；Lint 0 error / 26 warning。签名密钥与口令不提交到仓库。