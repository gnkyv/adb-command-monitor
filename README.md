# ADB 命令监控

无 Root 的 Android ADB 命令监控工具：通过本地兼容 adb 的代理端口接收 shell 命令，先检查风险，再经 Shizuku 执行；低 / 中风险只在通知栏告知，高风险命令弹窗确认。

## 三步用法

1. 安装并启动 **Shizuku**，在应用中点“连接 / 授权 Shizuku”。
2. 确认监听端口（默认 15555），点“启动 ADB 监控端口”；Android 13 及以上需允许通知权限。
3. 在电脑或本机 Termux 执行 `adb connect 127.0.0.1:15555`，再用 `adb -s 127.0.0.1:15555 shell <命令>` 发送命令。

## 下载

- GitHub Releases；或安装包 `releases/ADB-Command-Monitor-v1.4.0.apk`。
- 包名 `com.doubao.adbgatekeeper`，版本 1.4.0（versionCode 5）；签名证书与各版本一致，可直接覆盖升级。
- APK SHA-256：`77e6f43159882bbd25fd4df60ea6b4627f49e2195c26ab7ce6ac2427fb422058`
- 签名证书 SHA-256：`7cc6cfe4626b4a84e84bc7eb5fbb6461e39e3776583d929ad1c84aa3078fb1e7`

## 限制

- 只监控主动连接到代理端口的 adb 客户端；不能拦截其他应用直连 Shizuku、系统 adbd 或 `Runtime.exec` 执行的命令。
- 只支持 `adb shell` 单条命令；不支持 `install`、`push/pull`、`exec-out` 等。
- 风险判断为静态规则，可能误报或漏报；中风险命令自动执行。
- 默认仅监听本机 `127.0.0.1`；开放局域网连接需二次确认。
- 单条命令最长 30 秒；高风险命令等待确认 120 秒超时后自动拒绝。

## 详细说明

见 [docs/LOG_AND_PERMISSIONS.md](docs/LOG_AND_PERMISSIONS.md)（应用日志记录与导出、权限与运行状态、局域网地址、脱敏策略与未捕获异常记录）。
