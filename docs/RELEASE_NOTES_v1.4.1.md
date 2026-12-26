# ADB 命令监控 v1.4.1

本次是风险判定修复版本，安装包与签名证书保持兼容，可直接覆盖升级。

## 修复

- 将 `python`、`python3`、`node`、`nodejs`、`perl`、`ruby`、`lua`、`php`、`deno`、`bun` 等脚本解释器命令改为 **高风险**，不再自动执行，必须由用户确认。
- `timeout`、`env`、`command` 等包装命令后的脚本解释器同样按高风险处理。
- `awk` 脚本包含 `system()` 或管道调用 shell 时，改为 **高风险人工确认**，不再按中风险自动执行。
- 新增对应单元测试，共 56 个单元测试全部通过；Release 构建与 Lint 通过。

## 兼容与安装

- 包名：`com.doubao.adbgatekeeper`（不变）
- 版本：`1.4.1`（versionCode 6），minSdk 24 / targetSdk 34
- 签名证书 SHA-256 不变：`7cc6cfe4626b4a84e84bc7eb5fbb6461e39e3776583d929ad1c84aa3078fb1e7`
- 安装包：`releases/ADB-Command-Monitor-v1.4.1.apk`
- APK SHA-256：`06bc455788d4845b6d3a245c8ab5850fca34a1c4f122254d21ffa004c3655321`

## 使用提示

- 高风险命令会弹出确认对话框，默认焦点为“取消并拒绝”，120 秒未确认会自动拒绝。
- 应用日志、权限与局域网说明见 `docs/LOG_AND_PERMISSIONS.md`。
