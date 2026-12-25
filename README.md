# ADB 命令监控（v1.3.0）

一个不依赖 Root 的 Android 监控小工具：在手机本地监听兼容 adb 的代理端口，对通过该端口发来的每条 ADB shell 命令**先检查风险，再经 Shizuku 执行**，然后用通知栏或对话框说明这条命令是干什么的、可能带来什么风险和损失。

- 应用名：**ADB 命令监控**（包名仍为 `com.doubao.adbgatekeeper`）
- 版本：`1.3.0`（versionCode 4）
- 支持系统：Android 7.0（API 24）及以上，目标 SDK 34
- 成品：`ADB-Command-Monitor-v1.3.0.apk`（v2 签名发布版，非 debuggable，约 112 KB）
- APK SHA-256：`3987b662095053be6ab6a850e20484fb0a4919f92cccdedd616443c78f6f48ad`
- 签名证书 SHA-256：`7cc6cfe4626b4a84e84bc7eb5fbb6461e39e3776583d929ad1c84aa3078fb1e7`（与 v1.0.0、v1.1.0、v1.2.0 相同）
- 升级：与旧版本使用同一发布证书，可直接覆盖安装。配置与历史记录保留。

## v1.3.0 更新

- **风险规则补漏**：下载工具输出到受保护路径（如 `curl -o /system/...`、`wget -O /data/system/...`）提升为高风险；`sh/bash -c` 会合并分析后续全部脚本参数；`content call` 独立定为中风险；删除或重定向到含变量/通配的不可解析路径时保守提升为高风险；补齐组合短选项中的上传参数识别。
- **命令说明更准确**：识别 `timeout`、`setsid`、`stdbuf`、`ionice`、`setpriv` 等包装命令背后的真实用途；`content insert/update/delete` 的损失文案改为“数据被新增、覆盖或删除且可能不可撤销”，不再误写成隐私泄露。
- **ADB 协议健壮性**：服务停止、写帧失败、等待客户端确认超时或中断后，流会统一收敛关闭并移除，不再悬挂或无关闭帧；退出帧 ACK 与迟到 ACK 不再破坏状态。
- **待确认队列**：队列已满拒绝新请求时也会刷新界面状态。
- **服务生命周期**：新增持久化启停标志。界面或通知栏停止后，服务不会被系统重建而“复活”；用户未主动停止时，运行中被系统回收仍保留自愈能力。
- **界面与读屏**：Activity 销毁时可靠关闭高风险对话框且不丢失待确认请求；历史记录写入与清空共用静态锁，避免清空后被旧快照写回；四个按钮移除固定的 `contentDescription`，TalkBack 会朗读按钮当前动态文字；通知统一使用应用名“ADB 命令监控”。
- **自动化验证**：新增真实 localhost Socket 协议测试，覆盖握手、多流复用、shell v1/v2、大输出分块 ACK、停止/写超时收敛等；单元测试从 18 个增至 37 个。

## 工作方式（先看这一段）

本版本改为**只监控代理端口**，不再在主界面提供手动命令输入、示例按钮、分享文本或深链检查。

1. 代理端口收到 `adb shell` 命令后，先做静态风险分析。
2. **安全 / 低风险 / 中风险**：不弹对话框，直接经 Shizuku 执行，命令输出和退出码照常回传给 adb 客户端；执行完成后在通知栏发一条监控通知，写明**用途、风险、可能损失、退出码或失败原因、输出摘要**。每条通知独立占位，最多保留最近 24 条。
3. **高风险**：执行前进入待确认队列。应用在前台时弹出**居中的普通对话框**（不是全屏），分块说明：
   - 【这条命令是干什么的】
   - 【可能带来的风险】
   - 【可能造成的损失】
   - 【命令原文】、来源 IP、等待时间
   
   默认焦点在“取消并拒绝”；选择“仍要执行”才经 Shizuku 执行。拒绝、客户端断开或等待超过 120 秒都不会执行，退出码 126，stderr 说明原因。
4. 应用在后台且出现高风险命令时：发高优先级通知“发现高风险 ADB 命令，等待确认”，点通知回到应用查看并处理对话框；不申请悬浮窗，也不在后台强拉界面。
5. 主界面只保留：Shizuku 连接/授权状态、代理端口启停与端口/局域网选项、通知权限引导、最近 50 条监控记录、使用说明。

## 能力边界

- 只覆盖**主动连接到这个代理端口**的 adb 客户端，例如电脑上的 adb、Termux 里 `adb connect 127.0.0.1:15555` 后发的命令，或支持自定义 adb 端口的工具。
- **不能**截获其他应用直连系统 adbd、直接调用 Shizuku 或 `Runtime.exec` 执行的命令，也无法仅凭 TCP 连接知道具体是哪个应用发出的命令（只能看到客户端 IP/标识）。普通 Android 应用受沙盒限制；Shizuku 只提供 uid 2000 的 shell 权限，不能 hook 其他进程。想做全手机所有应用的命令拦截仍需 Root。
- 代理端口只支持 `shell` 服务，不支持交互式 shell、`adb exec-out`、`adb install`、`push/pull`、`forward/reverse`、`sync` 和其他 ADB 服务，也不支持向 stdin 输入数据。
- 风险分析是静态规则 + shell 词法解析，不是执行沙箱；可能误报或漏报。中风险命令会**自动执行**，请只让你信任的客户端连接此端口；默认仅监听本机 `127.0.0.1`。
- 单条命令最长执行 30 秒，超时返回 124；stdout 最多 100 KB、stderr 最多 64 KB。超时后 `sh` 被终止，但它派生的子进程可能继续运行。
- 执行结果和权限取决于 Shizuku 当前身份：通常是 uid 2000 的 shell；若 Shizuku 以 Root 启动则为 uid 0。

## 安装与首次配置

1. 安装 `ADB-Command-Monitor-v1.3.0.apk`。覆盖安装即可升级，无需卸载旧版。
2. 手机上已安装并运行 **Shizuku**（Android 11 及以上可按 Shizuku 指引用无线调试启动，不需要电脑）。
3. 打开“ADB 命令监控”，点“连接 / 授权 Shizuku”，在 Shizuku 弹窗中允许。
4. Android 13 及以上启动监控端口前会请求**通知权限**：低/中风险命令只靠通知栏告知，拒绝通知权限时无法启动端口；可点击弹窗里的“去设置”开启后再启动。
5. 状态显示“Shizuku：已连接，已授权（ADB / shell 权限，uid 2000）”且通知权限已允许后，才能启动监控端口（端口必须在 Shizuku 已授权时启动）。

## 怎么用

### 启动监控端口

1. 在“ADB 代理监控端口”区确认端口（默认 `15555`，可改 1024–65535）。默认只监听 `127.0.0.1`；勾选“允许局域网连接”后监听 `0.0.0.0`，同一 Wi-Fi 下的电脑可连接手机 IP。
2. 点“启动 ADB 监控端口”。成功后状态文字和常驻通知显示监听地址。
3. 在电脑或本机 Termux 连接：

   ```bash
   adb connect 127.0.0.1:15555
   adb devices -l
   ```

   局域网电脑把 `127.0.0.1` 换成手机 IP。

### 发送命令

```bash
# 安全命令：自动执行，完成后通知栏告知
adb -s 127.0.0.1:15555 shell pm list packages -3

# 中风险命令：自动执行，完成后通知栏告知
adb -s 127.0.0.1:15555 shell am force-stop com.example.demo

# 测试 stdout / stderr / 退出码回传
adb -s 127.0.0.1:15555 shell 'echo out-line; echo err-line >&2; exit 7'

# 高风险命令：弹出对话框，由你选择“仍要执行”或“取消并拒绝”
adb -s 127.0.0.1:15555 shell pm clear com.example.demo
```

- 安全/低/中风险命令的结果照常回传给 adb 客户端；同时通知栏显示“ADB 命令已执行 · 低风险”或“未执行 · 低风险”等，通知详情含命令、用途、风险、可能损失、退出码或原因、输出前 160 字摘要。点通知打开应用查看最近记录。
- 高风险命令在应用前台时直接显示居中对话框；应用在后台时先发高优先级通知，点通知回到应用后显示对话框。最多同时排队 5 条高风险命令，等待 120 秒自动拒绝。
- 点“停止 ADB 监控端口”或常驻通知里的“停止端口”会停止监听、取消待确认命令并移除常驻通知；最近监控记录可在主界面“清空记录”。

### 协议能力

- 标准 adb CNXN 握手（banner 声明 `shell_v2`），标准 `OPEN/OKAY/WRTE/CLSE` 多流复用。
- `shell` 服务 v1 与 v2（ShellProtocol：stdout 帧 1、stderr 帧 2、exit 帧 3）。
- 大输出按 256 KB 分块并逐块等待客户端 OKAY；单条命令 stdout 最多 100 KB、stderr 最多 64 KB。

电脑端协议实测记录（Linux platform-tools `adb` 1.0.41 / 37.0.3，桌面模拟执行器）：`adb connect` 成功；`shell 'echo out-line; echo err-line >&2; exit 7'` 输出与退出码正确；300000 字节大输出完整；空命令退出码 126；`adb exec-out` 返回 `error: closed` / 255。

**尚未在荣耀 ALT-AN00 真机上实测**：手机端 Shizuku `runV2`、通知栏多条通知行为、高风险对话框和后台通知拉起需要在真机验证。

## 风险等级

- **安全**：只读或常规命令，例如 `pm list packages`、`settings get`、`getprop`、`wm size`、`cmd overlay list`、`echo`。
- **低风险**：启动界面、注入按键、读取日志或导出系统状态等，例如 `am start`、`input keyevent`、`logcat -d`、`dumpsys`。
- **中风险**：改变应用或系统状态，例如 `am force-stop`、`pm grant 普通权限`、`settings put` 普通键、`svc wifi disable`、`wm size 1080x1920`、`date -s`、普通 `rm`、下载文件、`setprop debug.*`、`chmod` 普通文件；未知命令默认按中风险处理。
- **高风险**：可能破坏系统、清空数据、扩大权限、远控或绕过安全机制，例如 `rm -rf`、`pm clear`、`pm uninstall`、`pm grant` 敏感权限、`settings put global adb_enabled 1`、`appops set` 敏感项、`content delete/insert/update`、`svc power reboot`、`reboot`、`su`、`setenforce`、`mount`、`dd`、`chmod 777`、写入 `/system` 或 `/data/system`、下载到受保护路径、含变量/通配的删除或重定向目标、管道交给 `sh` 执行、`$()`/反引号内的危险命令、`find -delete/-exec`、`xargs rm`、`sed -i`、上传数据、`nc -l`、修改 `service.adb.tcp.port`、锁屏凭据/用户/存储格式化等。

## 命令说明器

`CommandExplainer` 把分析结果翻译成读屏友好的中文，包括：

- 用途：`pm`、`am`、`settings`、`appops`、`content`、`svc`、`cmd`、`wm`、`input`、`ime`、`screencap`、`logcat`、`dumpsys`、文件操作、网络工具、`su`、`reboot` 等；复合命令附加提示。
- 风险：列出最高风险和主要风险点（最多 3 条）。
- 损失：按规则归纳 1–4 条可能后果（如清空应用数据不可恢复、删除不可恢复、锁屏无法解锁、系统损坏需刷机、隐私泄露、被远控等）；安全/低/中风险有兜底描述。

## 工程与重新构建

源码目录：`/home/user/Doubao/chats/38456982055591170/adb-gatekeeper/`

关键文件：

- `app/src/main/java/com/doubao/adbgatekeeper/RiskAnalyzer.java`：纯 Java 风险分析器
- `app/src/main/java/com/doubao/adbgatekeeper/CommandExplainer.java`：纯 Java 用途/风险/损失说明器
- `app/src/main/java/com/doubao/adbgatekeeper/AdbProxyServer.java`：纯 Java ADB 协议服务端
- `app/src/main/java/com/doubao/adbgatekeeper/ProxyPromptManager.java`：高风险待确认队列（最多 5 条、120 秒超时默认拒绝）
- `app/src/main/java/com/doubao/adbgatekeeper/AdbProxyService.java`：前台服务：风险分流、自动执行 + 通知栏告知、高风险确认、经 Shizuku 执行并回传
- `app/src/main/java/com/doubao/adbgatekeeper/ShellRunnerService.java`：Shizuku 用户服务，`runV2()` 分离 stdout/stderr/退出码
- `app/src/main/java/com/doubao/adbgatekeeper/MainActivity.java`：只监控界面、Shizuku 授权、端口启停、通知权限、高风险居中对话框、历史记录
- `app/src/main/res/layout/activity_main.xml`、`app/src/main/res/values/strings.xml`：监控界面布局与文案
- `app/src/test/java/com/doubao/adbgatekeeper/RiskAnalyzerTest.java`：风险规则单元测试（14 个）
- `app/src/test/java/com/doubao/adbgatekeeper/ProxyPromptManagerTest.java`：待确认队列单元测试（8 个）
- `app/src/test/java/com/doubao/adbgatekeeper/CommandExplainerTest.java`：说明器单元测试（7 个）
- `app/src/test/java/com/doubao/adbgatekeeper/AdbProxyServerTest.java`：真实本机 Socket 的 ADB 协议测试（8 个）
- `keystore/release.keystore`、`keystore.properties`：发布签名密钥与口令（仅本地保留，不要公开；升级必须沿用同一密钥）

云电脑构建命令：

```bash
cd /home/user/android-dev
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
source ./env.sh
gradle -p /home/user/Doubao/chats/38456982055591170/adb-gatekeeper testDebugUnitTest assembleRelease lintRelease --no-daemon
```

产物在 `app/build/outputs/apk/release/app-release.apk`，发布时复制为 `ADB-Command-Monitor-v1.3.0.apk`。

v1.3.0 构建验证结果：`BUILD SUCCESSFUL`；37 个单元测试全部通过（0 失败/0 错误）；`lintRelease` 为 0 errors、26 warnings；APK 通过 v2 签名校验，versionCode 4 / versionName 1.3.0，签名证书 SHA-256 与旧版本一致。

源码仓库：`https://github.com/gnkyv/adb-command-monitor`（main 分支；签名密钥、口令与 APK 不提交到仓库）。
