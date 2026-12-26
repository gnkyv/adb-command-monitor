# 应用日志、权限与局域网说明（v1.4.0 起，v1.4.1 沿用）

本文件补充 `README.md` 的细节：应用日志记录范围与查看/导出方式、权限与运行状态检查、局域网地址显示、脱敏策略与异常记录。

## 1. 应用日志

### 1.1 记录范围

日志持久化保存在应用私有目录，最近约 **500 条**，容量满后滚动淘汰最旧记录；写入失败不影响命令执行与代理服务运行。每条日志含精确时间（毫秒）、级别（INFO / WARN / ERROR）、类别和可读内容；命令文本过长自动截断。

类别划分：

- **端口 / 代理服务（PORT_PROXY）**：服务创建与启动；监听成功（地址:端口）；监听失败 / 端口占用；客户端接入与断开；开启局域网监听。
- **Shizuku（SHIZUKU）**：binder 断开；未运行 / 未授权；用户服务绑定成功、绑定失败、断开、异常；执行器不可用；授权成功 / 拒绝 / 异常。
- **命令处理（COMMAND）**：收到命令（风险等级、来源、脱敏后命令）；自动执行及退出码；高风险允许 / 拒绝 / 超时 / 客户端断开；未执行原因；执行完成后的 stdout / stderr 摘要（先脱敏再截断到约 200 字符，空输出标记“（空）”，不记录完整大输出）。
- **异常（EXCEPTION）**：关键 catch 的异常类型与消息；导出 / 分享等操作失败；全局未捕获异常的线程名与完整堆栈。

运行在 Shizuku 用户服务进程中的 `ShellRunnerService` 不直接写应用日志，其错误信息通过返回结果带回主进程，由主进程记录。

### 1.2 界面查看与操作

主界面“应用日志”区块：

- 标题为无障碍标题（accessibilityHeading），日志文本框可聚焦、字号可读，TalkBack 可完整读出；不靠颜色单独表意。
- 提供“刷新日志”“导出日志”“分享日志”“清空日志”按钮；清空前弹窗确认。
- 回到界面或操作后自动刷新。

### 1.3 导出与分享

- **导出**：使用系统 Storage Access Framework（`ACTION_CREATE_DOCUMENT`，`text/plain`），文件名形如 `adb-monitor-log-YYYYMMDD-HHmmss.txt`；无需申请存储权限。导出成功 / 失败都有 Toast 提示，失败写入异常类日志。
- **分享**：`ACTION_SEND` 发送纯文本；点击“分享日志”前先弹确认对话框，提示日志已脱敏但不保证绝对安全。
- 导出 / 分享文本头部包含诊断元信息：应用版本 + versionCode、机型（Manufacturer / Model）、Android 版本（release + SDK_INT）、主 ABI、Shizuku 状态、代理端口监听状态、导出时间、日志条数。任一状态取不到时安全降级为“未知”，不崩溃。

### 1.4 脱敏策略

- 记录前在日志门面统一做一次脱敏兜底；覆盖形式：`--password=xxx`、`--token abc`、`password abc`、`--secret "abc def"`、`密码：xxx`、`口令 xxx`、`密钥 xxx`；命中敏感关键字的键其值替换为 `***`。
- 敏感关键字：password、passwd、pwd、token、secret、keystore、storepass、keyalias、keypass、certificate、signature、signing，以及中文“密码 / 口令 / 密钥”。
- 普通命令（如 `pm list packages -3`、`adb shell pwd`、`echo hello`）不会被误打码。
- 日志不记录 keystore、签名或证书材料内容。

### 1.5 未捕获异常

- `Application.onCreate` 安装全局未捕获异常处理器：记录线程名 + 完整堆栈到应用日志（EXCEPTION / ERROR），堆栈保留换行与缩进，按较高上限（4000 字符）截断；随后调用保存的旧默认处理器，旧处理器为空时结束进程。
- 崩溃路径使用同步 `commit()` 落盘，尽量保证进程退出前日志已写入；日志记录本身被 try/catch 包住，不会造成递归崩溃。

## 2. 权限与运行状态

“权限与运行状态”区块展示：

- **通知权限**：Android 13+，未授权可请求或跳转系统设置；反复拒绝 / 不再询问时给出去设置指引并写日志。
- **电池优化**：`PowerManager.isIgnoringBatteryOptimizations` 判断；未忽略时引导到系统电池优化设置页。**不申请** `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`。
- **Shizuku 授权状态**：复用现有状态检查。

权限状态摘要与上次不同才记录，避免刷新重复刷屏；检查异常写入应用日志。

## 3. 局域网地址显示

- 新增普通权限 `android.permission.ACCESS_NETWORK_STATE`；不申请定位权限（仅取 IP 不需要），也不申请存储权限。
- 通过 `ConnectivityManager` + `NetworkCapabilities` + `LinkProperties` 读取非回环 IPv4；仅取 Wi-Fi 或以太网传输，排除 VPN 与蜂窝网络，避免无 Wi-Fi 时误报不可达 IP。
- 运行时端口状态显示真实地址（如 `192.168.1.23:15555`）与 `adb connect <IP>:<端口>` 提示；无可用局域网地址时提示“当前未连接可用 Wi-Fi，局域网连接可能失败”并写日志；该警告仅在首次出现或状态变化时记录一次。

## 4. 局域网风险提示

- 默认仅监听 `127.0.0.1`。勾选 / 启动“允许局域网连接”前弹出二次确认，说明同 Wi-Fi 明文传输、无配对、同一网段任意设备可连接；确认后才开启，并把开启 LAN 写入日志。

## 5. 构建与测试

Android SDK、JDK 17 就绪后，在仓库根目录执行：

```bash
gradle testDebugUnitTest assembleRelease lintRelease --no-daemon
```

- 单元测试全部通过；纯 JVM 单测覆盖日志格式化、截断、满容淘汰、并发写入、脱敏（空格参数 / 中文 / 带引号值 / 普通命令不误伤）、先脱敏后截断、导出元信息头部、堆栈换行保留与持久化恢复。
- Lint：0 Error；剩余为既有注解 / 风格类 Warning。
- 签名密钥与口令不提交到仓库；`keystore/`、`keystore.properties`、`*.jks`、`*.keystore`、`*.apk`、`*.zip` 均被 `.gitignore` 忽略。
