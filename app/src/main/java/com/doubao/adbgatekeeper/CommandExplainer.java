package com.doubao.adbgatekeeper;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 把风险分析结果转成读屏友好的自然语言：这条命令是干什么的、可能有哪些风险和损失。
 * 纯 Java，不依赖 Android。
 */
public final class CommandExplainer {

    private CommandExplainer() {
    }

    // ---------------------------------------------------------------- 命令用途

    public static String describePurpose(RiskAnalyzer.Assessment assessment) {
        if (assessment == null) {
            return "没有可分析的命令。";
        }
        String command = assessment.normalizedCommand == null ? "" : assessment.normalizedCommand.trim();
        if (command.isEmpty()) {
            return "没有可执行的命令。";
        }
        List<String> tokens = firstCommandTokens(command);
        if (tokens.isEmpty()) {
            return "无法解析命令内容。";
        }
        int baseIndex = skipWrappers(tokens, 0);
        if (baseIndex >= tokens.size()) {
            return "只设置了临时环境变量，没有实际执行的程序。";
        }
        String baseToken = tokens.get(baseIndex);
        String base = baseName(baseToken);
        String sub = baseIndex + 1 < tokens.size() ? tokens.get(baseIndex + 1).toLowerCase(Locale.ROOT) : "";
        String third = baseIndex + 2 < tokens.size() ? tokens.get(baseIndex + 2).toLowerCase(Locale.ROOT) : "";
        String purpose = purposeFor(base, sub, third, tokens, baseIndex);

        boolean compound = hasCompoundSyntax(command);
        if (compound) {
            purpose = purpose + "\n这是复合命令，还包含其它子命令或管道操作，完整风险见下方条目。";
        }
        return purpose;
    }

    private static String purposeFor(String base, String sub, String third, List<String> tokens, int baseIndex) {
        switch (base) {
            case "pm":
                return pmPurpose(sub);
            case "am":
                return amPurpose(sub);
            case "settings":
                if ("get".equals(sub) || "list".equals(sub)) {
                    return "读取系统设置项（例如屏幕、输入法、调试开关等当前值）。";
                }
                if ("put".equals(sub)) {
                    return "修改系统设置项，会改变手机或某个系统功能的行为。";
                }
                if ("delete".equals(sub)) {
                    return "删除一项系统设置，可能恢复默认值或让相关功能异常。";
                }
                return "查看或修改系统设置（system / secure / global）。";
            case "appops":
                if ("get".equals(sub) || "query".equals(sub)) {
                    return "查看某个应用的权限操作（AppOps）状态。";
                }
                if ("set".equals(sub)) {
                    return "修改某个应用的权限操作状态，相当于改变它能使用的能力。";
                }
                if ("reset".equals(sub)) {
                    return "把应用的权限操作状态恢复默认。";
                }
                return "查看或修改应用的权限操作（AppOps）状态。";
            case "content":
                if ("query".equals(sub)) {
                    return "读取其他应用通过 ContentProvider 保存的数据（如联系人、短信、设置等）。";
                }
                if ("insert".equals(sub) || "update".equals(sub) || "delete".equals(sub)) {
                    return "插入、修改或删除其他应用通过 ContentProvider 保存的数据。";
                }
                if ("call".equals(sub)) {
                    return "调用其他应用内容提供者提供的接口，可能触发其内部操作。";
                }
                return "读取或修改其他应用的数据内容（content 命令）。";
            case "svc":
                if ("power".equals(sub)) {
                    if ("reboot".equals(third) || "shutdown".equals(third)) {
                        return "通过系统服务重启或关闭手机。";
                    }
                    return "通过系统服务控制电源状态。";
                }
                return "通过系统服务开关切换 Wi-Fi、移动数据、蓝牙等状态。";
            case "cmd":
                return cmdPurpose(sub, third, tokens, baseIndex);
            case "wm":
                if ("size".equals(sub)) {
                    return (tokens.size() > baseIndex + 2 ? "设置" : "查看") + "屏幕分辨率。";
                }
                if ("density".equals(sub)) {
                    return (tokens.size() > baseIndex + 2 ? "设置" : "查看") + "屏幕显示密度（DPI）。";
                }
                if ("dismiss-keyguard".equals(sub)) {
                    return "尝试解除或隐藏锁屏。";
                }
                return "查看或修改窗口、显示或锁屏相关状态（wm 命令）。";
            case "input":
                if ("text".equals(sub)) {
                    return "向当前输入框模拟输入一段文字。";
                }
                if ("keyevent".equals(sub)) {
                    return "模拟按下按键（如返回、主页、音量等）。";
                }
                if ("tap".equals(sub) || "swipe".equals(sub) || "draganddrop".equals(sub) || "touch".equals(sub)) {
                    return "模拟点击、滑动或触控屏幕。";
                }
                return "向当前界面注入按键或触控事件。";
            case "ime":
                if ("list".equals(sub)) {
                    return "列出已安装的输入法。";
                }
                return "查看、启用、禁用或切换输入法。";
            case "screencap":
            case "screenrecord":
                return "截取屏幕截图或录制屏幕内容并保存为文件。";
            case "logcat":
                return "读取系统或应用的运行日志（可能包含敏感信息）。";
            case "dumpsys":
                return "导出系统服务或应用的诊断状态信息。";
            case "getprop":
                return "读取系统属性（如型号、版本、调试开关等）。";
            case "setprop":
                return "修改系统属性，可能改变系统或应用的行为。";
            case "ps":
            case "pgrep":
            case "pidof":
            case "top":
                return "查看手机上正在运行的进程及其状态。";
            case "kill":
                return "结束指定进程（通过 PID）。";
            case "killall":
            case "pkill":
                return "按名称结束一个或多个进程。";
            case "rm":
            case "rmdir":
                return "删除文件或目录，删除后通常无法恢复。";
            case "mv":
                return "移动或重命名文件、目录，可能覆盖目标位置已有内容。";
            case "cp":
                return "复制文件或目录，可能覆盖目标位置的同名文件。";
            case "mkdir":
                return "在指定位置创建目录。";
            case "touch":
                return "创建空文件或更新文件的时间戳。";
            case "chmod":
            case "chown":
            case "chgrp":
            case "chcon":
            case "restorecon":
                return "修改文件或目录的权限、所有者或安全标签。";
            case "ln":
                return "创建文件链接（例如把一条路径指向另一份文件）。";
            case "find":
                return "按名称、大小、时间等条件搜索文件，也可能配合删除或执行命令。";
            case "xargs":
                return "把前一条命令的输出拆成参数，批量交给另一条命令处理。";
            case "sed":
                return "按规则筛选或替换文本；带 -i 时会直接改写原文件。";
            case "awk":
                return "按规则处理文本，脚本里还可能调用系统命令。";
            case "tee":
                return "读取输入并写入一个或多个文件（可能覆盖原文件）。";
            case "curl":
            case "wget":
                return "访问网络地址，下载内容或上传本机数据。";
            case "nc":
            case "netcat":
                return "建立原始网络连接，可收发数据，也可能被用于反弹 shell。";
            case "ssh":
            case "scp":
            case "sftp":
            case "ftp":
                return "连接远程主机并传输数据。";
            case "dd":
                return "按块复制或覆盖文件/存储设备，常用于备份或刷写镜像。";
            case "mount":
            case "umount":
                return "挂载或卸载文件系统，会改变存储分区的可用状态。";
            case "su":
            case "sudo":
            case "magisk":
            case "ksu":
            case "apatch":
                return "尝试获取 Root 或超级用户权限，成功后命令将不受普通沙盒限制。";
            case "reboot":
            case "poweroff":
            case "halt":
            case "shutdown":
                return "重启或关闭手机。";
            case "monkey":
                return "向指定应用发送大量随机事件，做压力测试或触发随机操作。";
            case "date":
                return "查看或修改系统日期和时间（带 -s 等参数时是修改）。";
            case "ip":
            case "ifconfig":
                return "查看或修改网络接口、IP 地址、路由或开关状态。";
            case "ping":
                return "测试与目标地址的网络连通性。";
            case "echo":
            case "printf":
                return "输出一段文本到屏幕，或通过重定向写入文件。";
            case "cat":
            case "head":
            case "tail":
            case "less":
            case "more":
            case "od":
            case "hexdump":
            case "strings":
                return "读取文件或输入内容并显示出来。";
            case "ls":
            case "ll":
            case "dir":
            case "stat":
            case "file":
            case "wc":
            case "lsblk":
            case "blkid":
                return "查看文件、目录或存储设备的信息。";
            case "grep":
            case "egrep":
            case "fgrep":
                return "在文件或命令输出中搜索关键字。";
            case "pwd":
                return "显示当前所在目录。";
            case "cd":
                return "切换当前工作目录。";
            case "id":
            case "whoami":
            case "groups":
                return "查看当前用户身份和所属权限组。";
            case "uname":
                return "查看内核版本和系统架构信息。";
            case "df":
            case "free":
            case "uptime":
                return "查看存储空间、内存或系统运行时间等状态。";
            case "env":
            case "printenv":
            case "set":
                return "查看或设置当前 shell 的环境变量。";
            case "which":
            case "whereis":
            case "type":
                return "查询某个命令或文件所在的位置。";
            case "sh":
            case "bash":
            case "ash":
            case "dash":
            case "zsh":
            case "ksh":
            case "mksh":
            case "csh":
            case "tcsh":
            case "fish":
                return "启动一个 shell 来执行脚本或子命令。";
            case "eval":
                return "把一段字符串作为新命令再次交给 shell 执行。";
            case "sleep":
                return "等待一段时间再继续执行后续命令。";
            case "true":
            case "false":
            case "exit":
            case "wait":
            case "jobs":
            case "history":
            case "umask":
                return "返回结果或控制脚本执行流程。";
            case "dpkg":
            case "rpm":
                return "管理软件包。";
            default:
                break;
        }
        return "这条命令的具体用途未能自动识别（命令名：" + base + "）。请结合参数判断，下面列出已检测到的风险点。";
    }

    private static String pmPurpose(String sub) {
        switch (sub) {
            case "list":
                return "列出已安装的应用包，或列出与指定关键字匹配的应用包。";
            case "path":
                return "查询指定应用的安装路径（APK 位置）。";
            case "clear":
                return "清除指定应用的全部私有数据（相当于在设置里点“清除数据”），应用会回到初始状态。";
            case "uninstall":
                return "卸载指定应用（及其数据），卸载后无法直接撤销。";
            case "install":
            case "install-existing":
            case "install-create":
            case "install-write":
            case "install-commit":
                return "安装 APK 或恢复某个系统应用，可能替换已安装版本。";
            case "grant":
            case "revoke":
                return "授予或撤销指定应用的一项权限，会改变它能访问的数据或功能。";
            case "disable":
            case "disable-user":
            case "enable":
            case "enable-user":
            case "hide":
            case "unhide":
            case "suspend":
            case "unsuspend":
                return "启用、禁用、隐藏或暂停指定应用，会改变应用能否正常使用。";
            case "dump":
                return "导出指定应用包的详细信息。";
            case "compile":
            case "bg-dexopt-job":
                return "触发系统对应用做编译优化或缓存清理，可能短暂占用 CPU。";
            case "set-install-location":
            case "move-package":
                return "移动应用安装位置或修改默认安装位置。";
            default:
                return "管理应用包（可能是查看、安装、卸载、清除数据、改权限或启禁用应用）。";
        }
    }

    private static String amPurpose(String sub) {
        switch (sub) {
            case "start":
            case "start-activity":
            case "startservice":
                return "启动指定应用的界面、Activity 或后台服务（通常通过 Intent 指定）。";
            case "force-stop":
                return "强制停止指定应用及其所有后台服务，应用正在做的事会被中断。";
            case "kill":
            case "kill-all":
                return "结束指定应用或全部后台进程。";
            case "broadcast":
                return "发送系统或应用广播，可能触发其他应用的后台动作。";
            case "hang":
                return "让系统服务挂起，可能导致系统无响应。";
            default:
                return "管理应用组件或 Activity（如启动界面、停止应用、发广播或改调试状态）。";
        }
    }

    private static String cmdPurpose(String service, String action, List<String> tokens, int baseIndex) {
        if (service.isEmpty()) {
            return "调用系统服务命令（cmd 命令）。";
        }
        switch (service) {
            case "overlay":
                return "查看或启用/禁用系统的 Resource Overlay（主题、字体等资源覆盖）。";
            case "lock_settings":
                return "修改或清除锁屏凭据（密码、PIN、图案等），操作不当可能导致无法解锁。";
            case "user":
                return "创建、删除、切换或修改系统用户，会影响数据隔离和当前会话。";
            case "notification":
                return "查看或修改通知相关设置。";
            case "statusbar":
                return "查看或修改状态栏图标、快捷开关等状态。";
            case "wifi":
                return "查看或修改 Wi-Fi 相关系统服务状态。";
            case "netd":
            case "connectivity":
            case "telephony":
                return "查看或修改网络、连接或通话相关系统服务状态。";
            case "package":
                return "通过包管理服务查看或修改应用状态。";
            case "activity":
                return "通过 Activity 管理服务查看或修改应用组件状态。";
            default:
                return "调用系统服务“" + service + "”的命令：查看或修改该系统服务的状态。";
        }
    }

    private static boolean isWrapperOrAssignment(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        if (isAssignment(token)) {
            return true;
        }
        return isWrapperBase(baseName(token));
    }

    private static boolean isAssignment(String token) {
        return token != null && token.matches("^[A-Za-z_][A-Za-z0-9_]*=.*$");
    }

    private static boolean isWrapperBase(String base) {
        return "env".equals(base) || "busybox".equals(base) || "toybox".equals(base)
                || "nohup".equals(base) || "setsid".equals(base) || "time".equals(base)
                || "command".equals(base) || "exec".equals(base) || "nice".equals(base)
                || "taskset".equals(base) || "timeout".equals(base) || "stdbuf".equals(base)
                || "ionice".equals(base) || "setpriv".equals(base);
    }

    /**
     * 跳过外层包装命令及其自带的选项、数值或时长，定位到真正执行的子命令。
     * 包装命令的参数形态与分析器 RiskAnalyzer.innerCommandIndex 保持一致。
     */
    private static int skipWrappers(List<String> tokens, int start) {
        int i = start;
        while (i < tokens.size()) {
            String token = tokens.get(i);
            if (isAssignment(token)) {
                i++;
                continue;
            }
            String base = baseName(token);
            if (!isWrapperBase(base)) {
                break;
            }
            i++;
            switch (base) {
                case "timeout":
                    while (i < tokens.size() && tokens.get(i).startsWith("-")) {
                        if (tokens.get(i).equals("-s") || tokens.get(i).equals("-k")) {
                            i += 2;
                        } else {
                            i++;
                        }
                    }
                    // 跳过时长参数（如 10、10s）
                    if (i < tokens.size()) {
                        i++;
                    }
                    break;
                case "stdbuf":
                    while (i < tokens.size() && tokens.get(i).startsWith("-")) {
                        if (tokens.get(i).equals("-i") || tokens.get(i).equals("-o") || tokens.get(i).equals("-e")) {
                            i += 2;
                        } else {
                            i++;
                        }
                    }
                    break;
                case "nice":
                    if (i < tokens.size() && tokens.get(i).equals("-n")) {
                        i += 2;
                    } else if (i < tokens.size() && tokens.get(i).startsWith("-")) {
                        i++;
                    }
                    break;
                case "time":
                case "taskset":
                case "ionice":
                case "setpriv":
                    while (i < tokens.size() && tokens.get(i).startsWith("-")) {
                        i++;
                    }
                    break;
                case "env":
                    while (i < tokens.size()) {
                        String t = tokens.get(i);
                        if (t.equals("--")) {
                            i++;
                            break;
                        }
                        if (t.equals("-u") || t.equals("-C") || t.equals("-S")) {
                            i += 2;
                            continue;
                        }
                        if (t.startsWith("-") || isAssignment(t)) {
                            i++;
                            continue;
                        }
                        break;
                    }
                    break;
                default:
                    // setsid / nohup / busybox / toybox / command / exec：紧随其后的就是子命令
                    break;
            }
        }
        return i;
    }

    private static String baseName(String token) {
        if (token == null) {
            return "";
        }
        String t = token;
        int slash = t.lastIndexOf('/');
        if (slash >= 0) {
            t = t.substring(slash + 1);
        }
        return t.toLowerCase(Locale.ROOT);
    }

    private static boolean hasCompoundSyntax(String command) {
        // 粗略判断是否存在多条命令或管道；引号里的分号不算，但这里只做提示，宁可多提示一次
        return command.contains(";") || command.contains("&&") || command.contains("||")
                || command.contains("|") || command.contains("\n");
    }

    private static List<String> firstCommandTokens(String command) {
        List<String> tokens = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else if (c == '\\' && quote == '"' && i + 1 < command.length()) {
                    cur.append(command.charAt(++i));
                } else {
                    cur.append(c);
                }
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                continue;
            }
            if (c == '\\' && i + 1 < command.length()) {
                cur.append(command.charAt(++i));
                continue;
            }
            if (c == ';' || c == '|' || c == '&' || c == '\n') {
                break;
            }
            if (Character.isWhitespace(c)) {
                if (cur.length() > 0) {
                    tokens.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0) {
            tokens.add(cur.toString());
        }
        return tokens;
    }

    // ---------------------------------------------------------------- 风险与损失

    /** 风险说明：列出最高风险和主要风险点。 */
    public static String describeRisk(RiskAnalyzer.Assessment assessment) {
        if (assessment == null) {
            return "没有风险分析结果。";
        }
        if (assessment.level == RiskAnalyzer.Level.SAFE) {
            return "风险等级：安全。未发现明显的高风险或修改性操作。";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("风险等级：").append(assessment.level.label).append("。");
        int shown = 0;
        for (RiskAnalyzer.Finding f : assessment.findings) {
            if (shown >= 3) {
                break;
            }
            if (shown == 0 && assessment.level != RiskAnalyzer.Level.SAFE
                    && f.level == RiskAnalyzer.Level.SAFE && assessment.findings.size() > 1) {
                // 先展示高等级条目；列表已按等级排序，这里只跳过纯提示
            }
            if (f.level == RiskAnalyzer.Level.SAFE && shown > 0) {
                break;
            }
            if (shown == 0) {
                sb.append("主要风险：").append(f.title).append("，").append(f.detail);
            } else {
                sb.append("\n• ").append(f.title).append("：").append(f.detail);
            }
            shown++;
        }
        return sb.toString();
    }

    /**
     * 可能造成的损失，用用户能理解的话概括；最多取 4 条，避免弹窗/通知过长。
     */
    public static String describeLoss(RiskAnalyzer.Assessment assessment) {
        if (assessment == null) {
            return "无法判断损失。";
        }
        Set<String> losses = new LinkedHashSet<>();
        for (RiskAnalyzer.Finding f : assessment.findings) {
            String loss = lossForFinding(f);
            if (loss != null && !loss.isEmpty()) {
                losses.add(loss);
            }
            if (losses.size() >= 4) {
                break;
            }
        }
        if (losses.isEmpty()) {
            if (assessment.level == RiskAnalyzer.Level.SAFE) {
                return "一般不会修改系统或应用数据，不会造成直接的数据或财产损失。";
            }
            if (assessment.level == RiskAnalyzer.Level.LOW) {
                return "通常不会破坏系统或应用数据；可能泄露被读取的信息，或误触当前应用界面。";
            }
            if (assessment.level == RiskAnalyzer.Level.MEDIUM) {
                return "可能改变应用或系统状态，导致应用异常、设置被改动，或未保存的数据丢失。";
            }
            return "可能破坏系统文件、清空应用数据、扩大权限或泄露隐私，严重时需要刷机或无法恢复。";
        }
        StringBuilder sb = new StringBuilder();
        int i = 0;
        for (String s : losses) {
            if (i++ > 0) {
                sb.append("；");
            }
            sb.append(s);
        }
        sb.append("。");
        return sb.toString();
    }

    private static String lossForFinding(RiskAnalyzer.Finding f) {
        String title = f.title == null ? "" : f.title;
        String detail = f.detail == null ? "" : f.detail;
        String all = title + " " + detail;
        if (containsAny(all, "清除应用数据")) {
            return "目标应用的全部私有数据会被清空，通常不可恢复";
        }
        if (containsAny(all, "卸载应用")) {
            return "应用及其数据会被移除，无法直接撤销";
        }
        if (containsAny(all, "停用或隐藏应用", "启用或取消隐藏应用", "禁用、隐藏或暂停应用")) {
            return "目标应用可能无法打开、被隐藏或出现功能异常";
        }
        if (containsAny(all, "授予敏感权限", "授予权限", "撤销权限", "AppOps", "权限操作")) {
            return "应用的权限范围会改变，可能扩大权限、让应用访问隐私数据或导致功能异常";
        }
        if (containsAny(all, "安装或恢复应用", "安装 APK")) {
            return "未知或被替换的应用可能被安装，原有数据可能被覆盖";
        }
        if (containsAny(all, "强制停止应用", "停止应用", "结束进程", "强制结束进程", "终止关键系统进程", "结束指定应用")) {
            return "正在运行的应用或服务会被中断，未保存的数据可能丢失；系统关键进程被终止可能导致卡死、重启或无法解锁";
        }
        if (containsAny(all, "挂起系统")) {
            return "系统可能无响应，需要重启";
        }
        if (containsAny(all, "修改敏感系统设置", "修改系统设置", "重置整个设置命名空间", "修改未知命名空间", "系统设置操作", "修改输入法")) {
            return "无障碍、输入法、锁屏、USB 调试、安装来源等系统设置可能被更改，导致辅助功能失效或系统行为异常";
        }
        if (containsAny(all, "锁屏凭据", "锁屏密码")) {
            return "锁屏密码、PIN 或图案可能被修改或清除，严重时无法解锁手机";
        }
        if (containsAny(all, "系统用户", "用户管理")) {
            return "用户数据隔离、当前会话或应用数据可能受影响";
        }
        if (containsAny(all, "格式化", "分区存储", "存储设备或分区")) {
            return "存储设备或分区中的全部数据可能被清空，通常不可恢复";
        }
        if (containsAny(all, "修改显示参数", "屏幕分辨率", "显示密度")) {
            return "屏幕分辨率、密度或缩放异常，可能导致界面看不清或无法正常操作";
        }
        if (containsAny(all, "解除锁屏", "dismiss-keyguard")) {
            return "锁屏可能被绕过，锁屏后的通知和界面内容可能暴露";
        }
        if (containsAny(all, "删除受保护路径", "递归或通配删除", "批量删除匹配", "强制删除", "删除文件", "删除命令")) {
            return "目标文件或目录会被删除，通常无法恢复；如果涉及系统路径可能直接破坏系统";
        }
        if (containsAny(all, "受保护路径", "系统文件", "系统目录", "系统分区", "写入系统", "修改受保护文件", "重定向写入受保护")) {
            return "系统文件或分区可能被覆盖、破坏，导致系统异常、无法开机或需要刷机";
        }
        if (containsAny(all, "系统属性", "SELinux", "安全标签", "Root", "超级权限", "挂载点", "文件系统操作", "内核")) {
            return "系统安全策略、调试开关、挂载或启动相关配置可能被改变，设备可能变得不稳定或失去安全保护";
        }
        if (containsAny(all, "网络", "远程连接", "上传", "下载")) {
            return "可能把本机文件或隐私数据发送到外部服务器，或被植入不受信任的代码，存在隐私泄露和被远控的风险";
        }
        if (containsAny(title, "修改 ContentProvider 数据")) {
            return "目标 Provider 中的记录可能被新增、覆盖或删除，其他应用保存的重要数据无法直接撤销";
        }
        if (containsAny(all, "截屏", "录屏", "读取系统日志", "读取输入事件", "系统服务状态", "ContentProvider", "显示环境变量", "日志可能包含")) {
            return "可能泄露屏幕内容、按键、日志、账户或应用数据等隐私信息";
        }
        if (containsAny(all, "文件权限", "权限或属主", "权限参数", "访问权限", "创建特殊设备节点")) {
            return "其他应用可能越权读取、修改或删除目标文件，敏感数据可能泄露";
        }
        if (containsAny(all, "命令替换", "嵌套过深", "外部脚本", "动态执行", "管道内容交给 shell", "交互式 shell", "内联输入", "子 shell")) {
            return "执行时可能运行预检看不到的额外代码，带来难以预估的修改、数据泄露或后门风险";
        }
        if (containsAny(all, "未识别", "未细分", "缺少参数", "缺少目标")) {
            return "无法完全确定实际行为，可能产生额外的修改或数据泄露";
        }
        if (containsAny(all, "修改系统时间", "系统时间")) {
            return "系统时间可能被改错，导致定时任务、证书校验和日程异常";
        }
        if (containsAny(all, "移动或写入", "复制或移动", "写入文件", "原地修改")) {
            return "原有文件可能被覆盖或改写，重要数据可能丢失";
        }
        if (containsAny(all, "随机事件", "界面结构", "模拟输入", "模拟按键", "模拟点击")) {
            return "可能误触正在运行的应用，导致意外操作或泄露界面信息";
        }
        if (f.level == RiskAnalyzer.Level.HIGH) {
            return detail.isEmpty() ? "可能造成不可恢复的数据丢失或系统损坏" : detail;
        }
        if (f.level == RiskAnalyzer.Level.MEDIUM) {
            return detail.isEmpty() ? "可能改变应用或系统状态" : detail;
        }
        return null;
    }

    private static boolean containsAny(String text, String... needles) {
        for (String n : needles) {
            if (text.contains(n)) {
                return true;
            }
        }
        return false;
    }

    /** 用于通知栏的简洁单行用途/损失（去掉换行，限制长度）。 */
    public static String oneLine(String text, int maxChars) {
        if (text == null) {
            return "";
        }
        String s = text.replace('\n', ' ').replace('\r', ' ').replaceAll("\\s+", " ").trim();
        if (s.length() <= maxChars) {
            return s;
        }
        return s.substring(0, Math.max(0, maxChars - 1)) + "…";
    }
}
