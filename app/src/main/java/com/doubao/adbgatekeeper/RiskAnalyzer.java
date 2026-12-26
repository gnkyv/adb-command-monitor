package com.doubao.adbgatekeeper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 纯 Java 的命令风险分析器，不依赖 Android API，方便做单元测试。
 *
 * 说明：这是基于命令文本和参数的规则判断，不是沙盒或行为监控。
 * 规则偏保守：不确定是否安全的命令至少判为中风险，并要求用户确认。
 */
public final class RiskAnalyzer {

    private RiskAnalyzer() {
    }

    public enum Level {
        SAFE(0, "安全"),
        LOW(1, "低风险"),
        MEDIUM(2, "中风险"),
        HIGH(3, "高风险");

        public final int score;
        public final String label;

        Level(int score, String label) {
            this.score = score;
            this.label = label;
        }

        public static Level max(Level a, Level b) {
            return a.score >= b.score ? a : b;
        }
    }

    public static final class Finding {
        public final Level level;
        public final String title;
        public final String detail;

        Finding(Level level, String title, String detail) {
            this.level = level;
            this.title = title;
            this.detail = detail;
        }
    }

    public static final class Assessment {
        public final Level level;
        public final List<Finding> findings;
        public final String normalizedCommand;

        Assessment(Level level, List<Finding> findings, String normalizedCommand) {
            this.level = level;
            this.findings = Collections.unmodifiableList(findings);
            this.normalizedCommand = normalizedCommand;
        }

        public String simpleSummary() {
            StringBuilder sb = new StringBuilder();
            sb.append("风险评估：").append(level.label);
            for (Finding f : findings) {
                sb.append("\n• ").append(f.title).append("：").append(f.detail);
            }
            return sb.toString();
        }
    }

    private static final int MAX_FINDINGS = 12;

    private static final Pattern ADB_SHELL_PREFIX = Pattern.compile(
            "^adb\\b(?:\\s+(?:-s\\s+\\S+|-d|-e|-H\\s+\\S+|-P\\s+\\S+|--?\\S+))*\\s+shell\\b\\s*(?:(?:-t|-x)\\s+)*(.*)$",
            Pattern.DOTALL);

    private static final Set<String> SHELLS = new HashSet<>(Arrays.asList(
            "sh", "bash", "ash", "dash", "zsh", "ksh", "fish", "mksh", "csh", "tcsh"));
    private static final Set<String> SCRIPT_INTERPRETERS = new HashSet<>(Arrays.asList(
            "python", "python2", "python3", "node", "nodejs", "perl", "ruby", "lua",
            "lua5.1", "lua5.2", "lua5.3", "lua5.4", "php", "tclsh", "wish", "deno", "bun"));
    private static final Set<String> ROOT_COMMANDS = new HashSet<>(Arrays.asList(
            "su", "sudo", "magisk", "ksu", "apatch", "supolicy"));
    private static final Set<String> HIGH_ALWAYS = new HashSet<>(Arrays.asList(
            "reboot", "poweroff", "halt", "shutdown",
            "setenforce", "resetprop", "insmod", "rmmod", "modprobe",
            "dd", "fdisk", "parted", "tune2fs", "blkdiscard",
            "chroot", "nsenter", "unshare", "strace", "ptrace", "gdb", "lldb", "frida", "objection",
            "app_process", "dalvikvm", "sendevent", "setfilecon",
            "iptables", "ip6tables", "ebtables", "nft", "tc", "tcpdump",
            "umount", "vold", "bootctl", "flash", "fastboot", "freeze", "restorecon"));
    private static final Set<String> READ_ONLY = new HashSet<>(Arrays.asList(
            "ls", "ll", "dir", "cat", "head", "tail", "less", "more", "stat", "file",
            "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "fgrep", "which", "whereis",
            "pwd", "id", "whoami", "groups", "uname", "df", "free", "uptime", "ps", "top",
            "pgrep", "pidof", "lsblk", "blkid", "getenforce", "printenv", "echo", "printf",
            "true", "false", "sleep", "basename", "dirname", "realpath", "readlink", "od",
            "hexdump", "strings", "md5sum", "sha1sum", "sha256sum", "cmp", "diff", "comm",
            "join", "paste", "nl", "rev", "tac", "cd", "exit", "wait", "jobs", "history",
            "type", "hash", "umask", "unexport", "read", "shift", "shopt", "alias"));
    private static final Set<String> DANGEROUS_SETTINGS_KEYS = new HashSet<>(Arrays.asList(
            "adb_enabled", "development_settings_enabled", "device_provisioned", "user_setup_complete",
            "auto_time", "auto_time_zone", "wifi_on", "bluetooth_on", "airplane_mode_on", "data_roaming",
            "wifi_scan_always_enabled", "private_dns_mode", "private_dns_specifier",
            "enabled_accessibility_services", "accessibility_enabled", "touch_exploration_enabled",
            "touch_exploration_granted_accessibility_services", "default_input_method",
            "enabled_input_methods", "install_non_market_apps", "mock_location", "policy_control",
            "enabled_notification_listeners", "voice_interaction_service", "autofill_service",
            "lockscreen.password_type", "lockscreen.password_salt", "lockscreen_allow_private_profile",
            "lockscreen_disabled", "always_finish_activities", "show_overlays", "development_settings",
            "accessibility_services", "device_policy", "guardian", "skip_first_use_hints"));
    private static final String[] DANGEROUS_PERMISSION_PARTS = {
            "CAMERA", "RECORD_AUDIO", "LOCATION", "SMS", "CONTACTS", "CALL_LOG", "CALL_PHONE",
            "PHONE_STATE", "PHONE_NUMBERS", "ANSWER_PHONE_CALLS", "EXTERNAL_STORAGE", "PROJECT_MEDIA",
            "WRITE_SECURE_SETTINGS", "WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW", "INSTALL_PACKAGES",
            "REQUEST_INSTALL_PACKAGES", "ACCESSIBILITY", "CALENDAR", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
            "READ_MEDIA", "BLUETOOTH", "NEARBY_WIFI", "GET_ACCOUNTS", "QUERY_ALL_PACKAGES", "READ_CLIPBOARD",
            "USE_FINGERPRINT", "BIOMETRIC", "MANAGE_EXTERNAL_STORAGE", "SCHEDULE_EXACT_ALARM", "READ_PHONE"
    };
    private static final String[] DANGEROUS_APPOP_PARTS = {
            "mock_location", "request_install_packages", "accessibility", "project_media", "camera",
            "record_audio", "location", "contacts", "sms", "call_phone", "call_log", "clipboard",
            "activate_vpn", "manage_external_storage", "usage_stats", "get_accounts", "calendar",
            "body_sensors", "external_storage", "write_external_storage", "read_external_storage",
            "read_sms", "write_sms", "send_sms", "query_all_packages", "activate_platform_vpn"
    };

    // ---------------------------------------------------------------- 公共入口

    public static Assessment analyze(String rawCommand) {
        String raw = rawCommand == null ? "" : rawCommand.trim();
        if (raw.isEmpty()) {
            List<Finding> empty = new ArrayList<>();
            empty.add(new Finding(Level.SAFE, "空命令", "没有可执行的命令。"));
            return new Assessment(Level.SAFE, empty, "");
        }

        String normalized = normalizeAdbPrefix(raw);
        Context ctx = new Context();
        if (!normalized.equals(raw)) {
            ctx.add(Level.SAFE, "已提取设备端命令", "已去掉 adb shell 前缀，只执行其中的设备端命令。");
        } else if (looksLikeHostAdb(raw)) {
            ctx.add(Level.LOW, "电脑端 adb 命令", "本工具在手机内执行，只支持 adb shell 后面的设备端命令；请改写为例如：adb shell pm list packages。");
        }

        analyzeScript(normalized, 0, ctx);

        if (ctx.findings.isEmpty()) {
            ctx.add(Level.SAFE, "未发现风险特征", "未匹配到已知的高、中风险操作；执行前仍请确认命令来源可信。");
        }

        // 去重，保留首次出现的顺序
        Map<String, Finding> unique = new LinkedHashMap<>();
        for (Finding f : ctx.findings) {
            unique.put(f.level.score + "\u0000" + f.title + "\u0000" + f.detail, f);
        }
        List<Finding> sorted = new ArrayList<>(unique.values());
        Collections.sort(sorted, (a, b) -> Integer.compare(b.level.score, a.level.score));

        Level overall = Level.SAFE;
        for (Finding f : sorted) {
            overall = Level.max(overall, f.level);
        }

        if (sorted.size() > MAX_FINDINGS) {
            int rest = sorted.size() - MAX_FINDINGS;
            sorted = new ArrayList<>(sorted.subList(0, MAX_FINDINGS));
            sorted.add(new Finding(Level.SAFE, "其余提示", "还有 " + rest + " 条提示未显示，已隐藏；风险等级以最高项为准。"));
        }

        return new Assessment(overall, sorted, normalized);
    }

    public static String normalizeAdbPrefix(String raw) {
        String s = raw == null ? "" : raw.trim()
                .replace("\r\n", "\n").replace('\r', '\n');
        Matcher m = ADB_SHELL_PREFIX.matcher(s);
        if (m.matches()) {
            s = m.group(1).trim();
        }
        if (s.length() >= 2) {
            char first = s.charAt(0);
            char last = s.charAt(s.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                s = s.substring(1, s.length() - 1).trim();
            }
        }
        return s;
    }

    private static boolean looksLikeHostAdb(String raw) {
        return Pattern.compile("^adb(\\s|$)").matcher(raw.trim()).find();
    }

    // ---------------------------------------------------------------- 脚本拆分

    private static final class Segment {
        final String raw;
        final boolean pipedFromPrev;

        Segment(String raw, boolean pipedFromPrev) {
            this.raw = raw;
            this.pipedFromPrev = pipedFromPrev;
        }
    }

    private static final class Context {
        final List<Finding> findings = new ArrayList<>();

        void add(Level level, String title, String detail) {
            findings.add(new Finding(level, title, detail));
        }
    }

    private static void analyzeScript(String script, int depth, Context ctx) {
        if (script == null) {
            return;
        }
        String trimmed = script.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        if (depth > 4) {
            ctx.add(Level.HIGH, "嵌套过深", "命令嵌套超过 4 层，无法完整预检，请拆分后再检查。");
            return;
        }

        List<String> subs = extractCommandSubstitutions(trimmed);
        if (!subs.isEmpty()) {
            ctx.add(Level.MEDIUM, "包含命令替换或子 shell", "命令替换会在执行时先运行其中的子命令，预检无法完整看到它的实际内容。");
            for (String sub : subs) {
                analyzeScript(sub, depth + 1, ctx);
            }
        }

        List<Segment> segments = splitSegments(trimmed);
        int before = ctx.findings.size();
        for (Segment seg : segments) {
            List<String> cmdTokens = new ArrayList<>();
            List<String> redirOps = new ArrayList<>();
            List<String> redirTargets = new ArrayList<>();
            tokenizeAndExtract(seg.raw, cmdTokens, redirOps, redirTargets);
            analyzeTokens(cmdTokens, redirOps, redirTargets, seg.pipedFromPrev, depth, ctx);
        }
        if (depth > 0 && ctx.findings.size() == before) {
            ctx.add(Level.SAFE, "子 shell 内的命令", "子 shell 内未发现已知的高、中风险特征。");
        }
    }

    private static List<String> extractCommandSubstitutions(String s) {
        List<String> subs = new ArrayList<>();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escaped = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\' && !inSingle) {
                escaped = true;
                continue;
            }
            if (c == '\'') {
                if (!inDouble) {
                    inSingle = !inSingle;
                }
                continue;
            }
            if (c == '"' && !inSingle) {
                inDouble = !inDouble;
                continue;
            }
            if (inSingle) {
                continue;
            }
            if (c == '`') {
                int end = s.indexOf('`', i + 1);
                if (end > i + 1) {
                    subs.add(s.substring(i + 1, end));
                    i = end;
                }
                continue;
            }
            if (c == '$' && i + 1 < s.length() && s.charAt(i + 1) == '(') {
                int depth = 1;
                boolean sq = false;
                boolean dq = false;
                int j = i + 2;
                for (; j < s.length() && depth > 0; j++) {
                    char d = s.charAt(j);
                    if (d == '\\' && !sq) {
                        j++;
                        continue;
                    }
                    if (d == '\'' && !dq) {
                        sq = !sq;
                    } else if (d == '"' && !sq) {
                        dq = !dq;
                    } else if (!sq && !dq && d == '(') {
                        depth++;
                    } else if (!sq && !dq && d == ')') {
                        depth--;
                    }
                }
                if (depth == 0) {
                    String inner = s.substring(i + 2, j - 1).trim();
                    if (!inner.isEmpty()) {
                        subs.add(inner);
                    }
                    i = j - 1;
                }
            }
        }
        return subs;
    }

    private static List<Segment> splitSegments(String script) {
        List<Segment> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escaped = false;
        boolean piped = false;

        for (int i = 0; i < script.length(); i++) {
            char c = script.charAt(i);

            if (escaped) {
                cur.append(c);
                escaped = false;
                continue;
            }
            if (c == '\\' && !inSingle) {
                cur.append(c);
                escaped = true;
                continue;
            }
            if (inSingle) {
                cur.append(c);
                if (c == '\'') {
                    inSingle = false;
                }
                continue;
            }
            if (inDouble) {
                cur.append(c);
                if (c == '"') {
                    inDouble = false;
                }
                continue;
            }
            if (c == '\'') {
                inSingle = true;
                cur.append(c);
                continue;
            }
            if (c == '"') {
                inDouble = true;
                cur.append(c);
                continue;
            }

            // shell 注释：以 # 开头（或前面是空白）到行尾
            if (c == '#' && (cur.length() == 0 || Character.isWhitespace(cur.charAt(cur.length() - 1)))) {
                while (i + 1 < script.length() && script.charAt(i + 1) != '\n') {
                    i++;
                }
                continue;
            }

            if (c == ';' || c == '\n') {
                addSegment(out, cur, piped);
                piped = false;
                continue;
            }
            if (c == '&') {
                char next = i + 1 < script.length() ? script.charAt(i + 1) : '\0';
                char prev = i > 0 ? script.charAt(i - 1) : '\0';
                if (next == '>') {
                    cur.append("&>");
                    i++;
                    continue;
                }
                if (prev == '>' || prev == '<') {
                    // 例如 2>&1，属于重定向的一部分
                    cur.append(c);
                    continue;
                }
                if (next == '&') {
                    i++; // &&
                    addSegment(out, cur, piped);
                    piped = false;
                } else {
                    // 后台运行符 &
                    addSegment(out, cur, piped);
                    piped = false;
                }
                continue;
            }
            if (c == '|') {
                addSegment(out, cur, piped);
                char next = i + 1 < script.length() ? script.charAt(i + 1) : '\0';
                if (next == '|') {
                    i++; // ||
                    piped = false;
                } else {
                    piped = true;
                }
                continue;
            }
            cur.append(c);
        }
        addSegment(out, cur, piped);
        return out;
    }

    private static void addSegment(List<Segment> out, StringBuilder cur, boolean piped) {
        String s = cur.toString().trim();
        cur.setLength(0);
        if (!s.isEmpty()) {
            out.add(new Segment(s, piped));
        }
    }

    // ---------------------------------------------------------------- 分词与重定向

    private static List<String> tokenize(String s) {
        List<String> toks = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;

        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);

            if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                } else {
                    cur.append(c);
                }
                continue;
            }
            if (inDouble) {
                if (c == '"') {
                    inDouble = false;
                } else if (c == '\\' && i + 1 < s.length()
                        && "\"\\$`".indexOf(s.charAt(i + 1)) >= 0) {
                    cur.append(s.charAt(++i));
                } else {
                    cur.append(c);
                }
                continue;
            }

            if (c == '\'') {
                inSingle = true;
                continue;
            }
            if (c == '"') {
                inDouble = true;
                continue;
            }
            if (c == '\\' && i + 1 < s.length()) {
                cur.append(s.charAt(++i));
                continue;
            }
            if (Character.isWhitespace(c)) {
                flushToken(toks, cur);
                continue;
            }
            if (c == '>' || c == '<' || (c == '&' && i + 1 < s.length() && s.charAt(i + 1) == '>')) {
                flushToken(toks, cur);
                StringBuilder op = new StringBuilder();
                op.append(c);
                if (c == '&') {
                    op.append(s.charAt(++i)); // &>
                }
                while (i + 1 < s.length() && "><&|".indexOf(s.charAt(i + 1)) >= 0) {
                    op.append(s.charAt(++i));
                }
                toks.add(op.toString());
                continue;
            }
            cur.append(c);
        }
        flushToken(toks, cur);
        return toks;
    }

    private static void flushToken(List<String> out, StringBuilder cur) {
        if (cur.length() > 0) {
            out.add(cur.toString());
            cur.setLength(0);
        }
    }

    private static boolean isRedirectOp(String t) {
        return !t.isEmpty() && (t.charAt(0) == '>' || t.charAt(0) == '<'
                || t.startsWith("&>"));
    }

    private static boolean isDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static void tokenizeAndExtract(String raw, List<String> cmdTokens,
                                           List<String> redirOps, List<String> redirTargets) {
        List<String> toks = tokenize(raw);
        for (int i = 0; i < toks.size(); i++) {
            String t = toks.get(i);
            // 2>file 中的文件描述符数字
            if (i + 1 < toks.size() && isDigits(t) && isRedirectOp(toks.get(i + 1))) {
                continue;
            }
            if (isRedirectOp(t)) {
                String target = i + 1 < toks.size() ? toks.get(i + 1) : "";
                redirOps.add(t);
                redirTargets.add(target);
                i++;
            } else {
                cmdTokens.add(t);
            }
        }
    }

    private static void analyzeRedirects(List<String> ops, List<String> targets,
                                         int depth, Context ctx) {
        for (int i = 0; i < ops.size(); i++) {
            String op = ops.get(i);
            String target = i < targets.size() ? targets.get(i) : "";
            if (target.isEmpty()) {
                if (op.contains("<<")) {
                    ctx.add(Level.MEDIUM, "多行或内联输入", "使用了 here-doc 或 here-string，内容可能被当作脚本执行。");
                }
                continue;
            }
            // 2>&1、>&2 这类文件描述符复制不是写文件
            if ((op.contains("&") && isDigits(target)) || target.equals("-") || target.startsWith("&")) {
                continue;
            }
            if (op.startsWith("<")) {
                if (op.equals("<<") || op.equals("<<<") || op.equals("<<-")) {
                    ctx.add(Level.MEDIUM, "多行或内联输入", "使用 here-doc/here-string 提供输入，内容可能被当作脚本执行，请确认来源。");
                }
                continue;
            }
            // 写入重定向
            if (isIgnoredDevice(target)) {
                continue;
            }
            if (isProtectedPath(target)) {
                ctx.add(Level.HIGH, "重定向写入受保护路径", "会把输出写入 " + target + "，可能改动系统文件或破坏数据。");
            } else if (isUnresolvablePath(target)) {
                ctx.add(Level.HIGH, "重定向写入含变量或通配的路径", "目标路径 " + target + " 包含未展开的变量、花括号或通配符，无法静态确认是否指向系统或受保护目录，请核实后再执行。");
            } else {
                ctx.add(Level.MEDIUM, "重定向写入文件", "会把输出写入 " + target + "，可能覆盖原文件或写入不信任的内容。");
            }
        }
    }

    private static boolean isIgnoredDevice(String target) {
        String t = target.trim();
        return t.equals("/dev/null") || t.equals("/dev/zero") || t.equals("/dev/stdout")
                || t.equals("/dev/stderr") || t.equals("/proc/self/fd/1") || t.equals("/proc/self/fd/2");
    }

    private static String normalizePath(String p) {
        String s = p.trim();
        if (s.isEmpty()) {
            return s;
        }
        if (!s.startsWith("/")) {
            s = "/" + s;
        }
        return s;
    }

    /**
     * 路径含有无法静态展开的 shell 变量、花括号引用、波浪号或未引用通配符，
     * 此时不能把它当作普通字面路径保守放行，需要由调用方提升风险等级。
     */
    private static boolean isUnresolvablePath(String p) {
        if (p == null) {
            return false;
        }
        String s = p.trim();
        if (s.isEmpty()) {
            return false;
        }
        return s.contains("$") || s.contains("{") || s.contains("}")
                || s.contains("~") || s.contains("*") || s.contains("?");
    }

    private static boolean isProtectedPath(String p) {
        String s = normalizePath(p);
        String[] prefixes = {
                "/system", "/vendor", "/product", "/odm", "/oem", "/apex", "/persist",
                "/metadata", "/init", "/proc/sys", "/proc/1", "/sys", "/dev/block",
                "/mnt/system", "/root", "/efs", "/firmware", "/boot", "/dtbo", "/vbmeta"
        };
        if (s.equals("/")) {
            return true;
        }
        for (String prefix : prefixes) {
            if (s.equals(prefix) || s.startsWith(prefix + "/")) {
                return true;
            }
        }
        if (s.equals("/data") || s.startsWith("/data/")) {
            return !(s.equals("/data/local/tmp") || s.startsWith("/data/local/tmp/"));
        }
        return false;
    }

    private static boolean isStoragePath(String p) {
        String s = normalizePath(p);
        String[] prefixes = {"/sdcard", "/storage", "/mnt/sdcard", "/mnt/media_rw", "/mnt/user"};
        for (String prefix : prefixes) {
            if (s.equals(prefix) || s.startsWith(prefix + "/")) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------- 命令分析

    private static String baseName(String cmd) {
        String s = cmd;
        int slash = s.lastIndexOf('/');
        if (slash >= 0) {
            s = s.substring(slash + 1);
        }
        return s;
    }

    private static boolean isAssignment(String tok) {
        int eq = tok.indexOf('=');
        if (eq <= 0) {
            return false;
        }
        for (int i = 0; i < eq; i++) {
            char c = tok.charAt(i);
            boolean ok = Character.isLetterOrDigit(c) || c == '_';
            if (!ok || (i == 0 && Character.isDigit(c))) {
                return false;
            }
        }
        return true;
    }

    private static int innerCommandIndex(List<String> ct) {
        String b = baseName(ct.get(0));
        if (b.equals("nohup") || b.equals("setsid")) {
            return ct.size() > 1 ? 1 : ct.size();
        }
        if (b.equals("time")) {
            int i = 1;
            while (i < ct.size() && ct.get(i).startsWith("-")) {
                i++;
            }
            return i;
        }
        if (b.equals("env")) {
            int i = 1;
            while (i < ct.size()) {
                String t = ct.get(i);
                if (t.equals("--")) {
                    return i + 1;
                }
                if (t.equals("-u") || t.equals("-C") || t.equals("-S")) {
                    i += 2;
                    continue;
                }
                if (t.startsWith("-") || isAssignment(t)) {
                    i++;
                    continue;
                }
                return i;
            }
            return i;
        }
        if (b.equals("nice")) {
            int i = 1;
            if (i < ct.size() && ct.get(i).equals("-n")) {
                i += 2;
            } else if (i < ct.size() && ct.get(i).startsWith("-")) {
                i++;
            }
            return i;
        }
        if (b.equals("timeout")) {
            int i = 1;
            while (i < ct.size() && ct.get(i).startsWith("-")) {
                if (ct.get(i).equals("-s") || ct.get(i).equals("-k")) {
                    i += 2;
                } else {
                    i++;
                }
            }
            // 跳过时长参数
            if (i < ct.size()) {
                i++;
            }
            return i;
        }
        if (b.equals("stdbuf")) {
            int i = 1;
            while (i < ct.size() && ct.get(i).startsWith("-")) {
                if (ct.get(i).equals("-i") || ct.get(i).equals("-o") || ct.get(i).equals("-e")) {
                    i += 2;
                } else {
                    i++;
                }
            }
            return i;
        }
        if (b.equals("busybox") || b.equals("toybox")) {
            int i = 1;
            while (i < ct.size() && ct.get(i).startsWith("-")) {
                i++;
            }
            return i;
        }
        if (b.equals("command")) {
            int i = 1;
            if (i < ct.size() && (ct.get(i).equals("-p") || ct.get(i).equals("--"))) {
                i++;
            }
            return i;
        }
        return 0;
    }

    private static void analyzeTokens(List<String> commandTokens, List<String> redirOps,
                                      List<String> redirTargets, boolean pipedFromPrev,
                                      int depth, Context ctx) {
        analyzeRedirects(redirOps, redirTargets, depth, ctx);

        List<String> ct = new ArrayList<>(commandTokens);
        while (!ct.isEmpty() && isAssignment(ct.get(0))) {
            ct.remove(0);
        }
        if (ct.isEmpty()) {
            if (redirOps.isEmpty()) {
                ctx.add(Level.SAFE, "仅设置环境变量", "没有实际执行外部命令。");
            }
            return;
        }

        // 包装命令循环：time、timeout、env、nice、command、busybox 等
        int guard = 0;
        while (guard++ < 4) {
            String b = baseName(ct.get(0));
            if (b.equals("command")) {
                List<String> a = ct.subList(1, ct.size());
                if (a.contains("-v") || a.contains("-V")) {
                    ctx.add(Level.SAFE, "查询命令路径", "只查询命令位置，不会执行命令。");
                    return;
                }
            }
            if (b.equals("busybox") || b.equals("toybox")) {
                List<String> a = ct.subList(1, ct.size());
                if (a.isEmpty() || a.contains("--list") || a.contains("-h") || a.contains("--help")) {
                    ctx.add(Level.SAFE, "查看 Toybox/BusyBox 命令", "没有实际执行会修改系统的命令。");
                    return;
                }
            }
            if (b.equals("env") && ct.size() == 1) {
                ctx.add(Level.LOW, "显示环境变量", "可能暴露当前 shell 的环境变量和路径信息。");
                return;
            }
            int inner = innerCommandIndex(ct);
            if (inner > 0) {
                if (inner >= ct.size()) {
                    ctx.add(Level.SAFE, "包装命令", "只是包装命令或显示帮助，没有实际执行外部命令。");
                    return;
                }
                ct = new ArrayList<>(ct.subList(inner, ct.size()));
                continue;
            }
            break;
        }
        if (ct.isEmpty()) {
            return;
        }

        String base = baseName(ct.get(0));
        List<String> args = new ArrayList<>(ct.subList(1, ct.size()));

        // ---------- shell 解释器 / 动态执行 ----------
        if (SHELLS.contains(base)) {
            analyzeShell(base, args, pipedFromPrev, depth, ctx);
            return;
        }
        if (SCRIPT_INTERPRETERS.contains(base)) {
            ctx.add(Level.HIGH, "脚本解释器可执行任意代码",
                    "“" + base + "”会直接运行脚本文件或 -c/-e 等参数中的代码，静态规则无法完整检查其中的命令、网络访问和文件操作；需要人工确认后再执行。");
            return;
        }
        if (ROOT_COMMANDS.contains(base)) {
            ctx.add(Level.HIGH, "请求 Root 或超级权限", "“" + base + "”会尝试提权；普通权限下可能失败，但成功后命令将不受沙盒约束。");
            List<String> inner = stripOptions(args);
            if (!inner.isEmpty()) {
                // sudo rm -rf /、su -c ... 里的内部命令也分析
                analyzeTokens(inner, Collections.<String>emptyList(), Collections.<String>emptyList(),
                        false, depth + 1, ctx);
            }
            return;
        }
        if (base.equals("eval")) {
            ctx.add(Level.HIGH, "动态执行命令字符串", "eval 会把参数字符串再次当作命令执行，可能绕过预检。");
            if (!args.isEmpty()) {
                analyzeScript(join(args, " "), depth + 1, ctx);
            }
            return;
        }
        if (base.equals("source") || base.equals(".")) {
            ctx.add(Level.HIGH, "执行外部脚本", "读取并执行脚本文件，脚本内容无法在预检时完整确认。");
            return;
        }
        if (base.equals("exec")) {
            if (args.isEmpty()) {
                ctx.add(Level.SAFE, "没有指定要执行的命令", "exec 未带命令，只会影响当前 shell。");
            } else {
                analyzeTokens(args, Collections.<String>emptyList(), Collections.<String>emptyList(),
                        false, depth + 1, ctx);
            }
            return;
        }

        // ---------- 高风险命令 ----------
        if (HIGH_ALWAYS.contains(base) || base.startsWith("mkfs") || base.startsWith("fsck")) {
            ctx.add(Level.HIGH, "高风险系统操作", "“" + base + "”可能破坏系统、篡改内核/文件系统、修改安全策略或内核参数。");
            return;
        }

        // ---------- 按命令分派 ----------
        switch (base) {
            case "pm":
                analyzePm(args, ctx);
                return;
            case "am":
                analyzeAm(args, ctx);
                return;
            case "settings":
                analyzeSettings(args, ctx);
                return;
            case "appops":
                analyzeAppOps(args, ctx);
                return;
            case "content":
                analyzeContent(args, ctx);
                return;
            case "svc":
                analyzeSvc(args, ctx);
                return;
            case "cmd":
                analyzeCmd(args, depth, ctx);
                return;
            case "wm":
                analyzeWm(args, ctx);
                return;
            case "ime":
                analyzeIme(args, ctx);
                return;
            case "sm":
                analyzeSm(args, ctx);
                return;
            case "setprop":
                analyzeSetprop(args, ctx);
                return;
            case "getprop":
                ctx.add(Level.SAFE, "读取系统属性", "只读取系统属性值，不修改系统。");
                return;
            case "mount":
                if (args.isEmpty()) {
                    ctx.add(Level.SAFE, "列挂载信息", "不带参数时只查看当前挂载点。");
                } else {
                    ctx.add(Level.HIGH, "修改挂载点", "mount 带参数时会挂载或重新挂载文件系统，可能改动系统分区。");
                }
                return;
            case "ifconfig":
            case "iw":
            case "iwconfig":
                analyzeIfconfig(base, args, ctx);
                return;
            case "ip":
                analyzeIp(args, ctx);
                return;
            case "date":
                analyzeDate(args, ctx);
                return;
            case "logcat":
                if (args.contains("-c") || args.contains("--clear")) {
                    ctx.add(Level.MEDIUM, "清除系统日志", "会清空日志缓冲区，可能影响故障排查或掩盖痕迹。");
                } else {
                    ctx.add(Level.LOW, "读取系统日志", "日志可能包含账户、通知、应用行为等敏感信息。");
                }
                return;
            case "dumpsys":
                ctx.add(Level.LOW, "读取系统服务状态", "会导出系统服务信息，可能包含设备状态、账户、通知或使用记录。");
                return;
            case "screencap":
            case "screenrecord":
                ctx.add(Level.MEDIUM, "截屏或录屏", "“" + base + "”会获取屏幕内容并写入文件，可能泄露屏幕上的隐私信息。");
                return;
            case "input":
                ctx.add(Level.LOW, "模拟按键或触控", "会向当前界面注入输入事件，可能误操作正在运行的应用。");
                return;
            case "getevent":
                ctx.add(Level.LOW, "读取输入事件", "可能读取到按键、触摸等输入信息。");
                return;
            case "uiautomator":
                ctx.add(Level.MEDIUM, "UI 自动化或界面转储", "会读取界面结构并模拟操作，可能泄露界面内容或误触应用。");
                return;
            case "monkey":
                ctx.add(Level.MEDIUM, "随机事件压力测试", "会向应用随机发送事件，行为不可控，可能触发未预期的操作。");
                return;
            case "rm":
            case "rmdir":
            case "unlink":
                analyzeRm(base, args, ctx);
                return;
            case "mv":
            case "cp":
            case "install":
            case "ln":
            case "link":
                analyzeFileCopy(base, args, ctx);
                return;
            case "mkdir":
            case "touch":
            case "mkfifo":
            case "mknod":
                analyzeFileCreate(base, args, ctx);
                return;
            case "chmod":
            case "chown":
            case "chgrp":
            case "chcon":
                analyzePermissionChange(base, args, ctx);
                return;
            case "kill":
            case "pkill":
            case "killall":
                analyzeKill(base, args, ctx);
                return;
            case "sed":
                analyzeSed(args, ctx);
                return;
            case "awk":
            case "gawk":
                analyzeAwk(args, ctx);
                return;
            case "find":
                analyzeFind(args, depth, ctx);
                return;
            case "xargs":
                analyzeXargs(args, pipedFromPrev, depth, ctx);
                return;
            case "tee":
                analyzeTee(args, ctx);
                return;
            case "base64":
                analyzeBase64(args, pipedFromPrev, ctx);
                return;
            case "curl":
            case "wget":
                analyzeDownloader(base, args, ctx);
                return;
            case "nc":
            case "netcat":
            case "ncat":
            case "socat":
                ctx.add(Level.HIGH, "原始网络连接", "“" + base + "”可在设备上建立任意网络连接，可能被用于传输数据或反弹 shell。");
                return;
            case "ssh":
            case "scp":
            case "sftp":
            case "rsync":
            case "telnet":
            case "ftp":
                ctx.add(Level.HIGH, "远程连接或文件传输", "“" + base + "”会连接外部主机并传输数据，请确认目标主机可信。");
                return;
            case "ping":
                ctx.add(Level.LOW, "网络连通性测试", "会向目标地址发送网络数据包。");
                return;
            case "setenforce":
                ctx.add(Level.HIGH, "修改 SELinux 策略", "关闭或更改 SELinux 会降低系统安全性。");
                return;
            case "restorecon":
                ctx.add(Level.HIGH, "修改文件安全标签", "restorecon 会改动系统文件的安全上下文标签，可能导致系统异常。");
                return;
            default:
                break;
        }

        if ("mkfs".equals(base) || base.startsWith("mkfs.") || base.startsWith("fsck")) {
            ctx.add(Level.HIGH, "文件系统操作", "格式化或修复文件系统可能毁坏数据。");
            return;
        }
        if (READ_ONLY.contains(base)) {
            // echo/printf/cat 等可能把输出通过管道送给下一个命令，管道交给 shell 会在下一段被标为高风险
            ctx.add(Level.SAFE, "只读或常规命令", "“" + base + "”只读取信息或输出文本，未发现修改系统或泄露数据的操作。");
            return;
        }

        ctx.add(Level.MEDIUM, "未识别的命令", "“" + base + "”不在已知风险规则中，无法确认它会做什么，请核实来源后再执行。");
    }

    // ---------------------------------------------------------------- 各命令族

    private static void analyzeShell(String base, List<String> args, boolean pipedFromPrev,
                                     int depth, Context ctx) {
        if (pipedFromPrev) {
            ctx.add(Level.HIGH, "管道内容交给 shell 执行", "上一条命令的输出会直接作为脚本交给 " + base + " 执行，可能运行未预检的代码。");
        }
        int cIdx = args.indexOf("-c");
        if (cIdx >= 0 && cIdx + 1 < args.size()) {
            // -c 后面的所有剩余参数合并为一条脚本；POSIX sh 中 $0 之后的参数
            // 不参与脚本执行，但命令文本本身必须完整交给内部规则分析。
            String inner = join(args.subList(cIdx + 1, args.size()), " ");
            analyzeScript(inner, depth + 1, ctx);
            return;
        }
        if (args.contains("-n")) {
            ctx.add(Level.SAFE, "仅做语法检查", "“" + base + " -n”只检查脚本语法，不执行命令。");
            return;
        }
        if (args.isEmpty()) {
            ctx.add(Level.HIGH, "启动交互式 shell", "交互式 shell 中后续输入的命令会绕过本工具的预检。");
            return;
        }
        ctx.add(Level.HIGH, "执行外部脚本或子 shell", "通过 " + base + " 运行脚本或子 shell，脚本内容无法在预检阶段完整确认。");
    }

    private static List<String> nonOptionArgs(List<String> args) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            String t = args.get(i);
            if (t.equals("--user") || t.equals("--user-id") || t.equals("-u") || t.equals("--display")) {
                if (i + 1 < args.size()) {
                    i++;
                }
                continue;
            }
            if (t.startsWith("-") && !t.equals("-")) {
                continue;
            }
            out.add(t);
        }
        return out;
    }

    private static void analyzePm(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看包管理帮助", "没有执行实际的包管理操作。");
            return;
        }
        String sub = no.get(0);
        String rest = no.size() > 1 ? join(no.subList(1, no.size()), " ") : "";

        if (sub.equals("list") || sub.equals("path") || sub.equals("get-install-location")
                || sub.equals("get-max-users") || sub.equals("get-app-links") || sub.equals("get-app-link")
                || sub.equals("resolve-activity") || sub.equals("query-activities")
                || sub.equals("query-services") || sub.equals("query-providers")
                || sub.equals("query-receivers") || sub.equals("get-permission-groups")
                || sub.equals("get-permissions") || sub.equals("check-permission")
                || sub.equals("dump") || sub.equals("features") || sub.equals("has-feature")
                || sub.equals("get-module-info") || sub.equals("get-staged-sessions")) {
            ctx.add(Level.SAFE, "读取应用包信息", "只查询已安装应用、权限或包路径，不修改应用。");
            return;
        }
        if (sub.equals("uninstall") || sub.equals("uninstall-system-updates")
                || sub.equals("delete-package") || sub.equals("delete-package-version")) {
            ctx.add(Level.HIGH, "卸载应用", "卸载会移除应用及其数据" + (args.contains("--user") ? "（含 --user 参数，可能只移除某个用户下的应用）" : "") + "，无法直接撤销。");
            return;
        }
        if (sub.equals("clear")) {
            ctx.add(Level.HIGH, "清除应用数据", "pm clear 会清空目标应用的全部私有数据，通常不可恢复。");
            return;
        }
        if (sub.equals("disable") || sub.equals("disable-user") || sub.equals("disable-until-used")
                || sub.equals("hide") || sub.equals("suspend") || sub.equals("set-user-enabled")
                || sub.equals("set-distracting-restriction") || sub.equals("block") || sub.equals("unblock")) {
            ctx.add(Level.HIGH, "停用或隐藏应用", "“pm " + sub + "”会禁用、隐藏或暂停应用，可能让系统组件或常用应用无法使用。");
            return;
        }
        if (sub.equals("enable") || sub.equals("unhide") || sub.equals("unsuspend")) {
            ctx.add(Level.MEDIUM, "启用或取消隐藏应用", "会改变目标应用的可用状态，请确认包名。");
            return;
        }
        if (sub.equals("grant") || sub.equals("grant-permission") || sub.equals("revoke")
                || sub.equals("revoke-permission")) {
            boolean grant = sub.startsWith("grant");
            if (grant && looksLikeDangerousPermission(rest)) {
                ctx.add(Level.HIGH, "授予敏感权限", "pm grant 正在授予敏感权限（" + rest + "），会明显扩大该应用可访问的数据或能力。");
            } else {
                ctx.add(Level.MEDIUM, grant ? "授予权限" : "撤销权限", "会改变目标应用的权限状态，请确认包名与权限名。");
            }
            return;
        }
        if (sub.startsWith("install") || sub.equals("restore") || sub.equals("create-user")) {
            ctx.add(Level.MEDIUM, "安装或恢复应用", "会安装 APK 或恢复应用数据，请确认来源文件可信。");
            return;
        }
        if (sub.equals("move-package") || sub.equals("move-primary-storage")
                || sub.equals("set-install-location")) {
            ctx.add(Level.MEDIUM, "移动应用存储位置", "会移动应用安装位置，可能影响应用运行。");
            return;
        }
        if (sub.equals("compile") || sub.equals("bg-dexopt-job") || sub.equals("trim-caches")
                || sub.equals("flush-package-caches")) {
            ctx.add(Level.LOW, "优化或清理缓存", "会触发编译、优化或清理缓存，可能短暂增加 CPU 占用。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的包管理操作", "pm " + sub + " 可能修改应用或系统设置，请确认参数。");
    }

    private static boolean looksLikeDangerousPermission(String s) {
        String u = s.toUpperCase(Locale.ROOT);
        for (String part : DANGEROUS_PERMISSION_PARTS) {
            if (u.contains(part)) {
                return true;
            }
        }
        return false;
    }

    private static void analyzeAm(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看 Activity 管理帮助", "没有执行实际的操作。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("start") || sub.equals("start-activity") || sub.equals("startservice")
                || sub.equals("start-service") || sub.equals("start-foreground-service")
                || sub.equals("trigger-service")) {
            ctx.add(Level.LOW, "启动应用组件", "会启动 Activity 或服务，可能打开界面、拉起后台服务；请确认组件和 intent。");
            return;
        }
        if (sub.equals("force-stop") || sub.equals("kill") || sub.equals("kill-all")
                || sub.equals("stopservice") || sub.equals("stop-service")) {
            ctx.add(Level.MEDIUM, "停止应用或服务", "会强制停止应用或服务，可能中断其正在进行的任务或导致数据未保存。");
            return;
        }
        if (sub.equals("broadcast") || sub.equals("send-broadcast")) {
            ctx.add(Level.MEDIUM, "发送系统广播", "会向系统或其他应用发送广播，可能触发后台动作。");
            return;
        }
        if (sub.equals("hang")) {
            ctx.add(Level.HIGH, "挂起系统", "am hang 会让系统服务挂起，可能导致系统无响应或需要重启。");
            return;
        }
        if (sub.equals("clear") || sub.equals("restart") || sub.equals("set-debug-app")
                || sub.equals("clear-debug-app") || sub.equals("profile") || sub.equals("monitor")) {
            ctx.add(Level.MEDIUM, "修改调试或运行状态", "会改变应用的调试或运行状态，可能影响系统稳定性。");
            return;
        }
        if (sub.equals("get-config") || sub.equals("get-current-user") || sub.equals("get-max-users")
                || sub.equals("list-users") || sub.equals("get-user-state") || sub.equals("get-stack-info")
                || sub.equals("get-task-info") || sub.equals("get-intent-senders")
                || sub.equals("get-intent-receivers") || sub.equals("get-services")
                || sub.equals("get-display-info") || sub.equals("get-top-activity")) {
            ctx.add(Level.SAFE, "读取 Activity 状态", "只查询系统或应用的活动、任务或配置信息。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的 Activity 管理操作", "am " + sub + " 可能改变应用或系统状态，请确认参数。");
    }

    private static void analyzeSettings(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看设置帮助", "没有修改任何设置。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("get") || sub.equals("list") || sub.equals("get-all") || sub.equals("has-hint")) {
            ctx.add(Level.SAFE, "读取系统设置", "只读取设置值，不修改系统。");
            return;
        }
        if (sub.equals("put") || sub.equals("delete") || sub.equals("reset")) {
            if (no.size() < 2) {
                ctx.add(Level.MEDIUM, "修改系统设置", "settings " + sub + " 缺少命名空间或键名，执行可能失败或改动设置。");
                return;
            }
            String ns = no.get(1);
            String key = no.size() >= 3 ? no.get(2) : "";
            if (!(ns.equals("system") || ns.equals("secure") || ns.equals("global"))) {
                ctx.add(Level.MEDIUM, "修改未知命名空间的设置", "命名空间“" + ns + "”不是常见的 system/secure/global，请确认。");
                return;
            }
            if (sub.equals("reset") && key.isEmpty()) {
                ctx.add(Level.HIGH, "重置整个设置命名空间", "会重置 " + ns + " 下的多项系统设置，可能改变系统行为或无障碍配置。");
                return;
            }
            if (DANGEROUS_SETTINGS_KEYS.contains(key) || key.contains("accessibility") || key.contains("input_method")
                    || key.contains("lockscreen") || key.contains("adb") || key.contains("install")) {
                ctx.add(Level.HIGH, "修改敏感系统设置", "会改动 " + ns + " / " + key + "，可能改变调试权限、输入法、无障碍、锁屏或安装来源设置。");
            } else {
                ctx.add(Level.MEDIUM, "修改系统设置", "会改动 " + ns + " / " + key + "，请确认新值和键名。");
            }
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的系统设置操作", "settings " + sub + " 可能修改系统设置，请确认参数。");
    }

    private static void analyzeAppOps(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看 AppOps 帮助", "没有修改任何应用权限。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("get") || sub.equals("query-op") || sub.equals("get-op")
                || sub.equals("query") || sub.equals("dump")) {
            ctx.add(Level.SAFE, "读取应用权限状态", "只查询 AppOps 状态，不修改权限。");
            return;
        }
        if (sub.equals("set")) {
            String op = no.size() >= 3 ? no.get(2).toLowerCase(Locale.ROOT) : "";
            boolean dangerous = false;
            for (String part : DANGEROUS_APPOP_PARTS) {
                if (op.contains(part.toLowerCase(Locale.ROOT))) {
                    dangerous = true;
                    break;
                }
            }
            String mode = no.size() >= 4 ? no.get(3).toLowerCase(Locale.ROOT) : "";
            boolean grants = !(mode.equals("deny") || mode.equals("default") || mode.equals("errored"));
            if (dangerous && grants) {
                ctx.add(Level.HIGH, "授予敏感 AppOps 权限", "appops set 正在修改敏感操作“" + op + "”为“" + mode + "”，可能让应用绕过权限限制。");
            } else {
                ctx.add(Level.MEDIUM, "修改 AppOps 权限", "会改变应用某项操作的允许状态，请确认包名、操作名和模式。");
            }
            return;
        }
        if (sub.equals("reset") || sub.equals("write-settings") || sub.equals("read-settings")
                || sub.equals("reset-all")) {
            ctx.add(sub.startsWith("reset") || sub.equals("write-settings") ? Level.MEDIUM : Level.SAFE,
                    "重置或修改 AppOps 设置", "会改变应用的 AppOps 状态，请确认目标包名。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的 AppOps 操作", "appops " + sub + " 可能修改应用权限状态。");
    }

    private static void analyzeContent(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.MEDIUM, "Content 命令行", "内容提供者命令参数不完整或未知。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("query") || sub.equals("get-type") || sub.equals("read")) {
            ctx.add(Level.LOW, "读取 ContentProvider 数据", "会读取其他应用的内容提供者数据，可能访问敏感信息。");
        } else if (sub.equals("call")) {
            ctx.add(Level.MEDIUM, "调用 ContentProvider 接口", "content call 会调用 Provider 导出的方法；方法内部可能触发读取或写入操作，参数与实现无法静态确认。");
        } else if (sub.equals("insert") || sub.equals("update") || sub.equals("delete")) {
            ctx.add(Level.HIGH, "修改 ContentProvider 数据", "content " + sub + " 会写入、更新或删除其他应用的数据，可能不可恢复。");
        } else {
            ctx.add(Level.MEDIUM, "未细分的 Content 操作", "content " + sub + " 可能读取或修改其他应用数据。");
        }
    }

    private static void analyzeSvc(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看 svc 帮助", "没有修改系统服务。");
            return;
        }
        String group = no.get(0);
        String action = no.size() > 1 ? no.get(1) : "";
        if (group.equals("power") && (action.equals("reboot") || action.equals("shutdown"))) {
            ctx.add(Level.HIGH, "通过系统服务开关机", "svc power " + action + " 会重启或关闭手机，可能中断任务。");
            return;
        }
        if (group.equals("data") || group.equals("wifi") || group.equals("bluetooth")
                || group.equals("nfc") || group.equals("usb") || group.equals("power")) {
            ctx.add(Level.MEDIUM, "切换系统开关", "svc " + group + " " + action + " 会开启或关闭移动数据、Wi-Fi、蓝牙等功能。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的系统服务操作", "svc " + group + " 可能改变系统服务状态。");
    }

    private static void analyzeCmd(List<String> args, int depth, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看 cmd 帮助", "没有执行系统服务命令。");
            return;
        }
        String service = no.get(0);
        List<String> rest = new ArrayList<>(no.subList(1, no.size()));
        if (service.equals("package")) {
            analyzePm(rest, ctx);
            return;
        }
        if (service.equals("activity")) {
            analyzeAm(rest, ctx);
            return;
        }
        if (service.equals("settings")) {
            analyzeSettings(rest, ctx);
            return;
        }
        if (service.equals("appops")) {
            analyzeAppOps(rest, ctx);
            return;
        }
        if (service.equals("content")) {
            analyzeContent(rest, ctx);
            return;
        }
        if (service.equals("device_config")) {
            String action = rest.isEmpty() ? "" : rest.get(0);
            if (action.equals("get") || action.equals("list") || action.equals("has-key")) {
                ctx.add(Level.SAFE, "读取设备配置", "只读取 device_config 配置项。");
            } else {
                ctx.add(Level.MEDIUM, "修改设备配置（device_config）", "会改变系统内部的实验性或调试配置，可能影响系统功能。");
            }
            return;
        }
        if (service.equals("overlay")) {
            String action = rest.isEmpty() ? "" : rest.get(0);
            if (action.equals("list") || action.equals("dump")) {
                ctx.add(Level.SAFE, "查看 Overlay 列表", "只读取系统 Overlay 信息。");
            } else if (action.equals("enable") || action.equals("disable") || action.equals("set")
                    || action.equals("enable-exclusive") || action.equals("fabricate")) {
                ctx.add(Level.MEDIUM, "启用或禁用系统 Overlay", "会改变系统主题、字体或资源覆盖，可能导致界面显示异常。");
            } else {
                ctx.add(Level.MEDIUM, "未细分的 Overlay 操作", "cmd overlay 可能修改系统资源覆盖状态。");
            }
            return;
        }
        if (service.equals("lock_settings")) {
            String action = rest.isEmpty() ? "" : rest.get(0);
            if (action.equals("verify") || action.equals("get-disabled")) {
                ctx.add(Level.SAFE, "查询锁屏设置", "只查询锁屏相关状态，不修改锁屏凭据。");
            } else {
                ctx.add(Level.HIGH, "修改或清除锁屏凭据", "cmd lock_settings " + action + " 会改变锁屏密码、PIN 或图案，可能导致无法解锁设备。");
            }
            return;
        }
        if (service.equals("user")) {
            String action = rest.isEmpty() ? "" : rest.get(0);
            if (action.equals("list") || action.equals("list-users") || action.equals("get-user-info")) {
                ctx.add(Level.SAFE, "查询系统用户", "只读取多用户信息。");
            } else if (action.equals("add-user") || action.equals("create-user") || action.equals("remove-user")
                    || action.equals("start-user") || action.equals("switch-user") || action.equals("stop-user")
                    || action.equals("set-user-restriction") || action.equals("set-user-icon")) {
                ctx.add(Level.HIGH, "修改系统用户或切换用户", "可能创建、删除或切换系统用户，影响应用数据隔离或当前会话。");
            } else {
                ctx.add(Level.MEDIUM, "未细分的用户管理操作", "cmd user " + action + " 可能影响系统用户状态。");
            }
            return;
        }
        if (service.equals("wifi") || service.equals("netpolicy") || service.equals("connectivity")
                || service.equals("bluetooth_manager") || service.equals("nfc") || service.equals("telecom")
                || service.equals("phone") || service.equals("uimode") || service.equals("notification")
                || service.equals("statusbar") || service.equals("netstats") || service.equals("usb")) {
            ctx.add(Level.LOW, "系统服务命令", "cmd " + service + " 可能改变网络、通知、状态栏或连接状态，请确认子命令和参数。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的系统服务命令", "cmd " + service + " 可能改变系统状态，请确认来源和参数。");
    }

    private static void analyzeWm(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.LOW, "查看屏幕或窗口信息", "wm 可能需要子命令；不带参数通常只显示帮助。");
            return;
        }
        String sub = no.get(0);
        boolean hasValue = no.size() > 1;
        if (sub.equals("size") || sub.equals("density") || sub.equals("scaling") || sub.equals("overscan")) {
            if (hasValue) {
                ctx.add(Level.MEDIUM, "修改显示参数", "wm " + sub + " 带参数时会改变屏幕分辨率、密度或缩放，可能导致显示异常。");
            } else {
                ctx.add(Level.SAFE, "查询显示参数", "只读取屏幕分辨率或密度。");
            }
            return;
        }
        if (sub.equals("dismiss-keyguard")) {
            ctx.add(Level.MEDIUM, "尝试解除锁屏", "wm dismiss-keyguard 会尝试隐藏 Keyguard，可能让当前界面直接暴露。");
            return;
        }
        ctx.add(Level.LOW, "窗口管理命令", "wm " + sub + " 可能改变窗口或显示状态，请确认参数。");
    }

    private static void analyzeIme(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看输入法信息", "只读取输入法状态。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("list") || sub.equals("-s") || sub.equals("get") || sub.equals("toggles") || sub.equals("score")) {
            ctx.add(Level.SAFE, "查询输入法状态", "只读取输入法列表或状态。");
            return;
        }
        if (sub.equals("enable") || sub.equals("disable") || sub.equals("set") || sub.equals("reset")) {
            ctx.add(Level.MEDIUM, "修改输入法设置", "会启用、禁用或切换输入法，可能影响文字输入或无障碍辅助。");
            return;
        }
        ctx.add(Level.MEDIUM, "未细分的输入法命令", "ime " + sub + " 可能修改输入法设置。");
    }

    private static void analyzeSm(List<String> args, Context ctx) {
        List<String> no = nonOptionArgs(args);
        if (no.isEmpty()) {
            ctx.add(Level.SAFE, "查看存储管理帮助", "没有修改存储状态。");
            return;
        }
        String sub = no.get(0);
        if (sub.equals("list-volumes") || sub.equals("get-volume") || sub.equals("get-primary-storage-uuid")) {
            ctx.add(Level.SAFE, "查看存储卷信息", "只读取存储卷信息。");
        } else if (sub.equals("format") || sub.equals("partition")) {
            ctx.add(Level.HIGH, "格式化或分区存储设备", "sm " + sub + " 会格式化存储设备或分区，可能清除全部数据。");
        } else if (sub.equals("mount") || sub.equals("unmount") || sub.equals("set-isolated-storage")
                || sub.equals("set-primary-storage") || sub.equals("set-volume-uuid") || sub.equals("change-encryption-key")) {
            ctx.add(Level.MEDIUM, "修改存储卷状态", "会挂载、卸载或修改存储卷设置，可能影响数据访问。");
        } else {
            ctx.add(Level.MEDIUM, "未细分的存储管理操作", "sm " + sub + " 可能修改存储设备状态。");
        }
    }

    private static void analyzeSetprop(List<String> args, Context ctx) {
        if (args.isEmpty()) {
            ctx.add(Level.LOW, "setprop 缺少参数", "没有指定属性，可能显示用法。");
            return;
        }
        String key = args.get(0).toLowerCase(Locale.ROOT);
        String value = args.size() > 1 ? args.get(1).toLowerCase(Locale.ROOT) : "";
        if (key.startsWith("ctl.") || key.contains("selinux") || key.contains("adb") || key.contains("usb")
                || key.contains("debuggable") || key.contains("security") || key.contains("boot")
                || key.startsWith("ro.") || value.contains("permissive")) {
            ctx.add(Level.HIGH, "修改敏感系统属性", "setprop " + args.get(0) + " 可能改变 USB/ADB 调试、安全策略或启动相关属性。");
        } else {
            ctx.add(Level.MEDIUM, "修改系统属性", "setprop " + args.get(0) + " 会修改系统属性，可能改变应用或系统行为。");
        }
    }

    private static void analyzeIfconfig(String base, List<String> args, Context ctx) {
        if (args.isEmpty()) {
            ctx.add(Level.SAFE, "查看网络接口", "只读取网络接口信息。");
            return;
        }
        boolean changes = false;
        for (String a : args) {
            String s = a.toLowerCase(Locale.ROOT);
            if (s.equals("up") || s.equals("down") || s.equals("mtu") || s.equals("netmask")
                    || s.equals("inet") || s.equals("inet6") || s.equals("add") || s.equals("del")
                    || s.equals("remove") || s.equals("set") || s.equals("channel") || s.equals("txpower")) {
                changes = true;
            }
        }
        if (changes) {
            ctx.add(Level.MEDIUM, "修改网络接口配置", base + " 带参数可能开启/关闭网络接口或修改地址，导致断网。");
        } else {
            ctx.add(Level.LOW, "查看网络接口", "只读取网络接口信息。");
        }
    }

    private static void analyzeIp(List<String> args, Context ctx) {
        if (args.isEmpty()) {
            ctx.add(Level.SAFE, "查看网络配置", "只读取 IP 地址、路由或网卡信息。");
            return;
        }
        boolean changes = false;
        for (String a : args) {
            String s = a.toLowerCase(Locale.ROOT);
            if (s.equals("add") || s.equals("del") || s.equals("delete") || s.equals("set")
                    || s.equals("flush") || s.equals("change") || s.equals("replace")
                    || s.equals("append") || s.equals("prepend") || s.equals("exec")) {
                changes = true;
            }
        }
        if (changes) {
            ctx.add(Level.MEDIUM, "修改网络配置", "ip " + join(args, " ") + " 可能修改 IP 地址、路由或网络接口状态，导致断网。");
        } else {
            ctx.add(Level.SAFE, "查看网络配置", "只读取网络配置，不修改网络。");
        }
    }

    private static void analyzeDate(List<String> args, Context ctx) {
        for (String a : args) {
            if (a.equals("-s") || a.equals("--set") || a.equals("set")) {
                ctx.add(Level.MEDIUM, "修改系统时间", "date 设置时间会影响定时任务、证书校验和日程。");
                return;
            }
        }
        ctx.add(Level.SAFE, "显示日期时间", "只读取系统时间。");
    }

    private static void analyzeRm(String base, List<String> args, Context ctx) {
        if (args.isEmpty()) {
            ctx.add(Level.MEDIUM, "删除命令缺少目标", base + " 未指定路径，可能只显示用法，也可能删除意外文件。");
            return;
        }
        boolean recursive = false;
        boolean force = false;
        List<String> targets = new ArrayList<>();
        for (String a : args) {
            if (a.startsWith("--")) {
                if (a.equals("--recursive")) {
                    recursive = true;
                }
                if (a.equals("--force")) {
                    force = true;
                }
            } else if (a.startsWith("-")) {
                for (int i = 1; i < a.length(); i++) {
                    char f = a.charAt(i);
                    if (f == 'r' || f == 'R') {
                        recursive = true;
                    }
                    if (f == 'f') {
                        force = true;
                    }
                }
            } else {
                targets.add(a);
            }
        }
        boolean anyProtected = false;
        boolean anyStorage = false;
        boolean anyWildcard = false;
        boolean anyUnresolvable = false;
        for (String t : targets) {
            if (isProtectedPath(t)) {
                anyProtected = true;
            }
            if (isStoragePath(t)) {
                anyStorage = true;
            }
            if (t.contains("*") || t.contains("?")) {
                anyWildcard = true;
            }
            if (isUnresolvablePath(t)) {
                anyUnresolvable = true;
            }
        }
        if (anyProtected) {
            ctx.add(Level.HIGH, "删除受保护路径", base + " 正在删除 " + join(targets, " ") + "，可能破坏系统文件或清空用户数据。");
            return;
        }
        if (anyUnresolvable) {
            ctx.add(Level.HIGH, "删除含变量或通配的路径", base + " 目标 " + join(targets, " ") + " 包含未展开的变量、花括号或通配符，无法静态确认是否指向系统或受保护目录，删除后果不可预估。");
            return;
        }
        if (recursive || anyWildcard) {
            ctx.add(Level.HIGH, "递归或通配删除文件", base + (recursive ? " -r/-rf " : " ") + join(targets, " ") + " 会批量删除文件，可能造成不可恢复的数据丢失。");
            return;
        }
        if (anyStorage) {
            ctx.add(Level.MEDIUM, "删除共享存储文件", "会删除共享存储中的文件；删除后可能无法恢复。");
            return;
        }
        if (force) {
            ctx.add(Level.HIGH, "强制删除文件", "强制删除不会提示，目标文件会直接消失。");
        } else {
            ctx.add(Level.MEDIUM, "删除文件", "会删除指定文件，删除后通常无法恢复。");
        }
    }

    private static void analyzeFileCopy(String base, List<String> args, Context ctx) {
        List<String> paths = new ArrayList<>();
        for (String a : args) {
            if (!a.startsWith("-")) {
                paths.add(a);
            }
        }
        if (paths.isEmpty()) {
            ctx.add(Level.MEDIUM, "文件操作缺少路径", base + " 未提供路径，可能只显示用法。");
            return;
        }
        boolean touchesProtected = false;
        for (String p : paths) {
            if (isProtectedPath(p)) {
                touchesProtected = true;
            }
        }
        if (touchesProtected) {
            ctx.add(Level.HIGH, "移动或写入受保护路径", base + " 的目标包含系统或受保护目录，可能覆盖系统文件。");
        } else if (base.equals("ln") || base.equals("link")) {
            ctx.add(Level.MEDIUM, "创建文件链接", "会创建指向其他文件的链接；若指向系统或敏感文件请特别确认。");
        } else {
            ctx.add(Level.MEDIUM, "复制或移动文件", "会写入、覆盖或移动文件，请确认源路径和目标路径。");
        }
    }

    private static void analyzeFileCreate(String base, List<String> args, Context ctx) {
        List<String> paths = new ArrayList<>();
        for (String a : args) {
            if (!a.startsWith("-")) {
                paths.add(a);
            }
        }
        if (paths.isEmpty()) {
            ctx.add(Level.SAFE, "创建操作缺少路径", base + " 没有提供路径，可能只显示用法。");
            return;
        }
        for (String p : paths) {
            if (isProtectedPath(p)) {
                ctx.add(Level.HIGH, "在受保护路径创建文件或目录", base + " " + p + " 可能在系统目录写入内容，导致系统异常。");
                return;
            }
        }
        if (base.equals("mknod")) {
            ctx.add(Level.HIGH, "创建特殊设备节点", "mknod 可以创建设备节点，可能被用于绕过系统访问控制。");
            return;
        }
        ctx.add(Level.LOW, "创建文件或目录", "会在目标位置新建文件或目录，一般不破坏已有数据。");
    }

    private static void analyzePermissionChange(String base, List<String> args, Context ctx) {
        List<String> rest = new ArrayList<>();
        boolean recursive = false;
        for (String a : args) {
            if (a.startsWith("--")) {
                if (a.equals("--recursive")) {
                    recursive = true;
                }
            } else if (a.startsWith("-")) {
                if (a.contains("R")) {
                    recursive = true;
                }
            } else {
                rest.add(a);
            }
        }
        if (rest.size() < 2) {
            ctx.add(Level.MEDIUM, "修改权限参数不完整", base + " 缺少文件或权限参数。");
            return;
        }
        String mode = rest.get(0);
        List<String> paths = rest.subList(1, rest.size());
        boolean hasProtected = false;
        for (String p : paths) {
            if (isProtectedPath(p)) {
                hasProtected = true;
            }
        }
        if (base.equals("chcon")) {
            ctx.add(Level.MEDIUM, "修改 SELinux 安全上下文", "chcon 会改变文件的安全标签，可能影响系统访问控制。");
            return;
        }
        if (hasProtected) {
            ctx.add(Level.HIGH, "修改受保护路径的权限", base + " 正在改动系统目录或受保护路径的权限/属主，可能破坏系统安全。");
        } else if (mode.equals("777") || mode.equals("666") || mode.contains("a+rw") || mode.contains("o+w")) {
            ctx.add(Level.HIGH, "设置过宽的文件权限", base + " " + mode + " 会让任意应用或用户可读写目标文件，存在安全风险。");
        } else if (recursive) {
            ctx.add(Level.MEDIUM, "递归修改权限或属主", "会批量改变目录及子文件的权限，可能让应用无法访问或改动敏感文件。");
        } else {
            ctx.add(Level.MEDIUM, "修改文件权限或属主", "会改变文件访问权限，请确认目标路径。");
        }
    }

    private static void analyzeKill(String base, List<String> args, Context ctx) {
        String joined = join(args, " ").toLowerCase(Locale.ROOT);
        if (joined.contains("system_server") || joined.contains("zygote") || joined.contains("surfaceflinger")
                || joined.contains("servicemanager") || joined.contains("keystore")) {
            ctx.add(Level.HIGH, "终止关键系统进程", base + " 目标包含系统核心进程，可能导致手机卡死、重启或无法解锁。");
        } else if (args.contains("-9") || args.contains("-KILL") || joined.contains("-signal 9")) {
            ctx.add(Level.MEDIUM, "强制结束进程", "会立即终止指定进程，应用可能来不及保存数据。");
        } else {
            ctx.add(Level.MEDIUM, "结束进程", "会终止一个或多个进程，可能让应用退出或丢失未保存的数据。");
        }
    }

    private static void analyzeSed(List<String> args, Context ctx) {
        boolean inPlace = false;
        for (String a : args) {
            if (a.equals("-i") || a.startsWith("-i") || a.equals("--in-place") || a.startsWith("--in-place=")) {
                inPlace = true;
            }
        }
        if (inPlace) {
            for (String a : args) {
                if (!a.startsWith("-") && isProtectedPath(a)) {
                    ctx.add(Level.HIGH, "原地修改受保护文件", "sed -i 会直接改写 " + a + "，可能破坏系统文件。");
                    return;
                }
            }
            ctx.add(Level.MEDIUM, "原地修改文件", "sed -i 会直接覆盖原文件，修改后无法自动恢复。");
        } else {
            ctx.add(Level.SAFE, "文本处理", "sed 未使用 -i，只把处理结果输出到屏幕或管道，不直接改文件。");
        }
    }

    private static void analyzeAwk(List<String> args, Context ctx) {
        String all = join(args, " ").toLowerCase(Locale.ROOT);
        if (all.contains("system(") || all.contains("system (") || all.contains("| \"sh") || all.contains("|sh")
                || all.contains("|&") || all.contains("print |")) {
            ctx.add(Level.HIGH, "awk 可执行外部命令", "awk 脚本包含 system 或管道执行，可能调用 shell 运行任意命令；需要人工确认后再执行。");
        } else {
            ctx.add(Level.SAFE, "文本处理", "awk 通常只处理文本；未发现调用系统命令的写法。");
        }
    }

    private static void analyzeFind(List<String> args, int depth, Context ctx) {
        boolean deleting = args.contains("-delete");
        int execIdx = -1;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i);
            if (a.equals("-exec") || a.equals("-execdir") || a.equals("-ok") || a.equals("-okdir")) {
                execIdx = i;
                break;
            }
        }
        if (deleting) {
            ctx.add(Level.HIGH, "批量删除匹配文件", "find -delete 会删除所有匹配到的文件或目录，可能造成大量数据丢失。");
        }
        if (execIdx >= 0 && execIdx + 1 < args.size()) {
            List<String> sub = new ArrayList<>();
            for (int i = execIdx + 1; i < args.size(); i++) {
                String a = args.get(i);
                if (a.equals(";") || a.equals("+") || a.equals("\\;")) {
                    break;
                }
                sub.add(a);
            }
            if (!sub.isEmpty()) {
                ctx.add(Level.MEDIUM, "find 对每个匹配文件执行命令", "find -exec 会对匹配到的每个文件执行后续命令，请确认命令与路径。");
                analyzeTokens(sub, Collections.<String>emptyList(), Collections.<String>emptyList(),
                        false, depth + 1, ctx);
                return;
            }
        }
        if (!deleting && execIdx < 0) {
            ctx.add(Level.SAFE, "查找文件", "find 只列出匹配的文件路径，不修改文件。");
        }
    }

    private static void analyzeXargs(List<String> args, boolean pipedFromPrev, int depth, Context ctx) {
        List<String> rest = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i);
            if (a.startsWith("-")) {
                if (a.equals("-I") || a.equals("-n") || a.equals("-P") || a.equals("-L") || a.equals("-d") || a.equals("-s")) {
                    i++; // 跳过参数值
                }
            } else {
                rest.add(a);
            }
        }
        if (rest.isEmpty()) {
            ctx.add(Level.LOW, "xargs 批量处理", "xargs 未指定命令时默认调用 echo，只输出输入内容。");
            return;
        }
        ctx.add(Level.LOW, "xargs 批量执行", "会把输入拆成参数批量交给“" + rest.get(0) + "”，请确认输入来源和命令。");
        analyzeTokens(rest, Collections.<String>emptyList(), Collections.<String>emptyList(),
                false, depth + 1, ctx);
    }

    private static void analyzeTee(List<String> args, Context ctx) {
        List<String> paths = new ArrayList<>();
        boolean append = false;
        for (String a : args) {
            if (a.startsWith("-")) {
                if (a.contains("a")) {
                    append = true;
                }
            } else {
                paths.add(a);
            }
        }
        if (paths.isEmpty()) {
            ctx.add(Level.SAFE, "tee 只复制输出", "没有指定文件，只把内容复制到标准输出。");
            return;
        }
        for (String p : paths) {
            if (isProtectedPath(p)) {
                ctx.add(Level.HIGH, "写入受保护路径", "tee 会写入 " + p + "，可能改动系统文件。");
                return;
            }
        }
        ctx.add(Level.MEDIUM, "写入文件", "tee 会把输入内容" + (append ? "追加" : "覆盖") + "写入 " + join(paths, " ") + "，请确认文件路径。");
    }

    private static void analyzeBase64(List<String> args, boolean pipedFromPrev, Context ctx) {
        boolean decode = false;
        for (String a : args) {
            if (a.equals("-d") || a.equals("-D") || a.equals("--decode")) {
                decode = true;
            }
        }
        if (decode) {
            ctx.add(Level.SAFE, "解码 Base64 数据", "只把编码文本还原为原始数据；若结果随后通过管道交给 shell，会在下一段被标为高风险。");
        } else {
            ctx.add(Level.SAFE, "Base64 编码", "只把输入转换为 Base64 文本输出。");
        }
    }

    private static void analyzeDownloader(String base, List<String> args, Context ctx) {
        boolean upload = false;
        List<String> outputFiles = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i);
            String low = a.toLowerCase(Locale.ROOT);

            // 上传长选项（含 --data=...、--form=... 等粘连值形式）
            if (low.startsWith("--data") || low.startsWith("--form")
                    || low.startsWith("--upload-file") || low.startsWith("--post-data")
                    || low.startsWith("--post-file")) {
                upload = true;
            }

            // 上传短选项：独立形式、粘连值形式，或组合短选项簇（如 -vF、-vd、-vT）中的 d/F/T
            if (a.startsWith("-") && !a.startsWith("--")) {
                String cluster = a.substring(1);
                for (int k = 0; k < cluster.length(); k++) {
                    char c = cluster.charAt(k);
                    if (c == 'd' || c == 'F' || c == 'T') {
                        upload = true;
                        break;
                    }
                }
                if (a.length() > 2
                        && (a.charAt(1) == 'd' || a.charAt(1) == 'F' || a.charAt(1) == 'T')
                        && (a.charAt(2) == '@' || a.charAt(2) == '=')) {
                    upload = true;
                }
            }

            // 下载输出目标：curl -o/--output，wget -O/--output-document；裸 -O 不指定本地路径，无法静态判定。
            if (a.equals("-o") || a.equals("-O") || low.equals("--output") || low.equals("--output-document")) {
                if (i + 1 < args.size()) {
                    outputFiles.add(args.get(i + 1));
                    i++;
                }
            } else if (low.startsWith("--output=") || low.startsWith("--output-document=")) {
                int eq = a.indexOf('=');
                if (eq >= 0 && eq + 1 < a.length()) {
                    outputFiles.add(a.substring(eq + 1));
                }
            }
        }

        boolean writesProtected = false;
        for (String f : outputFiles) {
            if (isProtectedPath(f)) {
                writesProtected = true;
                break;
            }
        }

        if (upload) {
            ctx.add(Level.HIGH, "向网络上传数据", base + " 的参数包含上传选项，可能把本机文件或数据发送到外部服务器。");
        } else if (writesProtected) {
            ctx.add(Level.HIGH, "下载内容写入受保护路径", base + " 会把下载内容写入 " + join(outputFiles, " ") + "，目标位于系统或受保护目录，可能覆盖系统文件。");
        } else {
            ctx.add(Level.MEDIUM, "访问网络或下载内容", base + " 会连接外部地址并下载数据；请确认 URL 可信，下载的文件可能被后续执行。");
        }
    }

    private static String join(List<String> list, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(sep);
            }
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static List<String> stripOptions(List<String> args) {
        List<String> out = new ArrayList<>();
        for (String a : args) {
            if (a.startsWith("-")) {
                continue;
            }
            if (isAssignment(a)) {
                continue;
            }
            out.add(a);
        }
        return out;
    }
}
