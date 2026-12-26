package com.doubao.adbgatekeeper;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 应用日志的纯 Java 核心：线程安全的滚动容量缓冲、条目格式化、消息截断与导出文本生成。
 *
 * <p>本类不依赖 Android 框架，可在纯 JVM 单元测试中直接实例化验证；
 * Android 侧的持久化由 {@link AppLog} 负责。</p>
 */
public final class AppLogStore {

    /** 默认保留的最近日志条数。 */
    public static final int DEFAULT_CAPACITY = 500;
    /** 普通单条消息允许的最大字符数，超出后截断并追加省略号。 */
    public static final int MAX_MESSAGE_LENGTH = 500;
    /** 异常堆栈类消息允许的最大字符数（保留完整换行，仅在超长时截断）。 */
    public static final int STACK_MESSAGE_LENGTH = 4000;

    /** 命令/参数中需要打码的敏感 ASCII 关键字（不区分大小写）。 */
    private static final String[] SENSITIVE_KEYWORDS = {
            "password", "passwd", "pwd", "token", "secret", "keystore", "storepass",
            "keyalias", "keypass", "certificate", "signature", "signing"
    };

    /**
     * 对命令/消息做敏感信息脱敏：命中敏感关键字的键值对，其值替换为 ***。
     * 绝不记录 keystore、签名、证书等材料内容。
     *
     * <p>覆盖形式：{@code --password=xxx}、{@code --token abc}、{@code password abc}、
     * {@code --secret "abc def"}、{@code 密码：xxx}、{@code 口令 xxx}、{@code 密钥 xxx}。</p>
     */
    public static String redact(String input) {
        if (input == null) {
            return "";
        }
        String s = input;
        // 形式 A：key=value、key: value（ASCII 键名）。
        java.util.regex.Pattern kv = java.util.regex.Pattern.compile(
                "(?i)\\b([A-Za-z_][A-Za-z0-9_-]*)(\\s*[=:]\\s*)(\"[^\"]*\"|[^\\s,;]+)");
        s = maskGroupValue(kv, s, true);
        // 形式 B：选项/关键字后跟空格与值，如 --token abc、password abc。
        java.util.regex.Pattern spaced = java.util.regex.Pattern.compile(
                "(?i)(--?[A-Za-z_][A-Za-z0-9_-]*|password|passwd|pwd|token|secret|storepass|"
                        + "keyalias|keypass|certificate|signature|signing)(\\s+)(\"[^\"]*\"|[^\\s,;]+)");
        s = maskGroupValue(spaced, s, true);
        // 形式 C：中文关键字后跟分隔符或空格与值，如 密码：xxx、口令 xxx（含全角冒号）。
        java.util.regex.Pattern zh = java.util.regex.Pattern.compile(
                "(密码|口令|密钥)(\\s*[=:：]\\s*|\\s+)(\"[^\"]*\"|[^\\s,;]+)");
        s = maskGroupValue(zh, s, false);
        return s;
    }

    private static String maskGroupValue(java.util.regex.Pattern pattern, String text,
                                         boolean asciiKey) {
        java.util.regex.Matcher m = pattern.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String name = m.group(1).toLowerCase(java.util.Locale.ROOT);
            boolean sensitive = false;
            if (asciiKey) {
                for (String kw : SENSITIVE_KEYWORDS) {
                    if (name.contains(kw)) {
                        sensitive = true;
                        break;
                    }
                }
            } else {
                sensitive = true;
            }
            if (sensitive) {
                String replacement = m.group(1) + m.group(2) + "***";
                m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(replacement));
            } else {
                m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(m.group(0)));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public enum Level {
        INFO("INFO"), WARN("WARN"), ERROR("ERROR");

        private final String label;

        Level(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public enum Category {
        PORT_PROXY("端口/代理服务"),
        SHIZUKU("Shizuku"),
        COMMAND("命令处理"),
        EXCEPTION("异常");

        private final String label;

        Category(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** 一条不可变日志记录。 */
    public static final class Entry {
        public final long time;
        public final Level level;
        public final Category category;
        public final String message;

        Entry(long time, Level level, Category category, String message) {
            this.time = time;
            this.level = level;
            this.category = category;
            this.message = message;
        }
    }

    private final int capacity;
    private final Deque<Entry> entries = new ArrayDeque<>();
    private final Object lock = new Object();

    public AppLogStore() {
        this(DEFAULT_CAPACITY);
    }

    public AppLogStore(int capacity) {
        this.capacity = capacity > 0 ? capacity : DEFAULT_CAPACITY;
    }

    /** 新增一条日志；超出容量时淘汰最旧的记录。 */
    public Entry add(Level level, Category category, String message) {
        if (level == null) {
            level = Level.INFO;
        }
        if (category == null) {
            category = Category.EXCEPTION;
        }
        Entry entry = new Entry(System.currentTimeMillis(), level, category,
                truncate(message, MAX_MESSAGE_LENGTH));
        synchronized (lock) {
            entries.addLast(entry);
            while (entries.size() > capacity) {
                entries.removeFirst();
            }
        }
        return entry;
    }

    /** 新增一条堆栈类日志：不按普通 500 字符截断，仅在超过堆栈上限时截断并保留换行。 */
    public Entry addStack(Level level, Category category, String message) {
        if (level == null) {
            level = Level.INFO;
        }
        if (category == null) {
            category = Category.EXCEPTION;
        }
        Entry entry = new Entry(System.currentTimeMillis(), level, category,
                truncateStack(message, STACK_MESSAGE_LENGTH));
        synchronized (lock) {
            entries.addLast(entry);
            while (entries.size() > capacity) {
                entries.removeFirst();
            }
        }
        return entry;
    }

    /** 从持久化数据恢复一条历史记录，保留原始时间戳。 */
    public Entry restore(long time, Level level, Category category, String message) {
        if (level == null) {
            level = Level.INFO;
        }
        if (category == null) {
            category = Category.EXCEPTION;
        }
        Entry entry = new Entry(time, level, category, truncateStack(message, STACK_MESSAGE_LENGTH));
        synchronized (lock) {
            entries.addLast(entry);
            while (entries.size() > capacity) {
                entries.removeFirst();
            }
        }
        return entry;
    }

    /** 返回当前日志的快照（最新在末尾）。 */
    public List<Entry> snapshot() {
        synchronized (lock) {
            return new ArrayList<>(entries);
        }
    }

    public void clear() {
        synchronized (lock) {
            entries.clear();
        }
    }

    public int size() {
        synchronized (lock) {
            return entries.size();
        }
    }

    public int capacity() {
        return capacity;
    }

    /** 先脱敏再截断，供命令类日志使用。 */
    public static String sanitize(String input, int max) {
        return truncate(redact(input), max);
    }

    /** 堆栈专用截断：保留换行与缩进，仅在超长时按字符数截断。 */
    private static String truncateStack(String s, int max) {
        if (s == null) {
            return "";
        }
        if (max <= 0 || s.length() <= max) {
            return s;
        }
        return s.substring(0, max);
    }

    /** 截断长文本；null 视为空串。 */
    public static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        String oneLine = s.replace('\n', ' ').replace('\r', ' ').trim();
        if (max <= 0 || oneLine.length() <= max) {
            return oneLine;
        }
        return oneLine.substring(0, max) + "…";
    }

    /** 把 epoch 毫秒格式化为 yyyy-MM-dd HH:mm:ss.SSS。 */
    public static String formatTime(long epochMillis) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.getDefault());
        return sdf.format(new Date(epochMillis));
    }

    /** 单条日志的可读单行格式：[时间] 级别 类别 · 内容。 */
    public String formatEntry(Entry e) {
        if (e == null) {
            return "";
        }
        return "[" + formatTime(e.time) + "] "
                + e.level.label + " "
                + e.category.label + " · "
                + e.message;
    }

    /**
     * 生成完整导出文本：头部一次信息（应用版本、导出时间）+ 全部日志条目。
     *
     * @param appVersion 应用 versionName
     * @param exportedAt 导出时间的可读字符串
     * @param entries    待导出的日志快照
     */
    public String buildExportText(String appVersion, String exportedAt, List<Entry> entries) {
        Map<String, String> metadata = new java.util.LinkedHashMap<>();
        metadata.put("应用版本", appVersion == null ? "未知" : appVersion);
        return buildExportText(metadata, exportedAt, entries);
    }

    /**
     * 生成完整导出文本：自定义元信息头部 + 全部日志条目。纯 JVM 可测重载。
     *
     * @param metadata   头部元信息（键值按迭代顺序输出）
     * @param exportedAt 导出时间的可读字符串
     * @param entries    待导出的日志快照
     */
    public String buildExportText(Map<String, String> metadata, String exportedAt,
                                  List<Entry> entries) {
        StringBuilder sb = new StringBuilder();
        sb.append("ADB 命令监控 · 应用日志导出\n");
        if (metadata != null) {
            for (Map.Entry<String, String> item : metadata.entrySet()) {
                sb.append(item.getKey()).append("：")
                        .append(item.getValue() == null ? "未知" : item.getValue()).append('\n');
            }
        }
        sb.append("导出时间：").append(exportedAt == null ? "未知" : exportedAt).append('\n');
        sb.append("日志条数：").append(entries == null ? 0 : entries.size()).append('\n');
        sb.append("========================================\n");
        if (entries == null || entries.isEmpty()) {
            sb.append("（暂无日志）\n");
            return sb.toString();
        }
        for (Entry e : entries) {
            sb.append(formatEntry(e)).append('\n');
        }
        return sb.toString();
    }
}
