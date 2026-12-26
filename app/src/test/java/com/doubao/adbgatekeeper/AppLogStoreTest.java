package com.doubao.adbgatekeeper;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

public class AppLogStoreTest {

    @Test
    public void truncateHandlesNullShortAndLong() {
        assertEquals("", AppLogStore.truncate(null, 10));
        assertEquals("abc", AppLogStore.truncate("abc", 10));
        String longText = "0123456789".repeat(20);
        String out = AppLogStore.truncate(longText, 12);
        assertEquals(13, out.length()); // 12 字符 + 省略号
        assertTrue(out.endsWith("…"));
        // 换行与回车被折叠为空格
        assertEquals("a b c", AppLogStore.truncate("a\nb\rc", 20));
    }

    @Test
    public void capacityEvictsOldestEntries() {
        AppLogStore store = new AppLogStore(3);
        store.add(AppLogStore.Level.INFO, AppLogStore.Category.COMMAND, "first");
        store.add(AppLogStore.Level.WARN, AppLogStore.Category.COMMAND, "second");
        store.add(AppLogStore.Level.ERROR, AppLogStore.Category.SHIZUKU, "third");
        store.add(AppLogStore.Level.INFO, AppLogStore.Category.PORT_PROXY, "fourth");
        store.add(AppLogStore.Level.INFO, AppLogStore.Category.PORT_PROXY, "fifth");

        List<AppLogStore.Entry> snapshot = store.snapshot();
        assertEquals(3, snapshot.size());
        assertEquals("third", snapshot.get(0).message);
        assertEquals("fourth", snapshot.get(1).message);
        assertEquals("fifth", snapshot.get(2).message);
    }

    @Test
    public void formatEntryContainsLevelCategoryAndMessage() {
        AppLogStore store = new AppLogStore();
        AppLogStore.Entry e = store.add(AppLogStore.Level.WARN,
                AppLogStore.Category.PORT_PROXY, "监听 0.0.0.0:15555");
        String text = store.formatEntry(e);
        assertTrue(text.contains("WARN"));
        assertTrue(text.contains("端口/代理服务"));
        assertTrue(text.contains("监听 0.0.0.0:15555"));
        assertTrue(text.contains("["));
        assertTrue(text.contains("]"));
    }

    @Test
    public void exportTextIncludesHeaderAndEntries() {
        AppLogStore store = new AppLogStore();
        store.add(AppLogStore.Level.INFO, AppLogStore.Category.COMMAND, "命令 A");
        store.add(AppLogStore.Level.ERROR, AppLogStore.Category.EXCEPTION, "命令 B");
        String export = store.buildExportText("1.4.0", "2026-12-26 10:00:00", store.snapshot());
        assertTrue(export.contains("应用版本：1.4.0"));
        assertTrue(export.contains("导出时间：2026-12-26 10:00:00"));
        assertTrue(export.contains("命令 A"));
        assertTrue(export.contains("命令 B"));
        assertTrue(export.contains("日志条数：2"));
    }

    @Test
    public void exportTextHandlesEmptyLog() {
        AppLogStore store = new AppLogStore();
        String export = store.buildExportText("1.4.0", "now", store.snapshot());
        assertTrue(export.contains("暂无日志"));
        assertFalse(export.contains("命令 A"));
    }

    @Test
    public void restoreKeepsOriginalTimestamp() {
        AppLogStore store = new AppLogStore(5);
        long past = 1_700_000_000_000L;
        store.restore(past, AppLogStore.Level.INFO, AppLogStore.Category.SHIZUKU, "历史");
        assertEquals(past, store.snapshot().get(0).time);
    }

    @Test
    public void nullLevelAndCategoryAreNormalized() {
        AppLogStore store = new AppLogStore();
        AppLogStore.Entry e = store.add(null, null, "x");
        assertEquals(AppLogStore.Level.INFO, e.level);
        assertEquals(AppLogStore.Category.EXCEPTION, e.category);
    }

    @Test
    public void redactMasksSensitiveValues() {
        String cmd = "apksigner sign --ks=release.jks --storePassword=secret123 --keyPassword=tokenABC --token=mytoken123";
        String redacted = AppLogStore.redact(cmd);
        assertFalse(redacted.contains("secret123"));
        assertFalse(redacted.contains("tokenABC"));
        assertFalse(redacted.contains("mytoken123"));
        assertTrue(redacted.contains("***"));
    }

    @Test
    public void redactKeepsOrdinaryValues() {
        String cmd = "pm list packages -3 && echo hello";
        assertEquals(cmd, AppLogStore.redact(cmd));
    }

    @Test
    public void sanitizeRedactsThenTruncates() {
        String cmd = "password=verysecret" + "x".repeat(1000);
        String out = AppLogStore.sanitize(cmd, 60);
        assertTrue(out.length() <= 61);
        assertFalse(out.contains("verysecret"));
    }

    @Test
    public void concurrentWritesStayWithinCapacity() throws InterruptedException {
        final AppLogStore store = new AppLogStore(50);
        int threads = 8;
        int perThread = 200;
        Thread[] runners = new Thread[threads];
        for (int t = 0; t < threads; t++) {
            runners[t] = new Thread(new Runnable() {
                @Override
                public void run() {
                    for (int i = 0; i < perThread; i++) {
                        store.add(AppLogStore.Level.INFO, AppLogStore.Category.COMMAND, "item " + i);
                    }
                }
            });
            runners[t].start();
        }
        for (Thread r : runners) {
            r.join();
        }
        assertTrue(store.size() <= 50);
        assertEquals(50, store.size());
    }

    @Test
    public void redactMasksSpaceSeparatedSensitiveValues() {
        String cmd = "su -c appops; --token abc123 --password secretxyz token tokval password pwdval";
        String out = AppLogStore.redact(cmd);
        assertFalse(out.contains("abc123"));
        assertFalse(out.contains("secretxyz"));
        assertFalse(out.contains("tokval"));
        assertFalse(out.contains("pwdval"));
        assertTrue(out.contains("***"));
    }

    @Test
    public void redactMasksQuotedSensitiveValue() {
        String cmd = "run --secret \"abc def ghi\"";
        String out = AppLogStore.redact(cmd);
        assertFalse(out.contains("abc def ghi"));
        assertTrue(out.contains("***"));
    }

    @Test
    public void redactMasksChineseSensitiveValues() {
        String cmd = "配置 密码：mima123 口令 kouling789 密钥 miyao000";
        String out = AppLogStore.redact(cmd);
        assertFalse(out.contains("mima123"));
        assertFalse(out.contains("kouling789"));
        assertFalse(out.contains("miyao000"));
        assertTrue(out.contains("***"));
    }

    @Test
    public void ordinaryCommandsAreNotRedacted() {
        assertEquals("adb shell pwd", AppLogStore.redact("adb shell pwd"));
        assertEquals("pm list packages -3", AppLogStore.redact("pm list packages -3"));
        assertEquals("echo hello", AppLogStore.redact("echo hello"));
    }

    @Test
    public void exportTextIncludesCustomMetadataHeader() {
        AppLogStore store = new AppLogStore();
        store.add(AppLogStore.Level.INFO, AppLogStore.Category.COMMAND, "命令 A");
        Map<String, String> metadata = new LinkedHashMap<>();
        metadata.put("机型", "TestDevice");
        metadata.put("ABI", "arm64-v8a");
        metadata.put("Shizuku", "已连接并授权");
        metadata.put("代理端口", "运行中 127.0.0.1:15555（仅本机）");
        String export = store.buildExportText(metadata, "now", store.snapshot());
        assertTrue(export.contains("机型：TestDevice"));
        assertTrue(export.contains("ABI：arm64-v8a"));
        assertTrue(export.contains("Shizuku：已连接并授权"));
        assertTrue(export.contains("代理端口：运行中 127.0.0.1:15555（仅本机）"));
        assertTrue(export.contains("命令 A"));
    }

    @Test
    public void stackEntryPreservesNewlinesAndIsHighLimited() {
        AppLogStore store = new AppLogStore();
        String stack = "java.lang.IllegalStateException: boom\n"
                + "\tat com.doubao.gatekeeper.MainActivity.onClick(MainActivity.java:1)\n"
                + "\tat android.app.Activity.dispatch(Activity.java:2)";
        AppLogStore.Entry e = store.addStack(AppLogStore.Level.ERROR,
                AppLogStore.Category.EXCEPTION, stack);
        assertEquals(stack, e.message);
        assertTrue(e.message.contains("\n\tat "));
        // 超长堆栈仍被截断，但保留在堆栈上限内
        String huge = "line\n".repeat(2000);
        AppLogStore.Entry longEntry = store.addStack(AppLogStore.Level.ERROR,
                AppLogStore.Category.EXCEPTION, huge);
        assertTrue(longEntry.message.length() <= AppLogStore.STACK_MESSAGE_LENGTH);
    }

    @Test
    public void restoreKeepsStackNewlines() {
        AppLogStore store = new AppLogStore(5);
        String stack = "java.lang.Exception: x\n\tat com.example.App.call(App.java:9)";
        store.restore(1_700_000_000_000L, AppLogStore.Level.ERROR,
                AppLogStore.Category.EXCEPTION, stack);
        AppLogStore.Entry restored = store.snapshot().get(0);
        assertTrue(restored.message.contains("\n\tat "));
        assertEquals(stack, restored.message);
    }
}
