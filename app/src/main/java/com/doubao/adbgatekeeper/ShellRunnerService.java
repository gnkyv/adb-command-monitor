package com.doubao.adbgatekeeper;

import android.content.Context;
import android.os.Build;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * 运行在 Shizuku 用户服务进程中的 Shell 执行器。
 *
 * 该进程由 Shizuku 以 shell（uid 2000）或 root（uid 0）身份启动，
 * 因此这里执行的命令才真正拥有 ADB shell 权限。
 */
public class ShellRunnerService extends IShellRunner.Stub {

    private static final int TIMEOUT_MS = 30_000;
    private static final int MAX_OUTPUT_BYTES = 100 * 1024;
    private static final int MAX_STDERR_BYTES = 64 * 1024;

    public ShellRunnerService() {
        // Shizuku 旧版本使用无参构造
    }

    public ShellRunnerService(Context context) {
        // Shizuku API 13 优先使用带 Context 的构造；这里不需要操作 Context
    }

    @Override
    public void destroy() {
        System.exit(0);
    }

    @Override
    public String run(String command) {
        if (command == null || command.trim().isEmpty()) {
            return "没有可执行的命令。";
        }

        final Process process;
        try {
            process = new ProcessBuilder("/system/bin/sh", "-c", command)
                    .redirectErrorStream(true)
                    .start();
        } catch (Exception e) {
            return "无法启动命令：" + e.getClass().getSimpleName() + "：" + e.getMessage();
        }

        final ByteArrayOutputStream captured = new ByteArrayOutputStream();
        final boolean[] truncated = {false};
        final int[] exitCode = {Integer.MIN_VALUE};

        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                byte[] buf = new byte[4096];
                int total = 0;
                try (InputStream in = process.getInputStream()) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        if (total < MAX_OUTPUT_BYTES) {
                            int keep = Math.min(n, MAX_OUTPUT_BYTES - total);
                            captured.write(buf, 0, keep);
                            if (keep < n) {
                                truncated[0] = true;
                            }
                        } else {
                            truncated[0] = true;
                        }
                        total += n;
                    }
                } catch (Exception ignored) {
                    // 超时终止后读取流会抛异常，忽略
                }
            }
        }, "gate-shell-reader");

        Thread waiter = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    exitCode[0] = process.waitFor();
                } catch (InterruptedException ignored) {
                    exitCode[0] = Integer.MIN_VALUE;
                }
            }
        }, "gate-shell-waiter");

        long start = System.currentTimeMillis();
        reader.start();
        waiter.start();

        boolean timedOut = false;
        try {
            waiter.join(TIMEOUT_MS);
            if (waiter.isAlive()) {
                timedOut = true;
                process.destroy();
                waiter.join(1500);
            }
            reader.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroy();
            timedOut = true;
        }
        long elapsed = System.currentTimeMillis() - start;

        String output = new String(captured.toByteArray(), StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder();
        if (timedOut) {
            sb.append("执行超时（30 秒），已尝试终止命令；它启动的子进程可能仍在运行。\n");
        } else {
            sb.append("退出码：").append(exitCode[0]).append("\n");
        }
        sb.append("耗时：").append(elapsed).append(" ms\n");
        sb.append("输出：\n");
        if (output.isEmpty()) {
            sb.append("（无输出）");
        } else {
            sb.append(output);
        }
        if (truncated[0]) {
            sb.append("\n（输出超过 100 KB，已截断）");
        }
        return sb.toString();
    }

    /**
     * 供代理端口使用：分离标准输出与标准错误，保留真实退出码。
     * 返回格式：第一行退出码，第二行标准输出 Base64，第三行标准错误 Base64。
     */
    @Override
    public String runV2(String command) {
        if (command == null || command.trim().isEmpty()) {
            return encodeResult(126, new byte[0],
                    "没有可执行的命令。\n".getBytes(StandardCharsets.UTF_8));
        }

        final Process process;
        try {
            process = new ProcessBuilder("/system/bin/sh", "-c", command)
                    .redirectErrorStream(false)
                    .start();
        } catch (Exception e) {
            String message = "无法启动命令：" + e.getClass().getSimpleName() + "：" + e.getMessage() + "\n";
            return encodeResult(126, new byte[0], message.getBytes(StandardCharsets.UTF_8));
        }

        StreamCollector stdout = new StreamCollector(process.getInputStream(), MAX_OUTPUT_BYTES,
                "gate-shell-v2-out");
        StreamCollector stderr = new StreamCollector(process.getErrorStream(), MAX_STDERR_BYTES,
                "gate-shell-v2-err");
        final int[] exitCode = {Integer.MIN_VALUE};
        Thread waiter = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    exitCode[0] = process.waitFor();
                } catch (InterruptedException ignored) {
                    exitCode[0] = Integer.MIN_VALUE;
                }
            }
        }, "gate-shell-v2-waiter");

        stdout.start();
        stderr.start();
        waiter.start();

        boolean timedOut = false;
        try {
            waiter.join(TIMEOUT_MS);
            if (waiter.isAlive()) {
                timedOut = true;
                process.destroy();
                waiter.join(1500);
                if (waiter.isAlive()) {
                    if (Build.VERSION.SDK_INT >= 26) {
                        process.destroyForcibly();
                    } else {
                        process.destroy();
                    }
                    waiter.join(500);
                }
            }
            stdout.join(1500);
            stderr.join(1500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroy();
            timedOut = true;
        }

        ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
        try {
            errBytes.write(stderr.toByteArray());
        } catch (Exception ignored) {
            // 不会发生
        }
        if (timedOut) {
            appendUtf8(errBytes, "\n[执行超时（30 秒），已尝试终止命令；它启动的子进程可能仍在运行。]\n");
        }
        if (stderr.truncated) {
            appendUtf8(errBytes, "[标准错误超过 64 KB，后续内容已截断]\n");
        }
        if (stdout.truncated) {
            appendUtf8(errBytes, "[标准输出超过 100 KB，后续内容已截断]\n");
        }

        int code;
        if (timedOut) {
            code = 124;
        } else if (exitCode[0] == Integer.MIN_VALUE) {
            code = 126;
            appendUtf8(errBytes, "[没有取得命令退出码]\n");
        } else {
            code = exitCode[0];
        }
        return encodeResult(code, stdout.toByteArray(), errBytes.toByteArray());
    }

    private static String encodeResult(int exitCode, byte[] stdout, byte[] stderr) {
        return exitCode + "\n"
                + Base64.encodeToString(stdout, Base64.NO_WRAP) + "\n"
                + Base64.encodeToString(stderr, Base64.NO_WRAP);
    }

    private static void appendUtf8(ByteArrayOutputStream out, String text) {
        try {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            // 不会发生
        }
    }

    /** 持续读取流，保留前 limit 字节，超出部分继续读走但不保存，避免子进程阻塞。 */
    private static final class StreamCollector extends Thread {
        private final InputStream input;
        private final int limit;
        private final ByteArrayOutputStream kept = new ByteArrayOutputStream();
        volatile boolean truncated;

        StreamCollector(InputStream input, int limit, String name) {
            super(name);
            this.input = input;
            this.limit = limit;
            setDaemon(true);
        }

        @Override
        public void run() {
            byte[] buf = new byte[4096];
            int total = 0;
            try (InputStream in = input) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    if (total < limit) {
                        int keep = Math.min(n, limit - total);
                        synchronized (kept) {
                            kept.write(buf, 0, keep);
                        }
                        if (keep < n) {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                    total += n;
                }
            } catch (Exception ignored) {
                // 进程被终止时读取会抛异常
            }
        }

        byte[] toByteArray() {
            synchronized (kept) {
                return kept.toByteArray();
            }
        }
    }
}
