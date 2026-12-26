package com.doubao.adbgatekeeper;

import android.app.Application;
import android.os.Process;

/**
 * 应用入口：初始化应用日志缓冲与持久化，并安装全局未捕获异常处理器。
 */
public class GatekeeperApp extends Application {

    @Override
    public void onCreate() {
        super.onCreate();
        AppLog.init(this);
        installUncaughtExceptionHandler();
    }

    private void installUncaughtExceptionHandler() {
        final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread thread, Throwable throwable) {
                try {
                    // 记录线程名与完整堆栈；记录本身被 try/catch 包住，避免递归崩溃。
                    AppLog.exception(thread == null ? null : thread.getName(), throwable);
                } catch (Throwable ignored) {
                    // 日志记录失败不能覆盖原有崩溃处理
                }
                if (previous != null) {
                    previous.uncaughtException(thread, throwable);
                } else {
                    Process.killProcess(Process.myPid());
                }
            }
        });
    }
}
