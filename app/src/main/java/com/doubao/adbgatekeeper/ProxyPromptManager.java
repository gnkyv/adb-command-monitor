package com.doubao.adbgatekeeper;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 进程内的“待确认代理命令”队列。
 * 代理端口收到命令后在这里登记，UI 负责显示确认框；确认或拒绝会唤醒等待的代理线程。
 */
public final class ProxyPromptManager {

    public static final long TIMEOUT_MS = 120_000L;
    public static final int MAX_PENDING = 5;

    private ProxyPromptManager() {
    }

    public interface Listener {
        void onPendingPromptsChanged();
    }

    public static final class PendingRequest {
        public final long id;
        public final String command;
        public final RiskAnalyzer.Assessment assessment;
        public final String clientInfo;
        public final long createdAt;

        private final CountDownLatch latch = new CountDownLatch(1);
        private final AtomicBoolean decided = new AtomicBoolean(false);
        private volatile boolean allowed;

        PendingRequest(long id, String command, RiskAnalyzer.Assessment assessment, String clientInfo) {
            this.id = id;
            this.command = command;
            this.assessment = assessment;
            this.clientInfo = clientInfo == null ? "未知来源" : clientInfo;
            this.createdAt = System.currentTimeMillis();
        }

        void resolve(boolean allow) {
            if (decided.compareAndSet(false, true)) {
                this.allowed = allow;
                latch.countDown();
            }
        }

        /** 阻塞等待用户确认或超时；返回是否已被处理（被取消、超时或被客户端断开时返回 false）。 */
        public boolean await(long timeoutMs) {
            try {
                return latch.await(timeoutMs, TimeUnit.MILLISECONDS) && decided.get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        public boolean isDecided() {
            return latch.getCount() == 0;
        }

        public boolean isAllowed() {
            return decided.get() && allowed;
        }
    }

    private static final Object LOCK = new Object();
    private static final Map<Long, PendingRequest> PENDING = new LinkedHashMap<>();
    private static long nextId = 1;
    private static volatile Listener listener;

    /** 登记一条待确认命令；待确认过多时返回 null。无论入队成功还是被拒，都通知监听者刷新界面。 */
    public static PendingRequest submit(String command, RiskAnalyzer.Assessment assessment, String clientInfo) {
        PendingRequest req;
        synchronized (LOCK) {
            if (PENDING.size() >= MAX_PENDING) {
                req = null;
            } else {
                long id = nextId++;
                req = new PendingRequest(id, command, assessment, clientInfo);
                PENDING.put(id, req);
            }
        }
        notifyListener();
        return req;
    }

    /** 按进入顺序返回当前待确认命令的快照。 */
    public static List<PendingRequest> snapshot() {
        synchronized (LOCK) {
            return new ArrayList<>(PENDING.values());
        }
    }

    public static PendingRequest oldest() {
        synchronized (LOCK) {
            for (PendingRequest req : PENDING.values()) {
                return req;
            }
            return null;
        }
    }

    public static boolean isPending(long id) {
        synchronized (LOCK) {
            return PENDING.containsKey(id);
        }
    }

    /** 用户允许或拒绝。命令已超时/已断开时返回 false。 */
    public static boolean decide(long id, boolean allow) {
        PendingRequest req;
        synchronized (LOCK) {
            req = PENDING.remove(id);
        }
        if (req == null) {
            return false;
        }
        req.resolve(allow);
        notifyListener();
        return true;
    }

    /** 超时或取消挂起（拒绝执行）。只有仍在队列中才返回 true。 */
    public static boolean expire(long id) {
        return decide(id, false);
    }

    public static void cancelAll() {
        List<PendingRequest> list;
        synchronized (LOCK) {
            list = new ArrayList<>(PENDING.values());
            PENDING.clear();
        }
        for (PendingRequest req : list) {
            req.resolve(false);
        }
        if (!list.isEmpty()) {
            notifyListener();
        }
    }

    public static void setListener(Listener newListener) {
        listener = newListener;
    }

    public static Listener getListener() {
        return listener;
    }

    private static void notifyListener() {
        Listener l = listener;
        if (l != null) {
            try {
                l.onPendingPromptsChanged();
            } catch (Throwable ignored) {
                // UI 回调异常不能影响代理线程
            }
        }
    }
}
