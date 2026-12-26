package com.doubao.adbgatekeeper;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class ProxyPromptManagerTest {

    @After
    public void tearDown() {
        ProxyPromptManager.cancelAll();
        ProxyPromptManager.setListener(null);
    }

    private RiskAnalyzer.Assessment assessment() {
        return RiskAnalyzer.analyze("pm list packages -3");
    }

    @Test
    public void decideAllowWakesWaitingRequest() throws Exception {
        ProxyPromptManager.PendingRequest req =
                ProxyPromptManager.submit("pm list packages -3", assessment(), "127.0.0.1:40000");
        assertNotNull(req);
        final AtomicBoolean allowed = new AtomicBoolean(false);
        Thread waiter = new Thread(() -> allowed.set(req.await(2000)));
        waiter.start();
        Thread.sleep(80);
        assertTrue(ProxyPromptManager.decide(req.id, true));
        waiter.join(2000);
        assertTrue(req.isDecided());
        assertTrue(req.isAllowed());
        assertTrue(allowed.get());
        assertFalse(ProxyPromptManager.isPending(req.id));
    }

    @Test
    public void expireDeniesAndSecondDecisionFails() {
        ProxyPromptManager.PendingRequest req =
                ProxyPromptManager.submit("pm clear com.example.demo", assessment(), "127.0.0.1:40001");
        assertNotNull(req);
        assertTrue(ProxyPromptManager.expire(req.id));
        assertTrue(req.isDecided());
        assertFalse(req.isAllowed());
        assertFalse(ProxyPromptManager.expire(req.id));
        assertFalse(ProxyPromptManager.decide(req.id, true));
    }

    @Test
    public void queueLimitReturnsNullBeyondMax() {
        for (int i = 0; i < ProxyPromptManager.MAX_PENDING; i++) {
            assertNotNull(ProxyPromptManager.submit("echo " + i, assessment(), "client"));
        }
        assertNull(ProxyPromptManager.submit("echo overflow", assessment(), "client"));
    }

    @Test
    public void decideBeforeAwaitReturnsAllowed() throws Exception {
        ProxyPromptManager.PendingRequest req =
                ProxyPromptManager.submit("pm clear com.example.demo", assessment(), "127.0.0.1:40002");
        assertNotNull(req);
        assertTrue(ProxyPromptManager.decide(req.id, true));
        assertTrue(req.await(1000));
        assertTrue(req.isAllowed());
        assertFalse(ProxyPromptManager.isPending(req.id));
    }

    @Test
    public void concurrentDecideAndAwaitWakesWaiter() throws Exception {
        ProxyPromptManager.PendingRequest req =
                ProxyPromptManager.submit("pm clear com.example.demo", assessment(), "127.0.0.1:40003");
        assertNotNull(req);
        CountDownLatch waiterReady = new CountDownLatch(1);
        // await 返回的是“是否已被决议（唤醒）”，不是“是否允许”；允许与否看 isAllowed()。
        AtomicBoolean woken = new AtomicBoolean(false);
        Thread waiter = new Thread(() -> {
            waiterReady.countDown();
            woken.set(req.await(2000));
        });
        waiter.start();
        assertTrue(waiterReady.await(1, TimeUnit.SECONDS));
        assertTrue(ProxyPromptManager.decide(req.id, false));
        waiter.join(2000);
        assertTrue(woken.get());
        assertFalse(req.isAllowed());
    }

    @Test
    public void listenerExceptionDoesNotBreakQueue() {
        ProxyPromptManager.setListener(() -> {
            throw new RuntimeException("listener boom");
        });
        ProxyPromptManager.PendingRequest a =
                ProxyPromptManager.submit("echo a", assessment(), "client");
        ProxyPromptManager.PendingRequest b =
                ProxyPromptManager.submit("echo b", assessment(), "client");
        assertNotNull(a);
        assertNotNull(b);
        assertTrue(ProxyPromptManager.decide(a.id, false));
        ProxyPromptManager.cancelAll();
        assertTrue(a.isDecided());
        assertTrue(b.isDecided());
        assertFalse(b.isAllowed());
    }

    @Test
    public void fullQueueStillNotifiesListener() {
        for (int i = 0; i < ProxyPromptManager.MAX_PENDING; i++) {
            assertNotNull(ProxyPromptManager.submit("echo " + i, assessment(), "client"));
        }
        AtomicInteger notifications = new AtomicInteger();
        ProxyPromptManager.setListener(notifications::incrementAndGet);
        assertNull(ProxyPromptManager.submit("echo overflow", assessment(), "client"));
        assertEquals(1, notifications.get());
    }

    @Test
    public void cancelAllDeniesEveryPendingAndNotifiesListener() throws Exception {
        ProxyPromptManager.PendingRequest a =
                ProxyPromptManager.submit("echo a", assessment(), "client");
        ProxyPromptManager.PendingRequest b =
                ProxyPromptManager.submit("echo b", assessment(), "client");
        assertNotNull(a);
        assertNotNull(b);
        final CountDownLatch notified = new CountDownLatch(1);
        ProxyPromptManager.setListener(notified::countDown);
        ProxyPromptManager.cancelAll();
        assertTrue(notified.await(1, TimeUnit.SECONDS));
        assertTrue(a.isDecided());
        assertFalse(a.isAllowed());
        assertTrue(b.isDecided());
        assertFalse(b.isAllowed());
        assertNull(ProxyPromptManager.oldest());
        assertTrue(ProxyPromptManager.snapshot().isEmpty());
    }
}
