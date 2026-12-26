package com.doubao.adbgatekeeper;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 纯 JVM 单元测试：用真实 localhost socket 驱动 {@link AdbProxyServer} 的 ADB 传输协议。
 * 不依赖 Android 框架；所有服务端都绑定端口 0（临时端口），每个用例自带读超时。
 */
public class AdbProxyServerTest {

    private static final int READ_TIMEOUT_MS = 2000;

    private final List<AdbProxyServer> servers = new ArrayList<>();

    private AdbProxyServer startServer(AdbProxyServer.ShellHandler handler) throws IOException {
        AdbProxyServer server = new AdbProxyServer("127.0.0.1", 0, handler, message -> {
            // 测试期间静默日志
        });
        server.start();
        servers.add(server);
        return server;
    }

    @After
    public void tearDown() {
        for (AdbProxyServer server : servers) {
            server.stop();
        }
        servers.clear();
    }

    // ---------- 协议基础 ----------

    @Test
    public void handshakeNegotiatesMaxPayload() throws IOException {
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            // 本用例不会打开 shell 流
        });
        try (TestClient client = new TestClient(server.getPort())) {
            Packet cnxn = client.handshake();
            assertEquals(AdbProxyServer.A_CNXN, cnxn.command);
            // 客户端通告 65536，服务端钳制到 [MIN_PAYLOAD, MAX_PAYLOAD] 区间。
            assertTrue(cnxn.arg1 >= 4 * 1024);
            assertTrue(cnxn.arg1 <= AdbProxyServer.MAX_PAYLOAD);
            assertEquals(65536, cnxn.arg1);
        }
    }

    @Test
    public void nonShellServiceIsRejectedWithClse() throws IOException {
        AtomicBoolean handlerInvoked = new AtomicBoolean(false);
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            handlerInvoked.set(true);
        });
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();
            Packet reply = client.open(1, "sync:");
            assertEquals(AdbProxyServer.A_CLSE, reply.command);
            assertEquals(0, reply.arg0);
            assertEquals(1, reply.arg1);
        }
        assertFalse(handlerInvoked.get());
    }

    @Test
    public void shellV1SendsStdoutAndClosesStream() throws IOException, InterruptedException {
        AtomicReference<AdbProxyServer.ShellChannel> channelRef = new AtomicReference<>();
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            channelRef.set(channel);
            try {
                channel.sendStdout("hello-v1".getBytes(StandardCharsets.UTF_8));
                channel.finish(7);
            } catch (IOException ignored) {
                // 测试客户端断开时忽略
            }
        });
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();
            Packet okay = client.open(1, "shell:echo hi");
            assertEquals(AdbProxyServer.A_OKAY, okay.command);
            int serverId = okay.arg0;
            assertEquals(1, okay.arg1);

            Packet wrte = client.readPacket();
            assertNotNull(wrte);
            assertEquals(AdbProxyServer.A_WRTE, wrte.command);
            assertArrayEquals("hello-v1".getBytes(StandardCharsets.UTF_8), wrte.payload);
            client.ack(1, serverId);

            Packet clse = client.readPacket();
            assertNotNull(clse);
            assertEquals(AdbProxyServer.A_CLSE, clse.command);
            assertEquals(serverId, clse.arg0);
            assertEquals(1, clse.arg1);
        }
        // v1 协议不传输退出码；finish 后流应已关闭。
        AdbProxyServer.ShellChannel channel = channelRef.get();
        assertNotNull(channel);
        pollClosed(channel, 1000);
    }

    @Test
    public void shellV2FramesStdoutAndExitAndChunksLargeOutput() throws IOException, InterruptedException {
        final byte[] big = new byte[200_000];
        for (int i = 0; i < big.length; i++) {
            big[i] = (byte) (i & 0xff);
        }
        AtomicReference<AdbProxyServer.ShellChannel> channelRef = new AtomicReference<>();
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            channelRef.set(channel);
            try {
                channel.sendStdout(big);
                channel.finish(3);
            } catch (IOException ignored) {
                // 测试客户端断开时忽略
            }
        });

        int stdoutFrames;
        int exitCode = -1;
        byte[] reassembled;
        try (TestClient client = new TestClient(server.getPort())) {
            Packet cnxn = client.handshake();
            int maxPayload = cnxn.arg1;
            Packet okay = client.open(1, "shell,v2:dump");
            assertEquals(AdbProxyServer.A_OKAY, okay.command);
            int serverId = okay.arg0;

            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            stdoutFrames = 0;
            boolean exitSeen = false;
            Packet p;
            while ((p = client.readPacket()) != null) {
                if (p.command == AdbProxyServer.A_WRTE) {
                    int frameId = p.payload[0] & 0xff;
                    int len = TestClient.getLE(p.payload, 1);
                    if (frameId == 1) { // STDOUT
                        stdout.write(p.payload, 5, len);
                        stdoutFrames++;
                    } else if (frameId == 3) { // EXIT
                        exitCode = p.payload[5] & 0xff;
                        exitSeen = true;
                    }
                    client.ack(1, serverId);
                } else if (p.command == AdbProxyServer.A_CLSE) {
                    break;
                }
            }
            assertTrue(exitSeen);
            reassembled = stdout.toByteArray();

            int chunkSize = maxPayload - 5;
            int expectedFrames = (big.length + chunkSize - 1) / chunkSize;
            assertEquals(expectedFrames, stdoutFrames);
        }
        assertEquals(3, exitCode);
        assertArrayEquals(big, reassembled);

        AdbProxyServer.ShellChannel channel = channelRef.get();
        assertNotNull(channel);
        pollClosed(channel, 1000);
    }

    @Test
    public void multipleStreamsReuseConnectionWithDistinctIds() throws IOException, InterruptedException {
        CountDownLatch go1 = new CountDownLatch(1);
        CountDownLatch go2 = new CountDownLatch(1);
        Map<String, CountDownLatch> gates = new HashMap<>();
        gates.put("one", go1);
        gates.put("two", go2);
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            try {
                gates.get(command).await();
                channel.sendStdout(command.getBytes(StandardCharsets.UTF_8));
                channel.finish(0);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
                // 忽略
            }
        });
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();

            Packet okay1 = client.open(1, "shell:one");
            assertEquals(AdbProxyServer.A_OKAY, okay1.command);
            int serverId1 = okay1.arg0;

            Packet okay2 = client.open(2, "shell:two");
            assertEquals(AdbProxyServer.A_OKAY, okay2.command);
            int serverId2 = okay2.arg0;

            assertTrue(serverId1 > 0);
            assertTrue(serverId2 > 0);
            assertTrue(serverId1 != serverId2);

            // 两条流的帧可能交错到达，按客户端流 id（arg1）分组后再断言，避免顺序依赖。
            Map<Integer, List<Packet>> byClient = new HashMap<>();
            int clseCount = 0;
            go1.countDown();
            go2.countDown();
            Packet p;
            while (clseCount < 2 && (p = client.readPacket()) != null) {
                byClient.computeIfAbsent(p.arg1, k -> new ArrayList<>()).add(p);
                if (p.command == AdbProxyServer.A_WRTE) {
                    client.ack(p.arg1, p.arg0);
                } else if (p.command == AdbProxyServer.A_CLSE) {
                    clseCount++;
                }
            }

            List<Packet> stream1 = byClient.get(1);
            List<Packet> stream2 = byClient.get(2);
            assertNotNull(stream1);
            assertNotNull(stream2);

            Packet wrte1 = firstByCommand(stream1, AdbProxyServer.A_WRTE);
            Packet clse1 = firstByCommand(stream1, AdbProxyServer.A_CLSE);
            assertNotNull(wrte1);
            assertNotNull(clse1);
            assertEquals(serverId1, wrte1.arg0);
            assertEquals(1, wrte1.arg1);
            assertArrayEquals("one".getBytes(StandardCharsets.UTF_8), wrte1.payload);
            assertEquals(serverId1, clse1.arg0);

            Packet wrte2 = firstByCommand(stream2, AdbProxyServer.A_WRTE);
            Packet clse2 = firstByCommand(stream2, AdbProxyServer.A_CLSE);
            assertNotNull(wrte2);
            assertNotNull(clse2);
            assertEquals(serverId2, wrte2.arg0);
            assertEquals(2, wrte2.arg1);
            assertArrayEquals("two".getBytes(StandardCharsets.UTF_8), wrte2.payload);
            assertEquals(serverId2, clse2.arg0);
        }
    }

    private static Packet firstByCommand(List<Packet> packets, int command) {
        for (Packet packet : packets) {
            if (packet.command == command) {
                return packet;
            }
        }
        return null;
    }

    @Test
    public void finishIsIdempotentAndSendsSingleClse() throws IOException {
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            try {
                channel.finish(5);
                channel.finish(5); // 第二次必须是空操作
            } catch (IOException ignored) {
                // 忽略
            }
        });
        int clseCount = 0;
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();
            Packet okay = client.open(1, "shell:cmd");
            int serverId = okay.arg0;

            Packet p;
            while ((p = client.readPacket()) != null) {
                if (p.command == AdbProxyServer.A_WRTE) {
                    client.ack(1, serverId);
                } else if (p.command == AdbProxyServer.A_CLSE) {
                    clseCount++;
                    break; // 连接本身保持打开，读到 CLSE 即停止读取，避免阻塞到读超时。
                }
            }
        }
        assertEquals(1, clseCount);
    }

    @Test
    public void stopConvergesOpenStreams() throws IOException, InterruptedException {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch channelReady = new CountDownLatch(1);
        AtomicReference<AdbProxyServer.ShellChannel> channelRef = new AtomicReference<>();
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            channelRef.set(channel);
            channelReady.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();
            Packet okay = client.open(1, "shell:held");
            assertEquals(AdbProxyServer.A_OKAY, okay.command);
        }
        // 等待 Handler 线程真正持有 channel 后再停止，避免任务还未调度就被 shutdownNow 拒绝。
        assertTrue(channelReady.await(1, java.util.concurrent.TimeUnit.SECONDS));
        server.stop();
        assertFalse(server.isRunning());
        release.countDown();

        AdbProxyServer.ShellChannel channel = channelRef.get();
        assertNotNull(channel);
        pollClosed(channel, 1000);
    }

    @Test
    public void writeTimeoutClosesStreamAndStopsFurtherFrames() throws IOException, InterruptedException {
        AtomicReference<AdbProxyServer.ShellChannel> channelRef = new AtomicReference<>();
        AdbProxyServer server = startServer((command, shellV2, clientInfo, channel) -> {
            channelRef.set(channel);
            try {
                channel.sendStdout("blocked".getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
                // 等待 ACK 超时后预期抛出
            }
        });
        server.ackTimeoutMs = 200;
        try (TestClient client = new TestClient(server.getPort())) {
            client.handshake();
            Packet okay = client.open(1, "shell:slow");
            assertEquals(AdbProxyServer.A_OKAY, okay.command);
            // 故意不回复 OKAY，让服务端写帧等待超时。
            Packet wrte = client.readPacket();
            assertNotNull(wrte);
            assertEquals(AdbProxyServer.A_WRTE, wrte.command);
        }
        AdbProxyServer.ShellChannel channel = channelRef.get();
        assertNotNull(channel);
        pollClosed(channel, 2000);
        assertFalse(channel.isOpen());
    }

    private static void pollClosed(AdbProxyServer.ShellChannel channel, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (!channel.isOpen()) {
                return;
            }
            Thread.sleep(20);
        }
        assertTrue("channel should be closed within " + timeoutMs + "ms", !channel.isOpen());
    }

    // ---------- 极简 ADB 测试客户端 ----------

    private static final class TestClient implements AutoCloseable {
        final Socket socket;
        final DataInputStream in;
        final OutputStream out;

        TestClient(int port) throws IOException {
            socket = new Socket("127.0.0.1", port);
            socket.setSoTimeout(READ_TIMEOUT_MS);
            in = new DataInputStream(socket.getInputStream());
            out = socket.getOutputStream();
        }

        Packet handshake() throws IOException {
            byte[] banner = "host::test-client".getBytes(StandardCharsets.UTF_8);
            write(AdbProxyServer.A_CNXN, AdbProxyServer.A_VERSION, 65536, banner);
            return readPacket();
        }

        Packet open(int clientId, String service) throws IOException {
            write(AdbProxyServer.A_OPEN, clientId, 0, service.getBytes(StandardCharsets.UTF_8));
            return readPacket();
        }

        void ack(int clientId, int serverId) throws IOException {
            write(AdbProxyServer.A_OKAY, clientId, serverId, new byte[0]);
        }

        Packet readPacket() throws IOException {
            int first = in.read();
            if (first < 0) {
                return null;
            }
            byte[] header = new byte[24];
            header[0] = (byte) first;
            in.readFully(header, 1, 23);

            int command = getLE(header, 0);
            int arg0 = getLE(header, 4);
            int arg1 = getLE(header, 8);
            int length = getLE(header, 12);
            int magic = getLE(header, 20);
            assertEquals(command ^ 0xffffffff, magic);

            byte[] payload = new byte[length];
            in.readFully(payload);
            return new Packet(command, arg0, arg1, payload);
        }

        void write(int command, int arg0, int arg1, byte[] payload) throws IOException {
            byte[] data = payload == null ? new byte[0] : payload;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] header = new byte[24];
            putLE(header, 0, command);
            putLE(header, 4, arg0);
            putLE(header, 8, arg1);
            putLE(header, 12, data.length);
            putLE(header, 16, checksum(data));
            putLE(header, 20, command ^ 0xffffffff);
            bos.write(header);
            bos.write(data);
            synchronized (out) {
                out.write(bos.toByteArray());
                out.flush();
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }

        private static int checksum(byte[] data) {
            int sum = 0;
            for (byte b : data) {
                sum += b & 0xff;
            }
            return sum;
        }

        private static void putLE(byte[] b, int off, int value) {
            b[off] = (byte) (value & 0xff);
            b[off + 1] = (byte) ((value >>> 8) & 0xff);
            b[off + 2] = (byte) ((value >>> 16) & 0xff);
            b[off + 3] = (byte) ((value >>> 24) & 0xff);
        }

        static int getLE(byte[] b, int off) {
            return (b[off] & 0xff)
                    | ((b[off + 1] & 0xff) << 8)
                    | ((b[off + 2] & 0xff) << 16)
                    | ((b[off + 3] & 0xff) << 24);
        }
    }

    private static final class Packet {
        final int command;
        final int arg0;
        final int arg1;
        final byte[] payload;

        Packet(int command, int arg0, int arg1, byte[] payload) {
            this.command = command;
            this.arg0 = arg0;
            this.arg1 = arg1;
            this.payload = payload;
        }
    }
}
