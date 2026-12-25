package com.doubao.adbgatekeeper;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 一个用纯 Java 实现的最小 ADB 传输协议服务端（模拟 adbd 的 TCP 端口）。
 *
 * 支持标准 adb 客户端的 CNXN 握手、OPEN/OKAY/WRTE/CLSE 流复用，以及
 * shell 服务的 shell v1（原始字节流）与 shell v2（ShellProtocol 帧）输出。
 * 只把 shell 服务交给 {@link ShellHandler}，其它服务（sync、exec、reboot 等）直接拒绝。
 * 不处理文件传输、端口转发、交互式 PTY 和 stdin。
 */
public final class AdbProxyServer {

    public interface Logger {
        void log(String message);
    }

    public interface ShellHandler {
        /**
         * 处理一个 adb shell 命令。实现方负责调用 channel 的输出与 finish 方法。
         * 该方法运行在独立的工作线程中，可以阻塞等待用户确认。
         *
         * @param command  adb shell 后面的原始命令文本（已去掉 shell[,v2,...]: 服务前缀）
         * @param shellV2  客户端是否使用 shell v2 协议帧
         * @param clientInfo 客户端地址（IP:端口）
         */
        void onShellRequest(String command, boolean shellV2, String clientInfo, ShellChannel channel);
    }

    /** 一条已打开的 adb shell 流，用于向客户端回传输出和结束状态。 */
    public interface ShellChannel {
        boolean isOpen();

        void sendStdout(byte[] data) throws IOException;

        void sendStderr(byte[] data) throws IOException;

        /** 发送退出码（v2）并关闭该流。可重复调用，第二次无效果。 */
        void finish(int exitCode) throws IOException;

        /** 客户端主动断开时触发（仅回调一次）。 */
        void setCloseListener(Runnable listener);
    }

    public static final int A_VERSION = 0x01000001;
    public static final int A_VERSION_MIN = 0x01000000;
    public static final int A_VERSION_SKIP_CHECKSUM = 0x01000001;

    public static final int A_CNXN = 0x4e584e43;
    public static final int A_AUTH = 0x48545541;
    public static final int A_OPEN = 0x4e45504f;
    public static final int A_OKAY = 0x59414b4f;
    public static final int A_CLSE = 0x45534c43;
    public static final int A_WRTE = 0x45545257;

    public static final int MAX_PAYLOAD = 256 * 1024;
    private static final int MIN_PAYLOAD = 4 * 1024;
    private static final int MAX_INCOMING_PAYLOAD = 4 * 1024 * 1024;
    private static final int DEFAULT_ACK_TIMEOUT_MS = 5000;
    private static final int DEFAULT_EXIT_FRAME_ACK_TIMEOUT_MS = 3000;

    private static final int SHELL_STDOUT = 1;
    private static final int SHELL_STDERR = 2;
    private static final int SHELL_EXIT = 3;

    private final String bindHost;
    private final int port;
    private final ShellHandler handler;
    private final Logger logger;
    private final ExecutorService handlerExecutor;
    private final Set<ClientConnection> clients = ConcurrentHashMap.newKeySet();

    private volatile boolean running;
    private volatile ServerSocket serverSocket;
    private Thread acceptThread;
    // 包可见，便于单元测试缩短 ACK 超时；生产默认值保持不变。
    int ackTimeoutMs = DEFAULT_ACK_TIMEOUT_MS;
    int exitFrameAckTimeoutMs = DEFAULT_EXIT_FRAME_ACK_TIMEOUT_MS;

    public AdbProxyServer(String bindHost, int port, ShellHandler handler, Logger logger) {
        this.bindHost = bindHost;
        this.port = port;
        this.handler = handler;
        this.logger = logger;
        ThreadFactory factory = new ThreadFactory() {
            private final AtomicInteger seq = new AtomicInteger(1);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "adb-proxy-worker-" + seq.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        };
        this.handlerExecutor = Executors.newCachedThreadPool(factory);
    }

    /** 启动监听。绑定失败会抛出 IOException，可据此向用户显示失败原因。 */
    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        try {
            ss.bind(new InetSocketAddress(bindHost, port));
        } catch (IOException e) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // ignore
            }
            throw e;
        }
        serverSocket = ss;
        running = true;
        acceptThread = new Thread(new Runnable() {
            @Override
            public void run() {
                acceptLoop();
            }
        }, "adb-proxy-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        log("ADB 代理端口已监听 " + bindHost + ":" + ss.getLocalPort());
    }

    public synchronized void stop() {
        running = false;
        ServerSocket ss = serverSocket;
        serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // ignore
            }
        }
        for (ClientConnection c : new ArrayList<>(clients)) {
            c.close();
        }
        clients.clear();
        handlerExecutor.shutdownNow();
    }

    public boolean isRunning() {
        return running;
    }

    public int getPort() {
        ServerSocket ss = serverSocket;
        return ss == null ? port : ss.getLocalPort();
    }

    public String getBindHost() {
        return bindHost;
    }

    private void acceptLoop() {
        while (running) {
            ServerSocket ss = serverSocket;
            if (ss == null) {
                break;
            }
            try {
                Socket socket = ss.accept();
                ClientConnection conn = new ClientConnection(socket);
                clients.add(conn);
                Thread t = new Thread(conn, "adb-proxy-client");
                t.setDaemon(true);
                t.start();
            } catch (SocketException e) {
                if (!running) {
                    break;
                }
                log("监听 socket 异常：" + e.getMessage());
            } catch (IOException e) {
                if (!running) {
                    break;
                }
                log("接受连接异常：" + e.getMessage());
            }
        }
    }

    private void log(String message) {
        Logger l = logger;
        if (l != null) {
            try {
                l.log(message);
            } catch (Throwable ignored) {
                // 日志失败不能影响协议处理
            }
        }
    }

    private final class ClientConnection implements Runnable {
        private final Socket socket;
        private final Object writeLock = new Object();
        private final AtomicInteger nextLocalId = new AtomicInteger(1);
        private final Map<Integer, AdbStream> streams = new ConcurrentHashMap<>();
        private DataInputStream in;
        private OutputStream out;
        private String clientInfo;
        private volatile boolean closed;
        private int protocolVersion = A_VERSION;

        ClientConnection(Socket socket) {
            this.socket = socket;
            this.clientInfo = socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
        }

        @Override
        public void run() {
            try {
                socket.setTcpNoDelay(true);
                in = new DataInputStream(socket.getInputStream());
                out = socket.getOutputStream();
                Header header;
                // 握手：先读取客户端的 CNXN，然后返回模拟 adbd 的 CNXN。
                while (true) {
                    header = readPacketHeader(in);
                    if (header == null) {
                        return;
                    }
                    byte[] payload = readPayload(in, header);
                    if (header.command == A_CNXN) {
                        handleConnect(header, payload);
                        break;
                    }
                    log("握手阶段收到未知命令 0x" + Integer.toHexString(header.command) + "，忽略");
                }
                while (!closed) {
                    header = readPacketHeader(in);
                    if (header == null) {
                        break;
                    }
                    byte[] payload = readPayload(in, header);
                    handlePacket(header, payload);
                }
            } catch (EOFException ignored) {
                // 客户端正常断开
            } catch (SocketException e) {
                if (!closed) {
                    log("客户端连接异常（" + clientInfo + "）：" + e.getMessage());
                }
            } catch (IOException e) {
                if (!closed) {
                    log("客户端 IO 异常（" + clientInfo + "）：" + e.getMessage());
                }
            } finally {
                close();
            }
        }

        private void handleConnect(Header header, byte[] payload) {
            int clientVersion = header.arg0;
            int clientMax = header.arg1;
            protocolVersion = Math.min(clientVersion == 0 ? A_VERSION_MIN : clientVersion, A_VERSION);
            if (protocolVersion < A_VERSION_MIN) {
                protocolVersion = A_VERSION_MIN;
            }
            int peerMax = clientMax <= 0 ? MIN_PAYLOAD : clientMax;
            int localMax = Math.max(MIN_PAYLOAD, Math.min(peerMax, MAX_PAYLOAD));
            localMaxPayload = localMax;
            String banner = "device::ro.product.name=adb_proxy_gate;"
                    + "ro.product.model=ADB Command Gatekeeper;"
                    + "ro.product.device=adbproxy;"
                    + "features=shell_v2";
            try {
                sendPacket(A_CNXN, A_VERSION, localMax, banner.getBytes(StandardCharsets.UTF_8));
                log("客户端已握手（" + clientInfo + "）：version=0x"
                        + Integer.toHexString(clientVersion) + "，maxPayload=" + localMax);
            } catch (IOException e) {
                log("发送 CNXN 失败：" + e.getMessage());
            }
        }

        private void handlePacket(Header header, byte[] payload) {
            switch (header.command) {
                case A_OPEN:
                    handleOpen(header.arg0, payload);
                    break;
                case A_WRTE: {
                    // 对 adb 客户端写入的 stdin 数据回 OKAY，但内容忽略（不支持交互输入）。
                    AdbStream stream = streams.get(header.arg1);
                    if (stream != null) {
                        try {
                            sendPacket(A_OKAY, stream.localId, stream.hostId, EMPTY);
                        } catch (IOException e) {
                            log("回复 stdin OKAY 失败：" + e.getMessage());
                        }
                    }
                    break;
                }
                case A_OKAY: {
                    AdbStream stream = streams.get(header.arg1);
                    if (stream != null) {
                        stream.onAck();
                    }
                    break;
                }
                case A_CLSE: {
                    AdbStream stream = streams.get(header.arg1);
                    if (stream != null) {
                        stream.closeFromPeer();
                    }
                    break;
                }
                case A_CNXN:
                    // 有些客户端在协商阶段可能重复发送 CNXN；已经握手时忽略即可。
                    break;
                default:
                    log("收到未处理的 ADB 命令 0x" + Integer.toHexString(header.command)
                            + "（arg0=" + header.arg0 + "，arg1=" + header.arg1 + "）");
                    break;
            }
        }

        private void handleOpen(int hostId, byte[] payload) {
            if (hostId == 0) {
                return;
            }
            String service = new String(payload, StandardCharsets.UTF_8);
            service = stripTrailingNulls(service);

            if (!(service.equals("shell") || service.startsWith("shell:") || service.startsWith("shell,"))) {
                log("拒绝非 shell 服务：" + shortText(service));
                // 协议约定：OPEN 失败时发送 CLSE(0, remote-id)
                try {
                    sendPacket(A_CLSE, 0, hostId, EMPTY);
                } catch (IOException ignored) {
                    // ignore
                }
                return;
            }

            boolean shellV2 = false;
            String command = "";
            int colon = service.indexOf(':');
            String head = colon >= 0 ? service.substring(0, colon) : service;
            if (colon >= 0) {
                command = service.substring(colon + 1);
            }
            String[] parts = head.split(",");
            for (int i = 1; i < parts.length; i++) {
                if ("v2".equals(parts[i])) {
                    shellV2 = true;
                }
            }

            int localId = nextLocalId.getAndIncrement();
            final AdbStream stream = new AdbStream(this, localId, hostId, shellV2);
            streams.put(localId, stream);
            try {
                sendPacket(A_OKAY, localId, hostId, EMPTY);
            } catch (IOException e) {
                streams.remove(localId);
                log("发送 OPEN 的 OKAY 失败：" + e.getMessage());
                return;
            }
            log("打开 shell 流 " + localId
                    + (shellV2 ? "（shell v2）" : "（shell v1）")
                    + "，客户端 " + clientInfo + "，命令：" + shortText(command));
            final String shellCommand = command;
            final boolean useShellV2 = shellV2;
            try {
                handlerExecutor.execute(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            handler.onShellRequest(shellCommand, useShellV2, clientInfo, stream);
                        } catch (Throwable t) {
                            log("ShellHandler 异常：" + t.getClass().getSimpleName() + "：" + t.getMessage());
                            try {
                                if (stream.isOpen()) {
                                    stream.sendStderr(("代理内部错误：" + t.getClass().getSimpleName()
                                            + "：" + t.getMessage() + "\n").getBytes(StandardCharsets.UTF_8));
                                }
                            } catch (IOException ignored) {
                                // ignore
                            }
                        } finally {
                            try {
                                if (stream.isOpen()) {
                                    stream.finish(0);
                                }
                            } catch (IOException e) {
                                log("关闭 shell 流失败：" + e.getMessage());
                                stream.closeNow();
                            }
                        }
                    }
                });
            } catch (Throwable t) {
                // 服务正在停止导致 executor 拒绝任务：必须清理流条目并尽量回 CLSE，避免残留。
                streams.remove(localId);
                stream.closeNow();
                try {
                    sendPacket(A_CLSE, localId, hostId, EMPTY);
                } catch (IOException ignored) {
                    // 客户端已断开，无需处理
                }
                log("提交 shell 处理任务失败：" + t.getClass().getSimpleName() + "：" + t.getMessage());
            }
        }

        void sendPacket(int command, int arg0, int arg1, byte[] payload) throws IOException {
            byte[] data = payload == null ? EMPTY : payload;
            if (data.length > MAX_INCOMING_PAYLOAD) {
                throw new IOException("packet payload too large: " + data.length);
            }
            byte[] header = new byte[24];
            putIntLE(header, 0, command);
            putIntLE(header, 4, arg0);
            putIntLE(header, 8, arg1);
            putIntLE(header, 12, data.length);
            putIntLE(header, 16, checksum(data));
            putIntLE(header, 20, command ^ 0xffffffff);
            synchronized (writeLock) {
                if (closed) {
                    throw new IOException("connection closed");
                }
                out.write(header);
                if (data.length > 0) {
                    out.write(data);
                }
                out.flush();
            }
        }

        int maxPayloadForWrites() {
            return localMaxPayload;
        }

        int ackTimeoutMs() {
            return AdbProxyServer.this.ackTimeoutMs;
        }

        int exitFrameAckTimeoutMs() {
            return AdbProxyServer.this.exitFrameAckTimeoutMs;
        }

        private int localMaxPayload = MIN_PAYLOAD;

        void removeStream(int localId) {
            streams.remove(localId);
        }

        void close() {
            if (closed) {
                return;
            }
            closed = true;
            clients.remove(this);
            for (AdbStream s : new ArrayList<>(streams.values())) {
                s.closeFromPeer();
            }
            streams.clear();
            try {
                socket.close();
            } catch (IOException ignored) {
                // ignore
            }
        }

        private Header readPacketHeader(DataInputStream in) throws IOException {
            byte[] h = new byte[24];
            int first = in.read();
            if (first < 0) {
                return null;
            }
            h[0] = (byte) first;
            in.readFully(h, 1, 23);
            int command = getIntLE(h, 0);
            int arg0 = getIntLE(h, 4);
            int arg1 = getIntLE(h, 8);
            int length = getIntLE(h, 12);
            int magic = getIntLE(h, 20);
            if (magic != (command ^ 0xffffffff)) {
                throw new IOException("ADB packet magic mismatch");
            }
            if (length < 0 || length > MAX_INCOMING_PAYLOAD) {
                throw new IOException("ADB packet length out of range: " + length);
            }
            return new Header(command, arg0, arg1, length, getIntLE(h, 16));
        }

        private byte[] readPayload(DataInputStream in, Header header) throws IOException {
            if (header.length == 0) {
                return EMPTY;
            }
            byte[] data = new byte[header.length];
            in.readFully(data);
            // 对 v1 客户端可校验 checksum；v2 协议允许 checksum 为 0。
            if (protocolVersion < A_VERSION_SKIP_CHECKSUM) {
                int expected = checksum(data);
                if (header.dataCheck != expected) {
                    throw new IOException("ADB checksum mismatch");
                }
            }
            return data;
        }
    }

    private final class AdbStream implements ShellChannel {
        final ClientConnection conn;
        final int localId;
        final int hostId;
        final boolean shellV2;

        private final Object sendLock = new Object();
        private final Semaphore ackSemaphore = new Semaphore(0);
        private volatile boolean peerClosed;
        private volatile boolean finished;
        private volatile Runnable closeListener;

        AdbStream(ClientConnection conn, int localId, int hostId, boolean shellV2) {
            this.conn = conn;
            this.localId = localId;
            this.hostId = hostId;
            this.shellV2 = shellV2;
        }

        @Override
        public boolean isOpen() {
            return !peerClosed && !finished && conn.out != null && !conn.closed;
        }

        @Override
        public void sendStdout(byte[] data) throws IOException {
            sendFrame(SHELL_STDOUT, data);
        }

        @Override
        public void sendStderr(byte[] data) throws IOException {
            sendFrame(SHELL_STDERR, data);
        }

        private void sendFrame(int frameId, byte[] data) throws IOException {
            if (data == null || data.length == 0) {
                return;
            }
            synchronized (sendLock) {
                if (!isOpen()) {
                    throw new IOException("stream closed");
                }
                int max = conn.maxPayloadForWrites();
                int chunkSize = shellV2 ? Math.max(1, max - 5) : Math.max(1, max);
                int offset = 0;
                while (offset < data.length) {
                    if (!isOpen()) {
                        throw new IOException("stream closed");
                    }
                    int n = Math.min(chunkSize, data.length - offset);
                    byte[] payload;
                    if (shellV2) {
                        payload = new byte[n + 5];
                        payload[0] = (byte) frameId;
                        putIntLE(payload, 1, n);
                        System.arraycopy(data, offset, payload, 5, n);
                    } else {
                        payload = new byte[n];
                        System.arraycopy(data, offset, payload, 0, n);
                    }
                    sendWritePacketAndWaitAck(payload, conn.ackTimeoutMs(), true);
                    offset += n;
                }
            }
        }

        private void sendWritePacketAndWaitAck(byte[] payload, int timeoutMs, boolean mustSucceed) throws IOException {
            ackSemaphore.drainPermits();
            try {
                conn.sendPacket(A_WRTE, localId, hostId, payload);
            } catch (IOException e) {
                // 写连接失败：把流收敛为关闭状态并从连接表移除，后续不再发帧。
                closeNow();
                throw e;
            }
            boolean acked;
            try {
                acked = ackSemaphore.tryAcquire(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                closeNow();
                throw new IOException("等待客户端确认时被中断");
            }
            if (!acked) {
                closeNow();
                if (mustSucceed) {
                    throw new IOException("等待 adb 客户端确认（OKAY）超时");
                }
            }
        }

        void onAck() {
            // 每个 WRTE 对应一个 OKAY；迟到 OKAY 只会释放信号量，不会改动 peerClosed/finished 状态。
            ackSemaphore.release();
        }

        @Override
        public void finish(int exitCode) throws IOException {
            synchronized (sendLock) {
                if (finished) {
                    return;
                }
                finished = true;
                if (!peerClosed && !conn.closed && conn.out != null) {
                    if (shellV2) {
                        byte[] exit = new byte[6];
                        exit[0] = (byte) SHELL_EXIT;
                        putIntLE(exit, 1, 1);
                        exit[5] = (byte) (exitCode & 0xff);
                        try {
                            if (isOpenBeforeFinished()) {
                                sendWritePacketAndWaitAck(exit, conn.exitFrameAckTimeoutMs(), false);
                            }
                        } catch (IOException ignored) {
                            // 退出帧发送失败时仍尽量发送 CLSE
                        }
                    }
                    try {
                        conn.sendPacket(A_CLSE, localId, hostId, EMPTY);
                    } catch (IOException ignored) {
                        // 客户端已断开
                    }
                }
                peerClosed = true;
                conn.removeStream(localId);
                ackSemaphore.release();
            }
        }

        // finish() 内已经设置 finished，但退出帧仍需要判断连接是否仍可用。
        private boolean isOpenBeforeFinished() {
            return !peerClosed && !conn.closed && conn.out != null;
        }

        public void closeNow() {
            peerClosed = true;
            finished = true;
            conn.removeStream(localId);
            ackSemaphore.release();
            Runnable l = closeListener;
            if (l != null) {
                l.run();
            }
        }

        void closeFromPeer() {
            if (!peerClosed) {
                peerClosed = true;
                conn.removeStream(localId);
                ackSemaphore.release();
                Runnable l = closeListener;
                if (l != null) {
                    l.run();
                }
            }
        }

        @Override
        public void setCloseListener(Runnable listener) {
            this.closeListener = listener;
            if (peerClosed && listener != null) {
                listener.run();
            }
        }
    }

    private static final class Header {
        final int command;
        final int arg0;
        final int arg1;
        final int length;
        final int dataCheck;

        Header(int command, int arg0, int arg1, int length, int dataCheck) {
            this.command = command;
            this.arg0 = arg0;
            this.arg1 = arg1;
            this.length = length;
            this.dataCheck = dataCheck;
        }
    }

    private static final byte[] EMPTY = new byte[0];

    private static int checksum(byte[] data) {
        int sum = 0;
        for (byte b : data) {
            sum += (b & 0xff);
        }
        return sum;
    }

    private static int getIntLE(byte[] b, int off) {
        return (b[off] & 0xff)
                | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }

    private static void putIntLE(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >>> 8) & 0xff);
        b[off + 2] = (byte) ((v >>> 16) & 0xff);
        b[off + 3] = (byte) ((v >>> 24) & 0xff);
    }

    private static String stripTrailingNulls(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '\0') {
            end--;
        }
        return s.substring(0, end);
    }

    private static String shortText(String s) {
        if (s == null) {
            return "";
        }
        String oneLine = s.replace('\n', ' ').replace('\r', ' ').trim();
        return oneLine.length() <= 100 ? oneLine : oneLine.substring(0, 100) + "…";
    }
}
