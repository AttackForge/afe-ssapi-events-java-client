package com.attackforge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLServerSocket;
import org.json.JSONArray;
import org.json.JSONObject;

/*
 * The server side of the Events API, with as much of the WebSocket protocol as the client uses. It only collects
 * requests: each test decides what to answer, and when.
 */
class MockServer implements AutoCloseable {
    static final String API_KEY = "test-key";

    /* In place of a status, for a connection attempt that gets no answer */
    static final String NO_ANSWER = "";

    private final SSLServerSocket socket;
    private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
    private final BlockingQueue<Subscription> subscriptions = new LinkedBlockingQueue<>();
    private final BlockingQueue<JSONObject> responses = new LinkedBlockingQueue<>();
    private final BlockingQueue<JSONObject> earlyReplies = new LinkedBlockingQueue<>();
    private final BlockingQueue<Long> attempts = new LinkedBlockingQueue<>();
    private final Queue<String> refusals = new ConcurrentLinkedQueue<>();
    private volatile boolean refusing = false;

    MockServer(TestCertificate certificate) throws IOException {
        socket = (SSLServerSocket) certificate.serverContext.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getByName("localhost"));
        startDaemon(this::acceptConnections);
    }

    int getPort() {
        return socket.getLocalPort();
    }

    /* While refusing, every connection attempt fails, as it does during an outage */
    void refuseConnections(boolean refuse) {
        refusing = refuse;
    }

    /* Answers the next connection attempts with these statuses, one each */
    void refuseNext(String... statuses) {
        refusals.addAll(List.of(statuses));
    }

    /* Returns the time of the next connection attempt, from System.nanoTime() */
    long awaitAttempt(int seconds, TestClient client) throws InterruptedException {
        Long attempt = attempts.poll(seconds, TimeUnit.SECONDS);
        assertNotNull(attempt, () -> "the client did not connect within " + seconds + " seconds:\n" + client);

        return attempt;
    }

    Subscription awaitSubscription(int seconds, TestClient client) throws InterruptedException {
        Subscription subscription = subscriptions.poll(seconds, TimeUnit.SECONDS);
        assertNotNull(subscription, () -> "the client did not subscribe within " + seconds + " seconds:\n" + client);

        return subscription;
    }

    JSONObject awaitResponse(int seconds, TestClient client) throws InterruptedException {
        return awaitResponse(responses, seconds, client);
    }

    /* Returns the next heartbeat reply that answers no heartbeat */
    JSONObject awaitEarlyReply(int seconds, TestClient client) throws InterruptedException {
        return awaitResponse(earlyReplies, seconds, client);
    }

    private static JSONObject awaitResponse(BlockingQueue<JSONObject> queue, int seconds, TestClient client)
            throws InterruptedException {
        JSONObject response = queue.poll(seconds, TimeUnit.SECONDS);
        assertNotNull(response, () -> "the client did not respond within " + seconds + " seconds:\n" + client);

        return response;
    }

    void assertNoSubscription(int millis, TestClient client) throws InterruptedException {
        assertNull(subscriptions.poll(millis, TimeUnit.MILLISECONDS), () -> "the client subscribed again:\n" + client);
    }

    /* Waits long enough for a second reconnect to show up */
    void assertStaysAtOneConnection(TestClient client) throws InterruptedException {
        assertNoSubscription(4000, client);
        assertEquals(1, connections.size(), () -> "open connections:\n" + client);
    }

    private void acceptConnections() {
        while (!socket.isClosed()) {
            try {
                Socket accepted = socket.accept();
                startDaemon(() -> serve(accepted));
            }
            catch (IOException e) {
                /* The server was closed */
            }
        }
    }

    private static void startDaemon(Runnable task) {
        Thread thread = new Thread(task);
        thread.setDaemon(true);
        thread.start();
    }

    private void serve(Socket accepted) {
        try (Connection connection = new Connection(accepted)) {
            connections.add(connection);

            if (!connection.acceptHandshake(attempts, refusals, refusing)) {
                return;
            }

            String message;

            while ((message = connection.receive()) != null) {
                JSONObject payload = new JSONObject(message);

                if (payload.optString("method").equals("subscribe")) {
                    subscriptions.add(new Subscription(connection, payload));
                }
                else if (payload.get("id").equals(JSONObject.NULL)) {
                    earlyReplies.add(payload);
                }
                else {
                    responses.add(payload);
                }
            }
        }
        catch (IOException e) {
            /* The connection ended, by either side */
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();

        for (Connection connection : connections) {
            connection.close();
        }
    }

    private class Connection implements AutoCloseable {
        private static final int TEXT = 1;
        private static final int CLOSE = 8;

        private final Socket socket;
        private final DataInputStream input;
        private final DataOutputStream output;

        Connection(Socket socket) throws IOException {
            this.socket = socket;
            this.input = new DataInputStream(socket.getInputStream());
            this.output = new DataOutputStream(socket.getOutputStream());
        }

        boolean acceptHandshake(Queue<Long> attempts, Queue<String> refusals, boolean refusing) throws IOException {
            String request = readLine();
            Map<String, String> headers = new HashMap<>();
            String line;

            while (!(line = readLine()).isEmpty()) {
                String[] header = line.split(":", 2);
                headers.put(header[0].trim().toLowerCase(), header[1].trim());
            }

            attempts.add(System.nanoTime());
            String refusal = refusing ? "503 Service Unavailable" : refusals.poll();

            if (!request.startsWith("GET /api/ss/events ") || !API_KEY.equals(headers.get("x-ssapi-key"))) {
                refusal = "400 Bad Request";
            }

            if (NO_ANSWER.equals(refusal)) {
                /* Returns once the client gives up */
                input.read();
                return false;
            }

            if (refusal != null) {
                output.write(("HTTP/1.1 " + refusal + "\r\nContent-Length: 0\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                return false;
            }

            output.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Accept: " + acceptKey(headers.get("sec-websocket-key"))
                    + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));

            return true;
        }

        /* The answer RFC 6455 asks for, with its fixed GUID */
        private static String acceptKey(String key) {
            try {
                return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                        .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
            }
            catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }

        private String readLine() throws IOException {
            StringBuilder line = new StringBuilder();
            int next;

            while ((next = input.readUnsignedByte()) != '\n') {
                if (next != '\r') {
                    line.append((char) next);
                }
            }

            return line.toString();
        }

        /* Returns the next text message, or null once the client closes */
        String receive() throws IOException {
            ByteArrayOutputStream message = new ByteArrayOutputStream();

            while (true) {
                int first = input.readUnsignedByte();
                int length = input.readUnsignedByte() & 0x7f;

                if (length == 126) {
                    length = input.readUnsignedShort();
                }
                else if (length == 127) {
                    length = Math.toIntExact(input.readLong());
                }

                byte[] mask = input.readNBytes(4);
                byte[] payload = new byte[length];
                input.readFully(payload);

                for (int i = 0; i < length; i++) {
                    payload[i] ^= mask[i % 4];
                }

                if ((first & 0x0f) == CLOSE) {
                    send(CLOSE, payload);
                    return null;
                }

                message.write(payload);

                /* The top bit marks the last frame of a message */
                if ((first & 0x80) != 0) {
                    return message.toString(StandardCharsets.UTF_8);
                }
            }
        }

        void send(String message) {
            try {
                send(TEXT, message.getBytes(StandardCharsets.UTF_8));
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        private synchronized void send(int opcode, byte[] payload) throws IOException {
            output.write(frame(opcode, payload));
        }

        /* Sends one frame in parts of about the same size, with a wait before each part after the first */
        synchronized void sendSlowly(String message, int parts, int millis) throws Exception {
            byte[] frame = frame(TEXT, message.getBytes(StandardCharsets.UTF_8));

            for (int i = 0; i < parts; i++) {
                if (i > 0) {
                    Thread.sleep(millis);
                }

                int start = frame.length * i / parts;
                output.write(frame, start, frame.length * (i + 1) / parts - start);
            }
        }

        private static byte[] frame(int opcode, byte[] payload) throws IOException {
            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            DataOutputStream data = new DataOutputStream(frame);
            data.writeByte(0x80 | opcode);

            if (payload.length < 126) {
                data.writeByte(payload.length);
            }
            else {
                data.writeByte(126);
                data.writeShort(payload.length);
            }

            data.write(payload);

            return frame.toByteArray();
        }

        @Override
        public void close() throws IOException {
            connections.remove(this);
            socket.close();
        }
    }

    /* A subscribe request, and the connection it came in on */
    static class Subscription {
        final JSONArray events;
        final String from;

        /* From System.nanoTime() */
        final long receivedAt = System.nanoTime();
        private final Connection connection;
        private final String id;

        private Subscription(Connection connection, JSONObject request) {
            this.connection = connection;
            this.id = request.getString("id");
            this.events = request.getJSONObject("params").getJSONArray("events");
            this.from = request.getJSONObject("params").getString("from");
        }

        void accept() {
            answer("result", events);
        }

        void answer(String key, Object value) {
            connection.send(new JSONObject().put("jsonrpc", "2.0").put("id", id).put(key, value).toString());
        }

        void sendHeartbeat(String heartbeatId) {
            connection.send(new JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("method", "heartbeat")
                    .put("id", heartbeatId)
                    .toString());
        }

        /* Refuses the subscription */
        void refuse(int code) {
            answer("error", new JSONObject().put("code", code).put("message", "refused"));
        }

        boolean isOnConnectionOf(Subscription other) {
            return connection == other.connection;
        }

        void sendEvent(JSONObject params) {
            sendEvent("vulnerability-created", params);
        }

        /* Sends an event that only its name tells apart from others */
        void sendNamed(String name) {
            sendEvent(new JSONObject().put("timestamp", "2024-01-02T00:00:00.000Z").put("name", name));
        }

        void sendEvent(String method, JSONObject params) {
            connection.send(eventMessage(method, params));
        }

        /* As on a slow link. Returns once the whole event is sent. */
        void sendEventSlowly(JSONObject params, int parts, int millis) throws Exception {
            connection.sendSlowly(eventMessage("vulnerability-created", params), parts, millis);
        }

        private static String eventMessage(String method, JSONObject params) {
            return new JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("method", method)
                    .put("params", params)
                    .toString();
        }

        /* For messages that JSONObject cannot build */
        void sendText(String message) {
            connection.send(message);
        }

        /* Closes the connection as the server does when it gives a reason */
        void close(int code, String reason) throws IOException {
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            payload.write(code >> 8);
            payload.write(code);
            payload.writeBytes(reason.getBytes(StandardCharsets.UTF_8));
            connection.send(Connection.CLOSE, payload.toByteArray());
        }

        /* Ends the connection without a close frame, as a network failure does */
        void drop() throws IOException {
            connection.close();
        }
    }
}
