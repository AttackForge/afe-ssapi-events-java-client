package com.attackforge;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.ResolverStyle;
import java.time.temporal.TemporalAccessor;
import java.util.*;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.Collectors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class App {
    /* Times are in milliseconds. The tests change these constants, so keep each one a plain number. */

    /* How long before the latest event the replay starts, because one with an earlier timestamp can be */
    /* published after it */
    private static final int REPLAY_OVERLAP = 600000;

    /* The most events to remember of each type, apart from those that a replay would include */
    private static final int MAX_HANDLED_EVENTS = 1000;

    /* The client stops reading while this many events wait to be handled, or a long replay could use up the memory */
    private static final int MAX_WAITING_EVENTS = 1000;

    /* How long connecting can take, the handshake included, before the client tries again */
    private static final int CONNECT_TIMEOUT = 30000;

    /* How long a subscribe request can go without an answer before the client connects again. Counts from when an */
    /* event, or a part of one, last arrived if that is later. */
    private static final int SUBSCRIBE_TIMEOUT = 30000;

    /* How long a connection can go without any data. The server sends a heartbeat every 25 seconds by default. */
    private static final int HEARTBEAT_TIMEOUT = 31000;

    /* How long after the last heartbeat reply to send another one, without a heartbeat to answer. The server closes a */
    /* connection that has not replied by the time its next heartbeat is due, but its heartbeats wait behind the */
    /* events that it sent before them. The client cannot see that they do, so it always sends these. */
    private static final int EARLY_REPLY_INTERVAL = 10000;

    /* Reconnecting restores event types that the server stopped sending while access to them was lost. Subscribing */
    /* again on the same connection would not end a replay under way, whose events would then arrive twice. */
    private static final int RECONNECT_INTERVAL = 3600000;

    /* The wait before trying again, which doubles with each failure in a row */
    private static final int RECONNECT_DELAY = 1000;
    private static final int MAX_RECONNECT_DELAY = 60000;

    /* How long to wait after a 401. The server refused the API key, but can accept it again, for example once its */
    /* owner is active again. Older servers also answer 401 when they could not read the key. */
    private static final int UNAUTHORIZED_DELAY = 300000;

    /* Errors that can pass: an internal error, a server error, and no access to any event. Others mean that the */
    /* request itself is wrong. */
    private static final Set<Integer> TEMPORARY_ERRORS = Set.of(-32603, -32000, -32001);

    private static final Path STORAGE = Path.of(".replay_timestamp");
    private static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSX").withZone(ZoneOffset.UTC);

    /* ISO_DATE_TIME does not accept every offset that ISO 8601 allows. Lenient parsing takes this one as +10, +1000 */
    /* and +10:00. */
    private static final DateTimeFormatter ISO_8601 = new DateTimeFormatterBuilder()
            .append(DateTimeFormatter.ISO_LOCAL_DATE_TIME)
            .optionalStart()
            .parseLenient()
            .appendOffset("+HH", "Z")
            .toFormatter(Locale.ROOT)
            .withResolverStyle(ResolverStyle.STRICT);

    /* The replay of each event type. One position for all types would lose events of a type that the server stops */
    /* sending for a time. The stored copy is read only when the client starts. */
    private static final Map<String, Replay> replays = new LinkedHashMap<>();

    /* Whether .replay_timestamp holds the replay of every event type */
    private static boolean replaysStored = false;

    /* Failures of each event since it last succeeded, by its hash, with the last to fail at the end. Counted for */
    /* each, because events of two types that both fail take turns. */
    private static final Map<String, Failure> failures = new LinkedHashMap<>();

    /* Connections in a row that failed, or ended before every subscribe request had an answer */
    private static int failedConnections = 0;

    /* Whether notification() is running */
    private static volatile boolean handling = false;

    private record Event(String method, JSONObject params) {}

    /* The time is null when the event has no valid timestamp */
    private record Failure(String type, Long time, int count) {}

    private static class Replay {
        /* Where the replay starts on the next subscribe */
        private long from;

        /* Hashes and times of the last events handled, because a replay includes events already handled */
        private final Map<String, Long> handledEvents = new LinkedHashMap<>();

        private Replay(long from) {
            this.from = from;
        }
    }

    private static void notification(String method, JSONObject params) {
        System.out.format("method: %s%n", method);

        if (params != null) {
            System.out.println("params:");
            System.out.println(params.toString(2));
        }

        /* ENTER YOUR INTEGRATION CODE HERE */
        /* method contains the event type e.g. vulnerability-created */
        /* params contains the event body e.g. JSON object with timestamp & vulnerability details */
    }

    public static void main(String[] args) throws InterruptedException {
        checkEnvironment();
        loadReplays();

        /* connect() returns when the connection has ended and its events are handled, so there is only ever one */
        /* connection, and everything about replays is done by this thread */
        while (true) {
            long retryAt = connect();
            Thread.sleep(Math.max(retryAt - monotonicTime(), 0));
        }
    }

    private static void checkEnvironment() {
        for (String name : List.of("HOSTNAME", "EVENTS", "X_SSAPI_KEY")) {
            if (System.getenv(name) == null) {
                System.out.format("Environment variable %s is undefined%n", name);
                System.exit(1);
            }
        }

        /* The error for a header that is not valid includes its value, so the key would end up in the output */
        if (!apiKey().matches("[!-~]+")) {
            System.out.println("Environment variable X_SSAPI_KEY is not a valid API key");
            System.exit(1);
        }

        if (eventTypes().isEmpty()) {
            System.out.println("Environment variable EVENTS has no event types");
            System.exit(1);
        }

        if (startFrom() != null && parseTimestamp(startFrom()) == null) {
            System.out.format("Environment variable FROM is not a valid ISO 8601 timestamp: %s%n", startFrom());
            System.exit(1);
        }
    }

    /* A key read from a file can end with a line break */
    private static String apiKey() {
        return System.getenv("X_SSAPI_KEY").trim();
    }

    private static List<String> eventTypes() {
        return Arrays.stream(System.getenv("EVENTS").split(","))
                .map(String::trim)
                .filter(type -> !type.isEmpty())
                .toList();
    }

    /* FROM, or null when it is not set */
    private static String startFrom() {
        String from = System.getenv("FROM");

        return from == null || from.isBlank() ? null : from.trim();
    }

    /* Returns the earliest time to connect again */
    private static long connect() throws InterruptedException {
        String port = "443";

        if (System.getenv("PORT") != null) {
            port = System.getenv("PORT");
        }

        Connection connection = new Connection();

        try {
            System.out.print("Connecting...");

            /* Uncomment the following to trust self-signed certificated - perform at your own risk */
            //SSLContext sc = getVeryTrustingSSLContext();

            //if (sc == null) {
            //    System.out.println("Failed to created SSLContext");
            //    System.exit(1);
            //}

            //HttpClient.newBuilder()
            //        .sslContext(sc)
            //        .build()
            //        .newWebSocketBuilder()
            //        .connectTimeout(Duration.ofMillis(CONNECT_TIMEOUT))
            //        .header("X-SSAPI-KEY", apiKey())
            //        .buildAsync(new URI(String.format("wss://%s:%s/api/ss/events", System.getenv("HOSTNAME"), port)), connection)
            //        .get();

            /* The following verifies the certificate of the server. Comment it out only when using the block above instead */
            HttpClient.newHttpClient()
                    .newWebSocketBuilder()
                    .connectTimeout(Duration.ofMillis(CONNECT_TIMEOUT))
                    .header("X-SSAPI-KEY", apiKey())
                    .buildAsync(new URI(String.format("wss://%s:%s/api/ss/events", System.getenv("HOSTNAME"), port)), connection)
                    .get();

            System.out.println("success");
            connection.subscribe(subscribeRequests());
        }
        catch (Exception e) {
            System.out.println("failed");
            connection.drop();

            if (e.getCause() instanceof WebSocketHandshakeException refusal) {
                connectionRefused(connection, refusal.getResponse().statusCode());
            }
            else {
                System.out.println(e.getCause() != null ? e.getCause() : e);
            }
        }

        /* Events that arrive before every request is answered wait in the queue */
        connection.subscribed.join();

        Event event;

        while ((event = connection.nextEvent()) != Connection.END) {
            handleEvent(connection, event);
        }

        if (connection.exitReason != null) {
            System.out.println(connection.exitReason);
            System.exit(1);
        }

        failedConnections = connection.answered ? 0 : failedConnections + 1;

        return Math.max(connection.retryAt, connection.endedAt + retryDelay(Math.max(failedConnections, 1)));
    }

    private static void connectionRefused(Connection connection, int status) {
        System.out.format("The server refused the connection with status %d%n", status);

        if (status == 403) {
            connection.exitReason = "Trying again does not help until the cause is fixed - exiting";
        }
        else if (status == 401) {
            System.out.format("Check X_SSAPI_KEY - trying again in %d s%n", UNAUTHORIZED_DELAY / 1000);
            connection.retryAt = monotonicTime() + UNAUTHORIZED_DELAY;
        }
    }

    /* Doubles with each failure in a row */
    private static int retryDelay(int count) {
        return Math.min(RECONNECT_DELAY << Math.min(count - 1, 10), MAX_RECONNECT_DELAY);
    }

    /* For waits, because a change of the clock does not affect it */
    private static long monotonicTime() {
        return System.nanoTime() / 1000000;
    }

    private static SSLContext getVeryTrustingSSLContext() {
        // Create a trust manager that does not validate certificate chains
        TrustManager[] trustAllCerts = new TrustManager[] {
            new X509TrustManager() {
                public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                    return null;
                }
                public void checkClientTrusted(
                        java.security.cert.X509Certificate[] certs, String authType) {
                }
                public void checkServerTrusted(
                        java.security.cert.X509Certificate[] certs, String authType) {
                }
            }
        };

        // Install the all-trusting trust manager
        try {
            SSLContext sc = SSLContext.getInstance("SSL");
            sc.init(null, trustAllCerts, new java.security.SecureRandom());

            return sc;
        }
        catch (Exception e) {
            return null;
        }
    }

    /* One connection to the server. Its methods run on the threads of the WebSocket and of the timer, so nothing in */
    /* them may block. Events only go into the queue here. */
    private static class Connection implements WebSocket.Listener {
        /* Comes last in the queue, once the connection has ended */
        private static final Event END = new Event(null, null);

        private final BlockingQueue<Event> events = new LinkedBlockingQueue<>();
        private final Map<String, PendingRequest> pendingRequests = new HashMap<>();

        /* Completes once every subscribe request is answered, or the connection has ended */
        private final CompletableFuture<Void> subscribed = new CompletableFuture<>();

        /* A daemon, so that the process ends if the main thread does */
        private final Timer timer = new Timer(true);
        private TimerTask earlyReply = null;

        /* When data last arrived, also when that was only a part of a message */
        private volatile long receivedAt = 0;

        /* When an event, or a part of one, last arrived */
        private volatile long eventReceivedAt = Long.MIN_VALUE;

        private volatile WebSocket webSocket = null;
        private CompletableFuture<?> lastSend = CompletableFuture.completedFuture(null);
        private StringBuilder text = new StringBuilder();
        private int unanswered = 0;
        private boolean ended = false;

        /* Whether the next message is still to be asked for */
        private volatile boolean paused = false;

        /* Read by the main thread once the connection has ended */
        private volatile boolean answered = false;
        private volatile long endedAt = 0;

        /* Set when trying again does not help */
        private volatile String exitReason = null;

        /* The earliest time to connect again. Used by the main thread only, as is eventFailed. */
        private long retryAt = Long.MIN_VALUE;

        /* Set when an event failed, so that those after it wait for its replay */
        private boolean eventFailed = false;

        @Override
        public void onOpen(WebSocket webSocket) {
            this.webSocket = webSocket;
            receivedAt = monotonicTime();
            schedule(HEARTBEAT_TIMEOUT, this::checkHeartbeat);
            scheduleEarlyReply();

            schedule(RECONNECT_INTERVAL, () -> {
                System.out.println("Reconnecting, to receive event types that access was restored to");
                drop();
            });

            webSocket.request(1);
        }

        @Override
        public CompletionStage<?> onText(WebSocket webSocket, CharSequence message, boolean last) {
            receivedAt = monotonicTime();
            text.append(message);

            if (last) {
                processCompleteTextMessage(text.toString());
                text = new StringBuilder();
            }
            else {
                /* Only an event is large enough to arrive in parts */
                eventReceivedAt = receivedAt;
            }

            paused = true;
            resume();
            return null;
        }

        private Event nextEvent() throws InterruptedException {
            Event event = events.take();
            resume();

            return event;
        }

        /* Asks for the next message, unless too many events wait. Not before every subscribe request is answered: */
        /* no event is handled until then, and an answer can come after the events. */
        private synchronized void resume() {
            if (paused && (events.size() < MAX_WAITING_EVENTS || !subscribed.isDone())) {
                paused = false;
                webSocket.request(1);
            }
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            System.out.println("Connection closed");

            if (statusCode == 1008) {
                exit(String.format("The server closed the connection: %s%n"
                        + "Trying again does not help until the cause is fixed - exiting", reason));
            }

            end();
            return null;
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            System.out.println(error);
            drop();
        }

        /* Ends the connection without waiting for the server */
        private void drop() {
            if (webSocket != null) {
                webSocket.abort();
            }

            end();
        }

        private synchronized void end() {
            if (ended) {
                return;
            }

            if (handling) {
                System.out.println("Waiting for notification() to finish before reconnecting");
            }

            ended = true;
            endedAt = monotonicTime();
            timer.cancel();
            events.add(END);
            subscribed.complete(null);
        }

        /* The main thread exits, once the events already received are handled */
        private synchronized void exit(String reason) {
            if (!ended) {
                exitReason = reason;
            }
        }

        private synchronized TimerTask schedule(int delay, Runnable action) {
            TimerTask task = new TimerTask() {
                @Override
                public void run() {
                    action.run();
                }
            };

            if (!ended) {
                timer.schedule(task, delay);
            }

            return task;
        }

        /* Any data shows that the server is there. A heartbeat cannot arrive during a large event, or before the */
        /* events that the server sent ahead of it, which can take longer than the timeout on a slow link. */
        private void checkHeartbeat() {
            long remaining = receivedAt + HEARTBEAT_TIMEOUT - monotonicTime();

            if (remaining > 0) {
                schedule((int) remaining, this::checkHeartbeat);
                return;
            }

            /* While paused, the client does not read heartbeats either. The replay has the events not read. */
            System.out.println(paused
                    ? "Too many events are waiting - reconnecting once they are handled"
                    : "Heartbeat not received");
            drop();
        }

        private synchronized void replyToHeartbeat(Object id) {
            JSONObject response = new JSONObject();
            response.put("jsonrpc", "2.0");
            response.put("result", ZonedDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
            response.put("id", id);

            send(response);
            scheduleEarlyReply();
        }

        /* The server takes a reply with any id. This one answers no heartbeat in particular. */
        private synchronized void scheduleEarlyReply() {
            if (earlyReply != null) {
                earlyReply.cancel();
            }

            earlyReply = schedule(EARLY_REPLY_INTERVAL, () -> replyToHeartbeat(JSONObject.NULL));
        }

        /* One at a time, because the WebSocket refuses a message while it is still sending another */
        private synchronized void send(JSONObject message) {
            lastSend = lastSend.thenCompose(previous -> webSocket.sendText(message.toString(), true));

            lastSend.whenComplete((result, error) -> {
                if (error != null) {
                    drop();
                }
            });
        }

        private synchronized void queueEvent(Event event) {
            eventReceivedAt = receivedAt;

            if (!ended) {
                events.add(event);
            }
        }

        private void processCompleteTextMessage(String message) {
            try {
                JSONObject payload = new JSONObject(message);

                if (payload.optString("jsonrpc").equals("2.0")) {
                    if (payload.has("method") && !payload.has("id")) {
                        queueEvent(new Event(payload.getString("method"), payload.optJSONObject("params")));
                    }
                    else if (payload.has("method") && payload.has("id")) {
                        if (payload.getString("method").equals("heartbeat")) {
                            replyToHeartbeat(payload.getString("id"));
                        }
                    }
                    else if (payload.has("id") && (payload.has("result") || payload.has("error"))) {
                        processAnswer(payload);
                    }
                }
            }
            catch (JSONException e) {
                System.out.println("error parsing message");
                System.out.println(e);
            }
        }

        private synchronized void subscribe(List<PendingRequest> requests) {
            /* Set first, so that an early answer is not taken for the last one */
            unanswered = requests.size();
            requests.forEach(this::sendSubscription);
        }

        private synchronized void sendSubscription(PendingRequest pendingRequest) {
            String requestId = UUID.randomUUID().toString();

            JSONObject params = new JSONObject();
            params.put("events", pendingRequest.events);
            params.put("from", pendingRequest.from);

            JSONObject request = new JSONObject();
            request.put("jsonrpc", "2.0");
            request.put("method", "subscribe");
            request.put("params", params);
            request.put("id", requestId);

            /* The server answers without waiting for a replay to end, so a long one does not use up this time */
            long sentAt = monotonicTime();
            pendingRequest.timeout = schedule(SUBSCRIBE_TIMEOUT, () -> checkSubscription(requestId, sentAt));

            pendingRequests.put(requestId, pendingRequest);
            send(request);
        }

        /* The answer waits behind the events that the server sent before it, which can take longer than the timeout */
        /* on a slow link. Heartbeats do not count, or a request that the server never answers would go unnoticed. */
        /* While events keep arriving, it does until RECONNECT_INTERVAL has passed: a limit on the whole wait */
        /* would drop a connection that is only slow, and the replay would start over each time. */
        private synchronized void checkSubscription(String requestId, long sentAt) {
            PendingRequest pendingRequest = pendingRequests.get(requestId);

            /* The answer can arrive just as the time runs out */
            if (pendingRequest == null) {
                return;
            }

            long remaining = Math.max(sentAt, eventReceivedAt) + SUBSCRIBE_TIMEOUT - monotonicTime();

            if (remaining > 0) {
                pendingRequest.timeout = schedule((int) remaining, () -> checkSubscription(requestId, sentAt));
                return;
            }

            System.out.format("Subscription request %s timed out - reconnecting%n", requestId);
            drop();
        }

        private synchronized void processAnswer(JSONObject answer) {
            String requestId = answer.optString("id");
            PendingRequest pendingRequest = pendingRequests.remove(requestId);

            if (pendingRequest == null || ended) {
                return;
            }

            pendingRequest.timeout.cancel();

            if (answer.has("result")) {
                JSONArray subscribedEvents = answer.optJSONArray("result");

                if (subscribedEvents == null) {
                    exit(String.format("Subscription request %s failed with unexpected response - exiting", requestId));
                    drop();
                    return;
                }

                System.out.format("Subscribed to the following events: %s%n", subscribedEvents);
            }
            else {
                JSONObject error = answer.optJSONObject("error", new JSONObject());
                System.out.format("Subscription request %s failed%n", requestId);
                System.out.println(error.toString(2));

                if (!TEMPORARY_ERRORS.contains(error.optInt("code"))) {
                    exit("The request is wrong - exiting");
                    drop();
                    return;
                }

                pendingRequest.refusals++;
                int delay = retryDelay(pendingRequest.refusals);
                System.out.format("Trying again in %d s%n", delay / 1000);

                /* The connection stays open, and heartbeats keep arriving, so nothing else shows that there is no */
                /* subscription */
                schedule(delay, () -> sendSubscription(pendingRequest));
            }

            /* A refusal counts as an answer, so that the events of other requests do not wait for this one. The */
            /* later answers to a refused request do not count again. */
            if (!pendingRequest.answered) {
                pendingRequest.answered = true;
                unanswered--;
            }

            if (unanswered == 0) {
                answered = true;
                subscribed.complete(null);
            }
        }
    }

    /* One request for each replay position, with every event type that has it. The server accepts a request when the */
    /* user has access to any event type, even one that is not in it, and leaves the types without access out of the */
    /* result. So losing access to one type does not make its request fail. */
    private static List<PendingRequest> subscribeRequests() {
        Map<Long, List<String>> typesByPosition = new LinkedHashMap<>();
        List<String> wanted = eventTypes();
        Failure failing = null;

        /* An event that keeps failing can depend on one of another type, so its type gets a request of its own. Not */
        /* after one failure, which can be temporary: events that depend on the failed one would then go first. */
        for (Failure failure : failures.values()) {
            if (failure.count > 1 && wanted.contains(failure.type)) {
                failing = failure;
            }
        }

        for (Map.Entry<String, Replay> entry : replays.entrySet()) {
            String type = entry.getKey();

            if (wanted.contains(type) && (failing == null || !type.equals(failing.type))) {
                typesByPosition.computeIfAbsent(entry.getValue().from, from -> new ArrayList<>()).add(type);
            }
        }

        List<PendingRequest> requests = typesByPosition.entrySet().stream()
                .map(entry -> new PendingRequest(entry.getValue(), formatTimestamp(entry.getKey())))
                .collect(Collectors.toCollection(ArrayList::new));

        if (failing != null) {
            /* The server sends the replay of the first request by itself, and merges those of the others in the order */
            /* of their timestamps. So each of the other requests goes first in turn, one after each failure. */
            Collections.rotate(requests, -(failing.count - 2));
            requests.add(new PendingRequest(List.of(failing.type), formatTimestamp(replays.get(failing.type).from)));
        }

        return requests;
    }

    private static void handleEvent(Connection connection, Event event) {
        String method = event.method;
        JSONObject params = event.params;

        /* Read first, because the integration code can change params */
        String timestamp = params != null ? params.optString("timestamp") : "";
        Long time = parseTimestamp(timestamp);
        String hash = hash(event);

        /* The server sends only the event types subscribed to, which all have a replay */
        Replay replay = replays.computeIfAbsent(method, type -> new Replay(System.currentTimeMillis()));
        boolean first = replay.handledEvents.isEmpty();
        long position = replay.from;

        /* The server replays only events later than the replay position, so move it to before this one until it is */
        /* handled */
        if (time != null && time <= position) {
            replay.from = time - 1;

            /* The first event shows that the replay started too late, so others before it can still arrive. Those */
            /* from before FROM are not wanted. */
            if (first) {
                Long start = parseTimestamp(startFrom());
                long earliest = start != null ? Math.max(time - REPLAY_OVERLAP, start) : time - REPLAY_OVERLAP;
                replay.from = Math.min(replay.from, earliest);
            }

            replaysStored = false;
        }

        /* Not stored earlier, because FROM is ignored once a position is stored */
        if (!replaysStored) {
            storeReplays();
        }

        /* An earlier event failed, so this one is replayed after it */
        if (connection.eventFailed) {
            return;
        }

        /* Without a valid timestamp, an equal event can be a new one. The server finds the events to replay by their */
        /* timestamp, so it does not send such an event again. */
        if (time == null || !replay.handledEvents.containsKey(hash)) {
            try {
                handling = true;

                try {
                    notification(method, params);
                }
                finally {
                    handling = false;
                }
            }
            catch (Throwable e) {
                eventFailed(connection, method, time, hash, e);
                return;
            }

            /* Also those of earlier events of the type. They came before this one in the replay, so they no longer */
            /* fail, but can have another hash than when they did. */
            failures.values().removeIf(failure -> failure.type.equals(method)
                    && (failure.time == null || time == null || failure.time <= time));
        }

        if (time == null) {
            if (!timestamp.isEmpty()) {
                System.out.format("Timestamp not stored, unexpected format: %s%n", timestamp);
            }

            return;
        }

        /* The server holds back new events until a replay ends, so this does not pass events still to be replayed. */
        /* Never ends up further back, because the events before the position can be forgotten. Only where the first */
        /* replay starts can move back: it is later than new events when the clock of the client is ahead. */
        /* Not past the present time, or one event with a wrong time would lose the later ones. */
        long newPosition = Math.max(first ? replay.from : position,
                Math.min(time, System.currentTimeMillis()) - REPLAY_OVERLAP);

        if (newPosition != replay.from) {
            replay.from = newPosition;
            replaysStored = false;
        }

        if (!replay.handledEvents.containsKey(hash)) {
            rememberEvent(replay, hash, time);
            replaysStored = false;
        }

        /* Skipping an event of a replay usually changes nothing */
        if (!replaysStored) {
            storeReplays();
        }
    }

    private static void eventFailed(Connection connection, String type, Long time, String hash, Throwable error) {
        /* Removed first, so that it goes to the end */
        Failure previous = failures.remove(hash);
        int count = previous != null ? previous.count + 1 : 1;
        failures.put(hash, new Failure(type, time, count));

        int delay = retryDelay(count);
        System.out.format("error handling event - reconnecting in %d s to replay it%n", delay / 1000);
        error.printStackTrace(System.out);

        connection.eventFailed = true;
        connection.retryAt = monotonicTime() + delay;
        connection.drop();
    }

    /* A replayed event has the same hash, unless the user's access to its fields changed. It is then handled again. */
    /* Comparing only the time and record could drop one of two changes in the same millisecond. */
    private static String hash(Event event) {
        try {
            byte[] content = (event.method + " " + event.params).getBytes(StandardCharsets.UTF_8);

            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(content));
        }
        catch (NoSuchAlgorithmException e) {
            /* Every Java platform has SHA-256 */
            throw new IllegalStateException(e);
        }
    }

    private static void rememberEvent(Replay replay, String hash, long time) {
        replay.handledEvents.put(hash, time);

        /* Forgets the oldest first, but none that is still to come in a replay */
        Iterator<Long> times = replay.handledEvents.values().iterator();

        while (replay.handledEvents.size() > MAX_HANDLED_EVENTS && times.hasNext()) {
            if (times.next() <= replay.from) {
                times.remove();
            }
        }
    }

    /* Returns null when the text is not an ISO 8601 timestamp. One without a time zone is in the local time. */
    private static Long parseTimestamp(String text) {
        if (text == null) {
            return null;
        }

        try {
            /* A date alone is midnight UTC, as in the NodeJS client */
            if (text.length() == 10) {
                return LocalDate.parse(text).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
            }

            TemporalAccessor time = ISO_8601.parseBest(text, ZonedDateTime::from, LocalDateTime::from);

            return time instanceof ZonedDateTime zoned
                    ? zoned.toInstant().toEpochMilli()
                    : ((LocalDateTime) time).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
        }
        catch (DateTimeException | ArithmeticException e) {
            return null;
        }
    }

    private static String formatTimestamp(long time) {
        return TIMESTAMP.format(Instant.ofEpochMilli(time));
    }

    private static void loadReplays() {
        try {
            List<String> lines = new String(Files.readAllBytes(STORAGE), StandardCharsets.UTF_8).trim().lines().toList();

            if (!lines.isEmpty()) {
                loadStoredReplays(lines);

                if (replays.isEmpty()) {
                    System.out.println("Invalid timestamp stored in \".replay_timestamp\"");
                }
            }
        }
        catch (NoSuchFileException e) {
            /* Nothing is stored before the first event */
        }
        catch (IOException e) {
            System.out.println(e);
        }

        replays.forEach((type, replay) ->
                System.out.format("Loaded replay timestamp from storage: %s %s%n", formatTimestamp(replay.from), type));

        /* Also a type added to EVENTS after the others were stored */
        List<String> missing = eventTypes().stream().filter(type -> !replays.containsKey(type)).toList();

        if (missing.isEmpty()) {
            replaysStored = true;
            return;
        }

        /* Earlier than now, because the clock of the client can be ahead of the server's */
        long now = System.currentTimeMillis();
        long start = now - REPLAY_OVERLAP;

        if (startFrom() != null) {
            start = Math.min(parseTimestamp(startFrom()), now);
            System.out.format("Loaded replay timestamp from environment: %s %s%n", formatTimestamp(start), missing);
        }

        for (String type : missing) {
            replays.put(type, new Replay(start));
        }
    }

    /* Each line has a time and an event type, with a hash between them when it is of a handled event */
    private static void loadStoredReplays(List<String> lines) {
        long now = System.currentTimeMillis();
        Long shared = parseTimestamp(lines.get(0).trim());

        /* Earlier versions stored one timestamp for all event types */
        if (shared != null) {
            eventTypes().forEach(type -> replays.put(type, new Replay(Math.min(shared, now))));
            return;
        }

        for (String line : lines) {
            String[] fields = line.trim().split(" ");
            Long time = parseTimestamp(fields[0]);
            String type = fields[fields.length - 1];

            if (time != null && fields.length == 2) {
                replays.put(type, new Replay(time));
            }
            else if (time != null && fields.length == 3 && replays.containsKey(type)) {
                replays.get(type).handledEvents.put(fields[1], time);
            }
        }

        /* A position that comes from a handled event is right, even when it is past the present time: the clock of */
        /* the client is then behind. Moved back, events already handled would be handled again. */
        for (Replay replay : replays.values()) {
            if (replay.handledEvents.isEmpty()) {
                replay.from = Math.min(replay.from, now);
            }
        }
    }

    /* Writes everything each time, to stay simple */
    private static void storeReplays() {
        List<String> lines = new ArrayList<>();

        /* The positions go first, because a write that is cut short loses the end */
        replays.forEach((type, replay) -> lines.add(formatTimestamp(replay.from) + " " + type));

        /* The replay includes the events handled after the position, so a restarted client has to skip them */
        replays.forEach((type, replay) -> replay.handledEvents.forEach((hash, time) -> {
            if (time > replay.from) {
                lines.add(formatTimestamp(time) + " " + hash + " " + type);
            }
        }));

        byte[] content = String.join("\n", lines).getBytes(StandardCharsets.UTF_8);
        replaysStored = false;

        /* Not emptied first, so that a failed write leaves the stored positions as they were */
        try (FileChannel file = FileChannel.open(STORAGE, StandardOpenOption.WRITE, StandardOpenOption.CREATE)) {
            /* Spaces cover the rest of longer content, and are ignored when it is loaded if they cannot be cut off */
            byte[] padded = Arrays.copyOf(content, (int) Math.max(content.length, file.size()));
            Arrays.fill(padded, content.length, padded.length, (byte) ' ');
            ByteBuffer buffer = ByteBuffer.wrap(padded);

            while (buffer.hasRemaining()) {
                file.write(buffer);
            }

            file.force(true);
            file.truncate(content.length);
            replaysStored = true;
        }
        catch (IOException e) {
            System.out.println(e);
        }
    }
}
