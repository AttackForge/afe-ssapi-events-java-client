package com.attackforge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.attackforge.MockServer.Subscription;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AppTest {
    private static final String FIRST = "2024-01-01T00:00:00.000Z";
    private static final String SECOND = "2024-01-02T00:00:00.000Z";

    /* Seconds allowed for the client to start, which is slow on a busy machine */
    private static final int STARTED = 60;

    /* Less than 31, or the heartbeat timeout would hide a client that did not exit or reconnect when it should */
    private static final int SOON = 25;

    /* Allows for the 31 seconds after which the client gives up on a silent connection */
    private static final int AFTER_HEARTBEAT_TIMEOUT = 31 + SOON;

    @TempDir
    static Path shared;

    private static TestCertificate certificate;
    private static Path classes;

    @TempDir
    Path directory;

    private MockServer server;
    private TestClient client;

    @BeforeAll
    static void prepare() throws Exception {
        certificate = new TestCertificate(shared);
        classes = Files.createDirectory(shared.resolve("classes"));
        TestClient.compile(classes);
    }

    @BeforeEach
    void startServer() throws Exception {
        server = new MockServer(certificate);
    }

    @AfterEach
    void stop() throws Exception {
        try {
            if (client != null) {
                client.close();
            }
        }
        finally {
            server.close();
        }
    }

    /* Returns the client's first subscription, still to be answered */
    private Subscription startClient(Map<String, String> environment) throws Exception {
        client = new TestClient(classes, certificate, server, directory, environment);

        return awaitSubscription(STARTED);
    }

    private Subscription startClient() throws Exception {
        return startClient(Map.of());
    }

    private Subscription awaitSubscription(int seconds) throws Exception {
        return server.awaitSubscription(seconds, client);
    }

    private Subscription accept(Subscription subscription) throws Exception {
        subscription.accept();
        client.awaitOutput("Subscribed to the following events", SOON);

        return subscription;
    }

    private static JSONObject event(String timestamp) {
        return new JSONObject().put("timestamp", timestamp);
    }

    private Path replayTimestamp() {
        return directory.resolve(".replay_timestamp");
    }

    @Test
    void subscribesAndStoresTheTimestampOfAHandledEvent() throws Exception {
        Subscription subscription = accept(startClient(Map.of("FROM", FIRST)));

        assertEquals(List.of("vulnerability-created", "vulnerability-updated"), subscription.events.toList());
        assertEquals(FIRST, subscription.from);

        subscription.sendEvent(event(SECOND));
        client.awaitOutput("handled vulnerability-created " + SECOND, SOON);
        subscription.drop();

        assertEquals(SECOND, awaitSubscription(SOON).from);
        assertEquals(SECOND, Files.readString(replayTimestamp()));
    }

    @Test
    void replaysFromTheStoredTimestampAfterARestart() throws Exception {
        Files.writeString(replayTimestamp(), SECOND);

        assertEquals(SECOND, startClient(Map.of("FROM", FIRST)).from);
    }

    @Test
    void answersAHeartbeat() throws Exception {
        accept(startClient()).sendHeartbeat("heartbeat-1");

        JSONObject response = server.awaitResponse(SOON, client);
        assertEquals("heartbeat-1", response.getString("id"));
        assertTrue(response.has("result"));
    }

    @Test
    void exitsWhenTheSubscriptionIsRejected() throws Exception {
        startClient().answer("error", new JSONObject().put("code", -32000).put("message", "no access"));

        client.assertExits(SOON);
        assertEquals(1, client.count("no access"));
    }

    @Test
    void exitsOnAnUnexpectedResponse() throws Exception {
        startClient().answer("result", new JSONObject().put("unexpected", true));

        client.assertExits(SOON);
        assertEquals(1, client.count("failed with unexpected response"));
    }

    @Test
    void exitsWhenTheFirstSubscriptionIsNotAnswered() throws Exception {
        startClient();

        client.assertExits(SOON);
        assertEquals(1, client.count("timed out"));
    }

    @Test
    void exitsWhenTheSubscriptionOfAReconnectIsNotAnswered() throws Exception {
        accept(startClient()).drop();
        awaitSubscription(SOON);

        client.assertExits(SOON);
        assertEquals(1, client.count("timed out"));
    }

    @Test
    void replacesAConnectionThatDropsBeforeTheSubscriptionIsAnswered() throws Exception {
        startClient().drop();

        accept(awaitSubscription(SOON));
        /* Longer than the 5 seconds allowed for the answer that never came */
        Thread.sleep(3000);
        server.assertStaysAtOneConnection(client);
    }

    @Test
    void replacesAConnectionThatMissesItsHeartbeat() throws Exception {
        accept(startClient());

        awaitSubscription(AFTER_HEARTBEAT_TIMEOUT).accept();
        assertEquals(1, client.count("Heartbeat not received"));
        server.assertStaysAtOneConnection(client);
    }

    @Test
    void reconnectsOnceAfterAnOutageLongerThanTheHeartbeatTimeout() throws Exception {
        Subscription subscription = accept(startClient());

        server.refuseConnections(true);
        subscription.drop();
        Thread.sleep(33000);
        server.refuseConnections(false);

        awaitSubscription(SOON).accept();
        server.assertStaysAtOneConnection(client);
        assertEquals(0, client.count("Heartbeat not received"));
    }

    @Test
    void replaysFromTheStartTimeWhenTheStoredTimestampIsEmpty() throws Exception {
        Files.createFile(replayTimestamp());
        Instant before = Instant.now();
        Instant from = OffsetDateTime.parse(startClient().from).toInstant();

        assertFalse(from.isBefore(before), from + " is before the client started, at " + before);
        assertTrue(Duration.between(before, from).toSeconds() < STARTED, from + " is long after " + before);
    }

    @Test
    void remembersTheTimestampWhenItCannotBeWritten() throws Exception {
        /* A directory in its place, since a read-only file does not stop root */
        Files.createDirectory(replayTimestamp());
        Subscription subscription = accept(startClient());

        subscription.sendEvent(event(FIRST));
        client.awaitOutput("handled vulnerability-created " + FIRST, SOON);
        subscription.drop();

        assertEquals(FIRST, awaitSubscription(SOON).from);
    }

    @Test
    void keepsTheLastTimestampWhenAnEventHasOneOfAnotherLength() throws Exception {
        Subscription subscription = accept(startClient());

        subscription.sendEvent(event(FIRST));
        subscription.sendEvent(event("2024-01-02T00:00:00Z"));
        client.awaitOutput("Timestamp not stored, unexpected format: 2024-01-02T00:00:00Z", SOON);
        subscription.drop();

        assertEquals(FIRST, awaitSubscription(SOON).from);
        assertEquals(FIRST, Files.readString(replayTimestamp()));
    }

    @Test
    void staysConnectedAfterAMessageNestedTooDeeplyToParse() throws Exception {
        Subscription subscription = accept(startClient());

        subscription.sendText("{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":{\"nested\":"
                + "[".repeat(30000) + "]".repeat(30000) + "}}");
        client.awaitOutput("error parsing message", SOON);

        subscription.sendEvent(event(FIRST));
        client.awaitOutput("handled vulnerability-created " + FIRST, SOON);
        server.assertStaysAtOneConnection(client);
    }

    @ParameterizedTest
    @ValueSource(strings = {"throw", "throw-json"})
    void replaysAnEventWhoseHandlerThrows(String action) throws Exception {
        accept(startClient(Map.of("FROM", FIRST))).sendEvent(event(SECOND).put("action", action));

        Subscription next = awaitSubscription(SOON);
        assertEquals(FIRST, next.from);
        assertFalse(Files.exists(replayTimestamp()), "the timestamp was stored before the event was handled");

        next.accept();
        next.sendEvent(event(SECOND).put("action", action));
        client.awaitOutput("handled vulnerability-created " + SECOND, SOON);
        next.drop();

        assertEquals(SECOND, awaitSubscription(SOON).from);
    }

    @Test
    void doesNotReplayAnEventWhoseHandlerOutlastsTheHeartbeatTimeout() throws Exception {
        accept(startClient(Map.of("FROM", FIRST))).sendEvent(event(SECOND).put("action", "sleep").put("millis", 40000));

        client.awaitOutput("Waiting for notification() to finish before reconnecting", AFTER_HEARTBEAT_TIMEOUT);
        assertEquals(0, client.count("handled vulnerability-created"));

        assertEquals(SECOND, awaitSubscription(SOON).from);
        assertEquals(1, client.count("handling vulnerability-created"));
    }
}
