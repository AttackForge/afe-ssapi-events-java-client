package com.attackforge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.attackforge.MockServer.Subscription;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AppTest {
    private static final String CREATED = "vulnerability-created";
    private static final String UPDATED = "vulnerability-updated";
    private static final String PROJECT = "project-updated";

    private static final String FIRST = "2024-01-01T00:00:00.000Z";
    private static final String SECOND = "2024-01-02T00:00:00.000Z";
    private static final String THIRD = "2024-01-03T00:00:00.000Z";
    private static final String FOURTH = "2024-01-04T00:00:00.000Z";

    /* For a test that needs only one subscription for each connection */
    private static final Map<String, String> ONE_TYPE = Map.of("EVENTS", CREATED, "FROM", FIRST);

    /* Seconds allowed for the client to start, which is slow on a busy machine */
    private static final int STARTED = 60;

    /* Less than 30, or the timeouts of the client would hide one that did not exit or reconnect when it should */
    private static final int SOON = 25;

    private static final Duration OVERLAP = Duration.ofMinutes(10);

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

    /* The constants are those of App to run with another value */
    private void launch(Map<String, String> environment, Map<String, Integer> constants) throws Exception {
        client = new TestClient(classes, certificate, server, directory, environment, constants, false);
    }

    /* Returns the client's first subscription, still to be answered */
    private Subscription startClient(Map<String, String> environment, Map<String, Integer> constants) throws Exception {
        launch(environment, constants);

        return awaitSubscription(STARTED);
    }

    private Subscription startClient(Map<String, String> environment) throws Exception {
        return startClient(environment, Map.of());
    }

    /* Starts another client in the same directory */
    private Subscription restartClient(Map<String, String> environment) throws Exception {
        client.close();

        return startClient(environment);
    }

    private Subscription awaitSubscription(int seconds) throws Exception {
        return server.awaitSubscription(seconds, client);
    }

    private Subscription accept(Subscription subscription) throws Exception {
        subscription.accept();
        client.awaitOutput("Subscribed to the following events", SOON);

        return subscription;
    }

    private Subscription acceptNext() throws Exception {
        return accept(awaitSubscription(SOON));
    }

    /* Accepts the requests of the next connection, in the order they are sent */
    private List<Subscription> acceptNext(int count, int seconds) throws Exception {
        List<Subscription> subscriptions = new ArrayList<>();

        for (int i = 0; i < count; i++) {
            subscriptions.add(accept(awaitSubscription(seconds)));
            assertTrue(subscriptions.get(i).isOnConnectionOf(subscriptions.get(0)), "requests of two connections");
        }

        return subscriptions;
    }

    private static List<List<Object>> types(List<Subscription> subscriptions) {
        return subscriptions.stream().map(subscription -> subscription.events.toList()).toList();
    }

    private static JSONObject event(String timestamp) {
        return new JSONObject().put("timestamp", timestamp);
    }

    private static JSONObject event(String timestamp, String name) {
        return event(timestamp).put("name", name);
    }

    private static String plus(String timestamp, Duration duration) {
        return format(Instant.parse(timestamp).plus(duration));
    }

    /* Where the replay starts after the event with this timestamp */
    private static String overlapBefore(String timestamp) {
        return plus(timestamp, OVERLAP.negated());
    }

    private static String format(Instant time) {
        return DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSX").withZone(ZoneOffset.UTC).format(time);
    }

    private static void assertSeconds(double least, double most, long start, long end) {
        double seconds = (end - start) / 1e9;
        assertTrue(seconds >= least && seconds < most, seconds + " s is not between " + least + " and " + most);
    }

    private Path replayTimestamp() {
        return directory.resolve(".replay_timestamp");
    }

    private void store(String... lines) throws Exception {
        Files.writeString(replayTimestamp(), String.join("\n", lines));
    }

    private List<String> stored() throws Exception {
        return Files.readAllLines(replayTimestamp());
    }

    /* Waits until the client has tried to store the events sent so far, which it does after it handles each one */
    private void awaitStored(Subscription subscription) throws Exception {
        subscription.sendEvent(new JSONObject().put("name", "after-storing"));
        client.awaitOutput("handling vulnerability-created after-storing", SOON);
    }

    @Test
    void subscribesFromFrom() throws Exception {
        Subscription subscription = accept(startClient(Map.of("FROM", FIRST)));

        assertEquals(List.of(CREATED, UPDATED), subscription.events.toList());
        assertEquals(FIRST, subscription.from);
    }

    @Test
    void subscribesFromTenMinutesBeforeTheStartWithoutFrom() throws Exception {
        Files.createFile(replayTimestamp());
        Instant before = Instant.now().minusMillis(1);
        Instant from = Instant.parse(startClient(Map.of()).from).plus(OVERLAP);

        assertFalse(from.isBefore(before), from + " is before the client started, at " + before);
        assertTrue(Duration.between(before, from).toSeconds() < STARTED, from + " is long after " + before);
    }

    @ParameterizedTest
    @ValueSource(strings = {"2024-01-01T10:00:00+10:00", "2024-01-01T10:00:00+1000", "2024-01-01T10:00:00+10",
            "2024-01-01T00:00:00Z", "2024-01-01"})
    void readsFromInOtherFormats(String from) throws Exception {
        assertEquals(FIRST, startClient(Map.of("FROM", from)).from);
    }

    @Test
    void readsFromWithoutATimeZoneAsLocalTime() throws Exception {
        assertEquals(FIRST, startClient(Map.of("FROM", "2024-01-01T10:00:00", "TZ", "Australia/Brisbane")).from);
    }

    @Test
    void limitsFromToThePresentTime() throws Exception {
        String future = format(Instant.now().plus(Duration.ofDays(1)));

        Instant from = Instant.parse(startClient(Map.of("FROM", future)).from);
        assertFalse(from.isAfter(Instant.now()), from + " is later than the present time");
    }

    @Test
    void exitsWhenFromCannotBeRead() throws Exception {
        launch(Map.of("FROM", "yesterday"), Map.of());

        client.assertExits(STARTED);
        assertEquals(1, client.count("FROM is not a valid ISO 8601 timestamp: yesterday"));
    }

    @Test
    void exitsWhenEventsIsEmpty() throws Exception {
        launch(Map.of("EVENTS", " , "), Map.of());

        client.assertExits(STARTED);
        assertEquals(1, client.count("EVENTS has no event types"));
    }

    @Test
    void exitsWithoutPrintingAKeyThatCannotBeSent() throws Exception {
        launch(Map.of("X_SSAPI_KEY", "secret\nkey"), Map.of());

        client.assertExits(STARTED);
        assertEquals(1, client.count("X_SSAPI_KEY is not a valid API key"));
        assertEquals(0, client.count("secret"));
    }

    @Test
    void ignoresSpaceAroundTheKey() throws Exception {
        accept(startClient(Map.of("X_SSAPI_KEY", MockServer.API_KEY + "\n")));
    }

    @Test
    void replaysEachTypeFromItsOwnPosition() throws Exception {
        Subscription subscription = accept(startClient(Map.of("FROM", FIRST)));
        subscription.sendEvent(event(SECOND));
        client.awaitOutput("handled vulnerability-created", SOON);
        subscription.drop();

        List<Subscription> next = acceptNext(2, SOON);
        assertEquals(List.of(List.of(CREATED), List.of(UPDATED)), types(next));
        assertEquals(List.of(overlapBefore(SECOND), FIRST), next.stream().map(request -> request.from).toList());

        /* A type that was not stored starts from FROM */
        assertEquals(overlapBefore(SECOND), restartClient(Map.of("FROM", THIRD)).from);
        assertEquals(FIRST, awaitSubscription(SOON).from);
    }

    @Test
    void replaysATypeWithoutAStoredPositionFromFrom() throws Exception {
        store(SECOND + " " + CREATED);

        assertEquals(SECOND, startClient(Map.of("FROM", FIRST)).from);
        Subscription updated = awaitSubscription(SOON);
        assertEquals(List.of(UPDATED), updated.events.toList());
        assertEquals(FIRST, updated.from);
    }

    @Test
    void handlesAnEventPublishedLateAndRepeatsNone() throws Exception {
        String late = plus(SECOND, Duration.ofMinutes(-5));
        String later = plus(SECOND, Duration.ofMinutes(-4));
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND, "first"));
        client.awaitOutput("handled vulnerability-created first", SOON);
        subscription.drop();

        subscription = acceptNext();
        assertEquals(overlapBefore(SECOND), subscription.from);
        subscription.sendEvent(event(late, "late"));
        subscription.sendEvent(event(SECOND, "first"));
        subscription.sendEvent(event(SECOND, "last"));
        client.awaitOutput("handled vulnerability-created last", SOON);
        assertEquals(List.of("first", "late", "last"), client.after("handled vulnerability-created "));

        subscription = accept(restartClient(ONE_TYPE));
        assertEquals(overlapBefore(SECOND), subscription.from);
        subscription.sendEvent(event(late, "late"));
        subscription.sendEvent(event(later, "later"));
        subscription.sendEvent(event(SECOND, "first"));
        subscription.sendEvent(event(SECOND, "end"));
        client.awaitOutput("handled vulnerability-created end", SOON);
        assertEquals(List.of("later", "end"), client.after("handled vulnerability-created "));
    }

    @Test
    void keepsThePositionAfterAnEarlierEvent() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND));
        subscription.sendEvent(event(plus(SECOND, Duration.ofMinutes(-30)), "early"));
        client.awaitOutput("handled vulnerability-created early", SOON);
        subscription.drop();

        assertEquals(overlapBefore(SECOND), awaitSubscription(SOON).from);
        assertEquals(overlapBefore(SECOND) + " " + CREATED, stored().get(0));
    }

    @Test
    void movesThePositionToBeforeAnEarlierEventUntilItIsHandled() throws Exception {
        String early = plus(SECOND, Duration.ofMinutes(-30));
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND));
        subscription.sendEvent(event(early, "early").put("action", "throw"));

        subscription = acceptNext();
        assertEquals(plus(early, Duration.ofMillis(-1)), subscription.from);
        subscription.sendEvent(event(early, "early").put("action", "throw"));
        client.awaitOutput("handled vulnerability-created early", SOON);
    }

    @Test
    void movesTheStartToBeforeAFirstEventThatIsEarlier() throws Exception {
        Subscription subscription = accept(startClient(Map.of("EVENTS", CREATED)));
        subscription.sendEvent(event(SECOND));
        client.awaitOutput("handled vulnerability-created", SOON);
        subscription.drop();

        assertEquals(overlapBefore(SECOND), awaitSubscription(SOON).from);
    }

    @Test
    void doesNotMoveTheStartToBeforeFrom() throws Exception {
        Subscription subscription = accept(startClient(Map.of("EVENTS", CREATED, "FROM", SECOND)));
        subscription.sendEvent(event(plus(SECOND, Duration.ofMillis(-100))));
        client.awaitOutput("handled vulnerability-created", SOON);
        subscription.drop();

        assertEquals(plus(SECOND, Duration.ofMillis(-101)), awaitSubscription(SOON).from);
    }

    @Test
    void doesNotMoveThePositionPastThePresentTime() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(format(Instant.now().plus(Duration.ofDays(1))), "ahead"));
        subscription.sendEvent(event(format(Instant.now()), "normal"));
        client.awaitOutput("handled vulnerability-created normal", SOON);
        subscription.drop();

        Instant from = Instant.parse(awaitSubscription(SOON).from);
        assertFalse(from.isAfter(Instant.now().minus(OVERLAP)), from + " is later than ten minutes ago");
    }

    @Test
    void repeatsNoneOfMoreEventsThanItRemembers() throws Exception {
        List<String> names = IntStream.range(0, 5).mapToObj(String::valueOf).toList();
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("MAX_HANDLED_EVENTS", 2)));
        names.forEach(subscription::sendNamed);
        client.awaitOutput("handled vulnerability-created 4", SOON);
        subscription.drop();

        subscription = acceptNext();
        names.forEach(subscription::sendNamed);
        subscription.sendNamed("last");
        client.awaitOutput("handled vulnerability-created last", SOON);
        assertEquals(List.of("0", "1", "2", "3", "4", "last"), client.after("handled vulnerability-created "));
    }

    @Test
    void forgetsTheOldestEventsThatAReplayDoesNotInclude() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("MAX_HANDLED_EVENTS", 1)));
        subscription.sendEvent(event(FIRST, "old"));
        subscription.sendEvent(event(SECOND, "new"));
        subscription.sendEvent(event(FIRST, "old"));
        subscription.sendEvent(event(SECOND, "new"));
        subscription.sendEvent(event(SECOND, "last"));
        client.awaitOutput("handled vulnerability-created last", SOON);

        assertEquals(List.of("old", "new", "old", "last"), client.after("handled vulnerability-created "));
    }

    @Test
    void handlesEveryEqualEventWithoutAValidTimestamp() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND));
        subscription.sendEvent(event("invalid"));
        subscription.sendEvent(event("invalid"));
        subscription.sendEvent(new JSONObject().put("name", "none"));
        client.awaitOutput("handled vulnerability-created none", SOON);
        subscription.drop();

        assertEquals(2, client.count("handled vulnerability-created invalid"));
        assertEquals(overlapBefore(SECOND), awaitSubscription(SOON).from);
    }

    @Test
    void readsTheEventBeforeTheHandlerChangesIt() throws Exception {
        JSONObject event = event(SECOND, "changed").put("action", "change");
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event);
        subscription.sendEvent(event);
        subscription.sendNamed("last");
        client.awaitOutput("handled vulnerability-created last", SOON);
        subscription.drop();

        assertEquals(1, client.count("handled vulnerability-created changed"));
        assertEquals(overlapBefore(SECOND), awaitSubscription(SOON).from);
    }

    @Test
    void answersAHeartbeatWhileAnEventIsHandled() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND).put("action", "sleep").put("millis", 60000));
        client.awaitOutput("handling vulnerability-created", SOON);
        subscription.sendHeartbeat("heartbeat-1");

        JSONObject response = server.awaitResponse(SOON, client);
        assertEquals("heartbeat-1", response.getString("id"));
        assertTrue(response.has("result"));
    }

    @Test
    void stopsReadingWhileTooManyEventsWait() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("MAX_WAITING_EVENTS", 2)));
        subscription.sendEvent(event(SECOND, "slow").put("action", "sleep").put("millis", 4000));
        client.awaitOutput("handling vulnerability-created slow", SOON);
        long started = System.nanoTime();
        List.of("1", "2", "3", "4").forEach(subscription::sendNamed);
        subscription.sendHeartbeat("heartbeat-1");

        /* Comes after the events, so it is answered only once they are read */
        server.awaitResponse(SOON, client);
        assertSeconds(2.5, SOON, started, System.nanoTime());
        client.awaitOutput("handled vulnerability-created 4", SOON);
        assertEquals(List.of("slow", "1", "2", "3", "4"), client.after("handled vulnerability-created "));
    }

    @Test
    void readsAnAnswerThatComesAfterTooManyEvents() throws Exception {
        store(SECOND + " " + CREATED, THIRD + " " + UPDATED);
        Subscription first = accept(startClient(Map.of(), Map.of("MAX_WAITING_EVENTS", 1)));
        Subscription second = awaitSubscription(SOON);
        List.of("1", "2", "3").forEach(name -> first.sendEvent(event(FOURTH, name)));
        second.accept();

        client.awaitOutput("handled vulnerability-created 3", SOON);
    }

    @Test
    void handlesNoEventBeforeEveryRequestIsAnswered() throws Exception {
        store(SECOND + " " + CREATED, THIRD + " " + UPDATED);
        Subscription first = accept(startClient(Map.of()));
        Subscription second = awaitSubscription(SOON);
        first.sendEvent(event(FOURTH));
        Thread.sleep(1000);
        assertEquals(0, client.count("handling"));

        second.accept();
        client.awaitOutput("handled vulnerability-created", SOON);
    }

    @Test
    void subscribesAgainOnTheSameConnectionAfterATemporaryRefusal() throws Exception {
        Subscription first = startClient(ONE_TYPE);
        long refused = System.nanoTime();
        first.refuse(-32001);

        Subscription second = awaitSubscription(SOON);
        assertSeconds(0.9, 1.9, refused, second.receivedAt);
        refused = System.nanoTime();
        second.refuse(-32603);

        Subscription third = accept(awaitSubscription(SOON));
        assertSeconds(1.9, 3.9, refused, third.receivedAt);
        assertTrue(third.isOnConnectionOf(first), "the client connected again");
        assertEquals(List.of(FIRST, FIRST), List.of(second.from, third.from));

        third.sendEvent(event(SECOND));
        client.awaitOutput("handled vulnerability-created", SOON);
    }

    @Test
    void handlesTheEventsOfOneRequestWhileAnotherIsRefused() throws Exception {
        store(SECOND + " " + CREATED, THIRD + " " + UPDATED);
        Subscription accepted = accept(startClient(Map.of()));
        awaitSubscription(SOON).refuse(-32000);
        accepted.sendEvent(event(FOURTH));
        client.awaitOutput("handled vulnerability-created", SOON);

        /* Handling goes on while the request that is sent again has no answer */
        awaitSubscription(SOON);
        accepted.sendEvent(event(FOURTH, "second"));
        client.awaitOutput("handled vulnerability-created second", SOON);
    }

    @Test
    void reconnectsWhenARequestIsNotAnswered() throws Exception {
        Subscription first = startClient(ONE_TYPE, Map.of("SUBSCRIBE_TIMEOUT", 1000));
        Subscription second = awaitSubscription(SOON);
        Subscription third = awaitSubscription(SOON);

        assertSeconds(1.9, 2.9, first.receivedAt, second.receivedAt);
        assertSeconds(2.9, 4.9, second.receivedAt, third.receivedAt);
        assertFalse(second.isOnConnectionOf(first), "the client stayed connected");
        assertEquals(2, client.count("timed out"));
    }

    @Test
    void waitsForAnAnswerBehindAnEventThatArrivesSlowly() throws Exception {
        store(SECOND + " " + CREATED, THIRD + " " + UPDATED);
        Subscription accepted = accept(startClient(Map.of(), Map.of("SUBSCRIBE_TIMEOUT", 3000)));
        Subscription refused = awaitSubscription(SOON);
        refused.refuse(-32000);
        Subscription retried = awaitSubscription(SOON);
        accepted.sendEventSlowly(event(FOURTH, "slow"), 6, 1000);
        client.awaitOutput("handled vulnerability-created slow", SOON);
        retried.accept();

        server.assertNoSubscription(4000, client);
        assertTrue(retried.isOnConnectionOf(refused), "the client connected again");
        assertEquals(2, client.count("Subscribed to the following events"));
        assertEquals(0, client.count("timed out"));
    }

    @Test
    void waitsForAnAnswerBehindABacklogOfEvents() throws Exception {
        Subscription subscription = startClient(ONE_TYPE, Map.of("SUBSCRIBE_TIMEOUT", 3000));

        for (int i = 0; i < 5; i++) {
            Thread.sleep(1000);
            subscription.sendNamed("event-" + i);
        }

        accept(subscription);
        client.awaitOutput("handled vulnerability-created event-4", SOON);
        assertEquals(0, client.count("timed out"));
    }

    @Test
    void reconnectsWhenOnlyHeartbeatsArriveInsteadOfAnAnswer() throws Exception {
        Subscription first = startClient(ONE_TYPE, Map.of("SUBSCRIBE_TIMEOUT", 3000));

        for (int i = 0; i < 5; i++) {
            first.sendHeartbeat("heartbeat-" + i);
            Thread.sleep(500);
        }

        Subscription second = awaitSubscription(SOON);
        assertSeconds(3.9, 4.9, first.receivedAt, second.receivedAt);
        assertEquals(1, client.count("timed out"));
    }

    @Test
    void exitsWhenTheRequestIsWrong() throws Exception {
        startClient(ONE_TYPE).refuse(-32602);

        client.assertExits(SOON);
        assertEquals(1, client.count("The request is wrong"));
    }

    @Test
    void exitsOnAnUnexpectedResponse() throws Exception {
        startClient(ONE_TYPE).answer("result", new JSONObject().put("unexpected", true));

        client.assertExits(SOON);
        assertEquals(1, client.count("failed with unexpected response"));
    }

    @Test
    void connectsAgainWhenTheHandshakeIsNotAnswered() throws Exception {
        server.refuseNext(MockServer.NO_ANSWER);

        accept(startClient(ONE_TYPE, Map.of("CONNECT_TIMEOUT", 2000)));
        assertEquals(1, client.count("failed"));
    }

    @Test
    void exitsWhenTheConnectionIsForbidden() throws Exception {
        server.refuseNext("403 Forbidden");
        launch(ONE_TYPE, Map.of());

        client.assertExits(STARTED);
        assertEquals(1, client.count("status 403"));
    }

    @Test
    void exitsAfterCloseCode1008OnceTheReceivedEventsAreHandled() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND).put("action", "sleep").put("millis", 2000));
        subscription.sendNamed("last");
        client.awaitOutput("handling vulnerability-created", SOON);
        subscription.close(1008, "invalid key");

        client.assertExits(SOON);
        assertEquals(1, client.count("invalid key"));
        assertEquals(List.of(SECOND, "last"), client.after("handled vulnerability-created "));
    }

    @ParameterizedTest
    @ValueSource(strings = {"401 Unauthorized", "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\""})
    void waitsLongerWhenTheKeyIsRefused(String status) throws Exception {
        server.refuseNext(status);
        launch(ONE_TYPE, Map.of("UNAUTHORIZED_DELAY", 4000));
        long refused = server.awaitAttempt(STARTED, client);

        assertSeconds(3.9, 20, refused, server.awaitAttempt(SOON, client));
        assertEquals(1, client.count("Check X_SSAPI_KEY"));
    }

    @Test
    void waitsLongerAfterEachFailedConnectionUntilOneWorks() throws Exception {
        server.refuseNext("503 Service Unavailable", "503 Service Unavailable");
        Subscription subscription = accept(startClient(ONE_TYPE));
        long first = server.awaitAttempt(SOON, client);
        long second = server.awaitAttempt(SOON, client);

        assertSeconds(0.9, 1.9, first, second);
        assertSeconds(1.9, 3.9, second, server.awaitAttempt(SOON, client));

        long dropped = System.nanoTime();
        subscription.drop();
        assertSeconds(0.9, 1.9, dropped, awaitSubscription(SOON).receivedAt);
    }

    @Test
    void replacesAConnectionThatDropsBeforeTheSubscriptionIsAnswered() throws Exception {
        startClient(ONE_TYPE, Map.of("SUBSCRIBE_TIMEOUT", 3000)).drop();

        /* Longer than the client waits for the answer that never came */
        acceptNext();
        server.assertStaysAtOneConnection(client);
    }

    @Test
    void replacesAConnectionThatMissesItsHeartbeat() throws Exception {
        accept(startClient(ONE_TYPE, Map.of("HEARTBEAT_TIMEOUT", 5000)));

        accept(awaitSubscription(SOON));
        assertEquals(1, client.count("Heartbeat not received"));
        server.assertStaysAtOneConnection(client);
    }

    @Test
    void handlesAnEventThatTakesLongerToArriveThanTheHeartbeatTimeout() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE,
                Map.of("HEARTBEAT_TIMEOUT", 4000, "EARLY_REPLY_INTERVAL", 1000)));
        subscription.sendEventSlowly(event(SECOND, "slow"), 9, 1000);

        /* Those sent while the event arrived */
        for (int i = 0; i < 5; i++) {
            assertTrue(server.awaitEarlyReply(1, client).has("result"));
        }

        client.awaitOutput("handled vulnerability-created slow", SOON);
        assertEquals(0, client.count("Heartbeat not received"));

        /* Nothing more arrives */
        awaitSubscription(SOON);
        assertEquals(1, client.count("Heartbeat not received"));
    }

    @Test
    void keepsReplyingAfterAHeartbeat() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("EARLY_REPLY_INTERVAL", 3000)));
        subscription.sendHeartbeat("heartbeat-1");
        server.awaitResponse(SOON, client);
        long answered = System.nanoTime();

        /* The first can have been sent before the heartbeat */
        server.awaitEarlyReply(SOON, client);
        server.awaitEarlyReply(SOON, client);
        assertSeconds(2.5, SOON, answered, System.nanoTime());
    }

    @Test
    void reconnectsOnceAfterAnOutageLongerThanTheHeartbeatTimeout() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("HEARTBEAT_TIMEOUT", 6000)));

        server.refuseConnections(true);
        subscription.drop();
        Thread.sleep(6500);
        server.refuseConnections(false);

        awaitSubscription(SOON).accept();
        server.assertStaysAtOneConnection(client);
        assertEquals(0, client.count("Heartbeat not received"));
    }

    @Test
    void reconnectsAtAnIntervalAndRepeatsNoEvent() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE, Map.of("RECONNECT_INTERVAL", 4000)));
        subscription.sendNamed("first");

        subscription = acceptNext();
        assertEquals(overlapBefore(SECOND), subscription.from);
        subscription.sendNamed("first");
        subscription.sendNamed("last");
        client.awaitOutput("handled vulnerability-created last", SOON);
        assertEquals(List.of("first", "last"), client.after("handled vulnerability-created "));
    }

    @Test
    void waitsForTheEventInProgressBeforeReconnecting() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND).put("action", "sleep").put("millis", 4000));
        client.awaitOutput("handling vulnerability-created", SOON);
        subscription.drop();
        client.awaitOutput("Waiting for notification() to finish before reconnecting", SOON);
        assertEquals(0, client.count("handled vulnerability-created"));

        assertEquals(overlapBefore(SECOND), awaitSubscription(SOON).from);
        assertEquals(1, client.count("handled vulnerability-created"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"throw", "throw-json"})
    void replaysAnEventWhoseHandlerThrows(String action) throws Exception {
        JSONObject failing = event(THIRD, "failing").put("action", action);
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendNamed("before");
        subscription.sendEvent(failing);
        subscription.sendEvent(event(FOURTH, "after"));

        subscription = acceptNext();
        assertEquals(overlapBefore(SECOND), subscription.from);
        assertEquals(0, client.count("handling vulnerability-created after"));
        subscription.sendEvent(failing);
        subscription.sendEvent(event(FOURTH, "after"));
        client.awaitOutput("handled vulnerability-created after", SOON);
        assertEquals(List.of("before", "failing", "after"), client.after("handled vulnerability-created "));
    }

    @Test
    void waitsLongerAfterEachFailureOfTheSameEvent() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        List<Double> waits = new ArrayList<>();

        for (String name : List.of("one", "two", "one", "two")) {
            /* An event that succeeds does not end the failures of a later one */
            subscription.sendNamed("success");
            long failed = System.nanoTime();
            subscription.sendEvent(event(THIRD, name).put("action", "fail"));
            subscription = acceptNext();
            waits.add((subscription.receivedAt - failed) / 1e9);
        }

        assertTrue(waits.get(0) >= 0.9 && waits.get(0) < 1.9, waits::toString);
        assertTrue(waits.get(1) >= 0.9 && waits.get(1) < 1.9, waits::toString);
        assertTrue(waits.get(2) >= 1.9 && waits.get(2) < 3.9, waits::toString);
        assertTrue(waits.get(3) >= 1.9 && waits.get(3) < 3.9, waits::toString);
    }

    @Test
    void waitsAfterAFailureOnAConnectionThatDroppedBeforeIt() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND).put("action", "sleep-and-fail").put("millis", 2000));
        client.awaitOutput("handling vulnerability-created", SOON);
        long dropped = System.nanoTime();
        subscription.drop();

        assertSeconds(2.8, 10, dropped, awaitSubscription(SOON).receivedAt);
    }

    @Test
    void asksLastForATypeThatFailsAgainUntilItSucceeds() throws Exception {
        store(SECOND + " " + UPDATED, THIRD + " " + CREATED);
        JSONObject update = event(FOURTH).put("action", "fail-until-created");
        startClient(Map.of()).accept();
        Subscription subscription = acceptNext();
        List<List<Object>> updatedFirst = List.of(List.of(UPDATED), List.of(CREATED));

        /* One failure can be temporary, so it does not change the order */
        subscription.sendEvent(UPDATED, update);
        List<Subscription> requests = acceptNext(2, SOON);
        assertEquals(updatedFirst, types(requests));

        requests.get(0).sendEvent(UPDATED, update);
        requests = acceptNext(2, SOON);
        assertEquals(List.of(List.of(CREATED), List.of(UPDATED)), types(requests));

        requests.get(0).sendEvent(CREATED, event(plus(FOURTH, Duration.ofMinutes(1))));
        requests.get(0).sendEvent(UPDATED, update);
        client.awaitOutput("handled vulnerability-updated", SOON);
        requests.get(0).drop();
        assertEquals(updatedFirst, types(acceptNext(2, SOON)));
    }

    @Test
    void asksFirstForEachOtherTypeInTurn() throws Exception {
        store(FIRST + " " + PROJECT, SECOND + " " + CREATED, SECOND + " " + UPDATED);
        Map<String, String> environment = Map.of("EVENTS", String.join(",", PROJECT, CREATED, UPDATED));
        List<List<List<Object>>> requested = new ArrayList<>();
        launch(environment, Map.of());

        for (int count : List.of(2, 2, 3, 3)) {
            List<Subscription> requests = acceptNext(count, STARTED);
            requested.add(types(requests));
            requests.get(0).sendEvent(UPDATED, event(THIRD).put("action", "fail"));
        }

        List<List<Object>> together = List.of(List.of(PROJECT), List.of(CREATED, UPDATED));
        assertEquals(List.of(
                together,
                together,
                List.of(List.of(PROJECT), List.of(CREATED), List.of(UPDATED)),
                List.of(List.of(CREATED), List.of(PROJECT), List.of(UPDATED))), requested);
    }

    @Test
    void endsTheFailuresOfAnEventThatComesBackWithOtherFields() throws Exception {
        store(SECOND + " " + CREATED, THIRD + " " + UPDATED);
        launch(Map.of(), Map.of());
        List<Subscription> requests = acceptNext(2, STARTED);

        for (int i = 0; i < 2; i++) {
            requests.get(0).sendEvent(event(FOURTH).put("action", "fail"));
            requests = acceptNext(2, SOON);
        }

        assertEquals(List.of(List.of(UPDATED), List.of(CREATED)), types(requests));
        requests.get(0).sendEvent(event(FOURTH));
        client.awaitOutput("handled vulnerability-created", SOON);
        requests.get(0).drop();
        assertEquals(List.of(List.of(CREATED), List.of(UPDATED)), types(acceptNext(2, SOON)));
    }

    @Test
    void keepsTheStoredPositionWhenTheDiskIsFull() throws Exception {
        store(SECOND + " " + CREATED);
        client = new TestClient(classes, certificate, server, directory, ONE_TYPE, Map.of(), true);
        Subscription subscription = accept(awaitSubscription(STARTED));
        subscription.sendEvent(event(THIRD));
        client.awaitOutput("handled vulnerability-created", SOON);
        subscription.drop();

        assertEquals(overlapBefore(THIRD), awaitSubscription(SOON).from);
        assertEquals(1, client.count("IOException"));
        assertEquals(SECOND, restartClient(ONE_TYPE).from);
    }

    @Test
    void storesAgainOnceThatIsPossible() throws Exception {
        /* A directory in its place, since a read-only file does not stop root */
        Files.createDirectory(replayTimestamp());
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND));
        awaitStored(subscription);
        Files.delete(replayTimestamp());

        /* Skips the event, and stores what it could not before */
        subscription.sendEvent(event(SECOND));
        subscription.sendEvent(event("invalid"));
        client.awaitOutput("handled vulnerability-created invalid", SOON);
        assertEquals(2, stored().size());
        assertEquals(overlapBefore(SECOND) + " " + CREATED, stored().get(0));
    }

    @Test
    void storesLessThanTheFileHolds() throws Exception {
        store(FIRST + " " + CREATED, plus(FIRST, Duration.ofMillis(1)) + " " + "x".repeat(500) + " " + CREATED);
        Subscription subscription = accept(startClient(ONE_TYPE));
        subscription.sendEvent(event(SECOND));
        awaitStored(subscription);

        assertEquals(2, stored().size());
        assertFalse(Files.readString(replayTimestamp()).endsWith(" "), "the file was not cut off");
    }

    @Test
    void replaysAnEventThatTheClientStoppedDuring() throws Exception {
        Subscription subscription = accept(startClient(Map.of("EVENTS", CREATED)));
        subscription.sendEvent(event(SECOND).put("action", "sleep").put("millis", 60000));
        client.awaitOutput("handling vulnerability-created", SOON);

        assertEquals(overlapBefore(SECOND), restartClient(Map.of("EVENTS", CREATED)).from);
    }

    @Test
    void loadsTheOneTimestampOfAnEarlierVersion() throws Exception {
        store(SECOND);
        Subscription subscription = startClient(Map.of("FROM", FIRST));

        assertEquals(List.of(CREATED, UPDATED), subscription.events.toList());
        assertEquals(SECOND, subscription.from);
    }

    @Test
    void limitsTheTimestampOfAnEarlierVersionToThePresentTime() throws Exception {
        store(format(Instant.now().plus(Duration.ofHours(1))));

        Instant from = Instant.parse(startClient(ONE_TYPE).from);
        assertFalse(from.isAfter(Instant.now()), from + " is later than the present time");
    }

    @Test
    void keepsAStoredPositionInTheFutureOnlyWithAHandledEvent() throws Exception {
        String position = format(Instant.now().plus(Duration.ofHours(1)));
        store(position + " " + CREATED, position + " " + UPDATED,
                plus(position, OVERLAP) + " hash " + CREATED);

        assertEquals(position, startClient(Map.of()).from);
        Subscription updated = awaitSubscription(SOON);
        assertEquals(List.of(UPDATED), updated.events.toList());
        assertFalse(Instant.parse(updated.from).isAfter(Instant.now()), updated.from + " is in the future");
    }

    @Test
    void ignoresStoredContentThatIsDamaged() throws Exception {
        store("damaged", "also damaged");

        assertEquals(FIRST, startClient(ONE_TYPE).from);
        assertEquals(1, client.count("Invalid timestamp stored"));
    }

    @Test
    void staysConnectedAfterAMessageNestedTooDeeplyToParse() throws Exception {
        Subscription subscription = accept(startClient(ONE_TYPE));

        subscription.sendText("{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":{\"nested\":"
                + "[".repeat(30000) + "]".repeat(30000) + "}}");
        client.awaitOutput("error parsing message", SOON);

        subscription.sendEvent(event(SECOND));
        client.awaitOutput("handled vulnerability-created " + SECOND, SOON);
        server.assertStaysAtOneConnection(client);
    }
}
