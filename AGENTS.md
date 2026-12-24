# AGENTS.md

Reference Java client for the AttackForge Enterprise Self-Service Events API. Customers clone it and
put their own integration code in `notification()`, so keep it small, readable and easy to modify.
This repository is public: never commit API keys, tenant hostnames or event data.

## Commands

```sh
mvn clean compile assembly:single
mvn test
HOSTNAME="<tenant host>" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="<key>" java -jar target/afe-ssapi-events-java-client-1.0.0-jar-with-dependencies.jar
```

Needs Maven and JDK 21 or later. With only a JRE, the build fails with `release version 21 not
supported`. There is no linter.

The client always connects with `wss://`. To run it against a local mock, import the mock's
certificate into a trust store with `keytool` and pass it with `-Djavax.net.ssl.trustStore` and
`-Djavax.net.ssl.trustStorePassword`, before `-jar`.

## Tests

`mvn test` takes about 45 seconds, since some tests wait out the 31 second heartbeat timeout. Each test
in `AppTest` runs the client as a separate process against its own `MockServer`, over TLS with a
certificate made for the run.

The client under test is a copy of `App.java`, compiled with `TestHandler` called at the start of
`notification()`. Integration code there is skipped, so the tests never send mock events to a real
system. The copy is made by matching the declaration of `notification()`: when changing it, change
`NOTIFICATION` in `TestClient` too.

## Configuration

All configuration is through environment variables:

| Variable | Required | Purpose |
| --- | --- | --- |
| `HOSTNAME` | yes | Tenant host, without a scheme. Some environments, such as containers, already set this to the machine name. |
| `EVENTS` | yes | Comma-separated event types to subscribe to |
| `X_SSAPI_KEY` | yes | API key, sent as the `X-SSAPI-KEY` header |
| `PORT` | no | Defaults to 443 |
| `FROM` | no | ISO 8601 timestamp to replay events from. Used only when `.replay_timestamp` cannot be opened. |

## How it works

The logic is in `App.java`; the other classes hold message data, and `PendingRequest` is unused. The
connection uses `java.net.http.WebSocket` from the JDK, and `org.json` is the client's only dependency. The
client speaks JSON-RPC 2.0 over a WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from`. If
  no response arrives within 5 seconds, on the first connection or a later one, or the server
  rejects the subscription, it exits with code 1.
- **Events:** messages with a `method` and no `id` are events, and go to `notification(method, params)`.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31
  seconds without one, the client closes the connection and connects again.
- **Reconnect:** `main()` calls `connect()` in a loop. `connect()` blocks until its connection ends,
  and the next attempt follows after 1 second. The shared `timer` runs the 5 second and 31 second
  timeouts, so nothing may block its thread.
- **Replay:** once `notification()` returns, the event's `params.timestamp` is kept in memory and
  written to `.replay_timestamp` in the working directory. It is sent as `from` on the next
  subscribe, so an event whose handling is cut short is sent again, and a handler can see the same
  event more than once. The file is read only until a first event is handled. Only a 24-character
  timestamp (`2024-01-01T00:00:00.000Z`) is stored, or accepted when it is read back; with none,
  replay starts from the time the client started. If the client restarts before a first timestamp is
  stored, events from before the restart are not replayed.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `notification()`. The README tells
  customers to look for them.
- `notification()` runs on the thread that delivers WebSocket messages. Slow work in it blocks
  heartbeat replies. When it runs past the heartbeat timeout the connection is dropped, and the next
  one waits for it to return, so a handler that never returns stops the client. An exception it
  throws drops the connection and reconnects, and the event is replayed.
- `WebSocket` allows only one text send at a time. Sending from integration code needs to be
  coordinated with the existing sends.
- The client verifies the server's certificate. The commented-out block in `connect()` that uses
  `getVeryTrustingSSLContext()` is an opt-in for customers: keep it commented out.
- Avoid adding dependencies. Those the tests need have `test` scope, which keeps them out of the JAR.
- `.replay_timestamp` is runtime state and is not git-ignored. Do not commit it. Deleting it changes
  where replay starts.
- The version in `pom.xml` is part of the JAR's file name, which `README.md` and this file repeat.
- When changing configuration, the Java version or setup steps, update `README.md` too.
