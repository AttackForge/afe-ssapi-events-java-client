# AGENTS.md

Reference Java client for the AttackForge Enterprise Self-Service Events API. Customers clone it and
put their own integration code in `notification()`, so keep it small, readable and easy to modify.
This repository is public: never commit API keys, tenant hostnames or event data.

## Commands

```sh
mvn clean compile assembly:single
HOSTNAME="<tenant host>" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="<key>" java -jar target/afe-ssapi-events-java-client-1.0.0-jar-with-dependencies.jar
```

Needs Maven and JDK 21 or later. With only a JRE, the build fails with `release version 21 not
supported`. There are no tests and no linter.

The client always connects with `wss://`. To run it against a local mock, import the mock's
certificate into a trust store with `keytool` and pass it with `-Djavax.net.ssl.trustStore` and
`-Djavax.net.ssl.trustStorePassword`, before `-jar`.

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
connection uses `java.net.http.WebSocket` from the JDK, and `org.json` is the only dependency. The
client speaks JSON-RPC 2.0 over a WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from`. If
  the first connection gets no response within 5 seconds, it exits with code 1.
- **Events:** messages with a `method` and no `id` are events, and go to `notification(method, params)`.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31
  seconds without one, the client closes the connection and connects again.
- **Reconnect:** a failed attempt or a dropped connection triggers a new connection after 1 second.
- **Replay:** each event's `params.timestamp` is written to `.replay_timestamp` in the working
  directory, and is sent as `from` on the next subscribe. Only a 24-character timestamp
  (`2024-01-01T00:00:00.000Z`) is accepted when it is read back; otherwise replay starts from now. It
  is stored after `notification()` returns, so an event whose handling is cut short is sent again on
  the next subscribe, and a handler can see the same event more than once. Until a first timestamp
  is stored there is nothing to replay from.

## Known problems

- Reconnects run on the shared `timer` thread, and `subscribe()` blocks it while it waits. The 5
  second and 31 second timeouts need that same thread, so a reconnect that gets no answer to its
  subscription hangs.
- A rejected subscription is meant to end the process, but the message it prints lacks a format
  argument. The exception that causes makes the client reconnect every second instead, without
  closing the old connection.

Remove an entry here when fixing it.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `notification()`. The README tells
  customers to look for them.
- `notification()` runs on the thread that delivers WebSocket messages. Slow work in it blocks
  heartbeat replies. An exception it throws drops the connection and reconnects, and the event is
  replayed. A `JSONException` is instead reported as `error parsing message`: the connection stays
  open, and the next event's timestamp skips the failed one.
- `WebSocket` allows only one text send at a time. Sending from integration code needs to be
  coordinated with the existing sends.
- The client verifies the server's certificate. The commented-out block in `connect()` that uses
  `getVeryTrustingSSLContext()` is an opt-in for customers: keep it commented out.
- Avoid adding dependencies.
- `.replay_timestamp` is runtime state and is not git-ignored. Do not commit it. Deleting it changes
  where replay starts.
- The version in `pom.xml` is part of the JAR's file name, which `README.md` and this file repeat.
- When changing configuration, the Java version or setup steps, update `README.md` too.
