# AGENTS.md

Reference Java client for the AttackForge Enterprise Self-Service Events API. Customers clone it and
put their own integration code in `notification()`, so keep it small, readable and easy to modify.
This repository is public: never commit API keys, tenant hostnames or event data.

## Commands

```sh
mvn clean compile assembly:single
mvn test
HOSTNAME="<tenant host>" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="<key>" java -jar target/afe-ssapi-events-java-client-2.0.0-jar-with-dependencies.jar
```

Needs Maven and JDK 21 or later. With only a JRE, the build fails with `release version 21 not
supported`. There is no linter.

The client always connects with `wss://`. To run it against a local mock, import the mock's
certificate into a trust store with `keytool` and pass it with `-Djavax.net.ssl.trustStore` and
`-Djavax.net.ssl.trustStorePassword`, before `-jar`.

## Tests

`mvn test` takes about 30 seconds. Each test in `AppTest` runs the client as a separate process against
its own `MockServer`, over TLS with a certificate made for the run.

The client under test is a copy of `App.java`, compiled with `TestHandler` called at the start of
`notification()`. Integration code there is skipped, so the tests never send mock events to a real
system. The copy is made by matching the declaration of `notification()`: when changing it, change
`NOTIFICATION` in `TestClient` too. The copy also reads each `private static final int` of `App` from a
system property, so that a test can shorten a timeout: keep those constants plain numbers.

## Configuration

All configuration is through environment variables:

| Variable | Required | Purpose |
| --- | --- | --- |
| `HOSTNAME` | yes | Tenant host, without a scheme. Some environments, such as containers, already set this to the machine name. |
| `EVENTS` | yes | Comma-separated event types to subscribe to |
| `X_SSAPI_KEY` | yes | API key, sent as the `X-SSAPI-KEY` header |
| `PORT` | no | Defaults to 443 |
| `FROM` | no | ISO 8601 timestamp to replay events from. Used as the client starts, for each event type without a valid position in `.replay_timestamp`. The client exits when it cannot be read. |

## How it works

The logic is in `App.java`; `PendingRequest` holds the data of a subscribe request. The connection uses
`java.net.http.WebSocket` from the JDK, and `org.json` is the client's only dependency. The client speaks
JSON-RPC 2.0 over a WebSocket to `/api/ss/events`. It recovers in the same way as the NodeJS client.

- **Threads:** the main thread connects, subscribes, handles the events of the connection one at a time from
  a queue, and connects again once the connection has ended and the queue is empty. Everything about replays
  and failures belongs to it, so needs no lock. The methods of `Connection` run on the threads of the
  WebSocket and of the timer, and must not block: they queue events, answer heartbeats and process answers
  while `notification()` runs. While 1000 events wait, the client reads nothing more, heartbeats included, so
  that a long replay does not use up the memory. If that lasts until the heartbeat timeout, the connection
  drops, and the replay after the reconnect has the events that were not read.
- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from` for each
  different replay position, with the event types that have it. A request refused with `-32603`, `-32000` or
  `-32001` is sent again on the same connection, after 1 second and then twice as long after each further
  refusal, up to 1 minute. Without an answer in 30 seconds, the client drops the connection and reconnects.
  The time starts again whenever an event, or a part of one, arrives, because the answer waits behind the
  events that the server sent before it. Heartbeats do not count, so on a quiet connection an answer that
  never comes is noticed. While events keep arriving, only the hourly reconnect ends the wait. A limit on it
  would drop a connection that is only slow, and the replay would start over each time.
  Any other error means that the request itself is wrong, so the client exits with code 1. It handles no
  event before every request is answered, and a refusal counts as an answer.
- **Order of the requests:** the server sends the replay of the first request by itself, then those of the
  others merged in the order of their timestamps. The type of an event that `notification()` failed to handle
  twice gets a request of its own at the end until the event succeeds, because it can depend on one of another
  type. After each further failure, another of the other requests goes first. One failure can be temporary,
  and does not change the order.
- **Events:** messages with a `method` and no `id` are events, and go to `notification(method, params)`.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31 seconds in
  which nothing arrives, the client drops the connection and connects again. Any part of a message counts,
  because a heartbeat waits behind the events that the server sent before it, and a large one can take longer
  than that on a slow link. The server closes a connection that has not replied by the time its next heartbeat
  is due. The client cannot see that a heartbeat is waiting, so 10 seconds after each reply it sends another
  one that no heartbeat asked for, with a null `id`. The server takes a reply with any `id`.
- **Reconnect:** a new connection follows 1 second after one ends. The wait doubles, up to 1 minute, with each
  connection in a row that fails, takes more than 30 seconds to open, or ends before every subscribe request
  is answered. After a `401` it is 5 minutes: the server refused the key, but can accept it again, for
  example once its owner is active again. Older servers also send `401` when they could not read the key.
  After a `403` or close code `1008` the client exits with code 1, once it has handled the events it
  received. After `notification()` throws, the wait doubles with each further failure of the same event. The
  client also reconnects every hour, because the server stops sending an event type when access to it is
  lost, and does not start again by itself. Subscribing again on the open connection would not end a replay
  under way.
- **Replay:** each event type has a replay position of its own. The server replays only events later than
  `from`, and can publish an event after another with a later timestamp. So once `notification()` returns, the
  position becomes ten minutes before the event's `params.timestamp`, or before the present time if that is
  earlier, unless that would move it back. An event that is not later than the position moves it to 1 ms
  before that event until it is handled. When it is the first of its type, the position moves to ten minutes
  before it, but not to before `FROM` unless the event itself is earlier, and goes on from there. The client
  skips the events it remembers, which are the last 1000 of the type and any later than the position. It
  recognises them by a hash of the method and the whole of `params`. That is deliberate: matching on the
  timestamp and record ID instead could drop one of two changes to a record in the same millisecond.
- **Stored position:** `.replay_timestamp` in the working directory holds a line with the position and name of
  each event type, then one with the time, hash and type of each remembered event later than its position. It
  is read only when the client starts. A file with one timestamp, as earlier versions wrote, applies to every
  event type. A position later than the present time is limited to it, unless the file has a remembered event
  of the type: the clock of the client is then behind. The file is overwritten in place, never emptied first,
  so a failed write keeps the positions it holds. An event type with no stored position starts from `FROM`,
  or else ten minutes before the client starts, which is stored when the first event arrives.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `notification()`. The README tells
  customers to look for them.
- `notification()` runs on the main thread. A handler that never returns stops the client, because the next
  connection waits for it. An exception it throws drops the connection, and the event is replayed after the
  reconnect.
- `WebSocket` allows only one text send at a time. Send through `Connection.send()`, which waits for the
  previous one.
- The client verifies the server's certificate. The commented-out block in `connect()` that uses
  `getVeryTrustingSSLContext()` is an opt-in for customers: keep it commented out.
- Avoid adding dependencies. Those the tests need have `test` scope, which keeps them out of the JAR.
- `.replay_timestamp` is runtime state and is git-ignored. Deleting it changes where replay starts.
- The version in `pom.xml` is part of the JAR's file name, which `README.md` and this file repeat.
- When changing configuration, the Java version or setup steps, update `README.md` too.
