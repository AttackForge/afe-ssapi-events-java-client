package com.attackforge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/* The client in a process of its own, since App reads the environment and ends with System.exit() */
class TestClient implements AutoCloseable {
    private static final Path SOURCE = Path.of("src", "main", "java", "com", "attackforge", "App.java");
    private static final String NOTIFICATION = "private static void notification(String method, JSONObject params) {";

    private static final Pattern CONSTANT = Pattern.compile("(private static final int (\\w+) = )(-?\\d+);");

    private final Process process;
    private final Thread reader;
    private final List<String> output = new ArrayList<>();

    TestClient(Path classes, TestCertificate certificate, MockServer server, Path directory,
               Map<String, String> environment, Map<String, Integer> constants, boolean diskFull) throws IOException {
        List<String> command = new ArrayList<>();

        if (diskFull) {
            /* With a file size limit of 0, files can be opened but not written to, as on a full disk */
            command.addAll(List.of("/bin/sh", "-c", "ulimit -f 0; exec \"$0\" \"$@\""));
        }

        command.addAll(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-XX:-UsePerfData",
                "-Djavax.net.ssl.trustStore=" + certificate.keyStore,
                "-Djavax.net.ssl.trustStorePassword=" + TestCertificate.PASSWORD));
        constants.forEach((name, value) -> command.add("-D" + name + "=" + value));
        command.addAll(List.of(
                "-cp", classes + File.pathSeparator + System.getProperty("java.class.path"),
                "com.attackforge.App"));

        ProcessBuilder builder = new ProcessBuilder(command);

        builder.environment().remove("FROM");
        builder.environment().put("HOSTNAME", "localhost");
        builder.environment().put("PORT", String.valueOf(server.getPort()));
        builder.environment().put("EVENTS", "vulnerability-created, vulnerability-updated");
        builder.environment().put("X_SSAPI_KEY", MockServer.API_KEY);
        builder.environment().putAll(environment);

        process = builder.directory(directory.toFile()).redirectErrorStream(true).start();
        reader = new Thread(this::readOutput);
        reader.setDaemon(true);
        reader.start();
    }

    /*
     * Compiles App with TestHandler called in place of the integration code. Integration code that has been added to
     * notification() is skipped, so that running the tests never sends mock events to a real system. The number
     * constants become system properties, so that a test can shorten a timeout.
     */
    static void compile(Path classes) throws IOException {
        String source = Files.readString(SOURCE);
        assertEquals(2, source.split(Pattern.quote(NOTIFICATION), -1).length,
                "App.java must declare notification() once, as: " + NOTIFICATION);

        Path copy = Files.createDirectories(classes.resolve("source")).resolve("App.java");
        source = source.replace(NOTIFICATION, NOTIFICATION
                + " if (true) { try { TestHandler.notification(method, params); }"
                + " catch (InterruptedException e) { throw new RuntimeException(e); } return; }");
        Files.writeString(copy, CONSTANT.matcher(source).replaceAll("$1Integer.getInteger(\"$2\", $3);"));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertEquals(0, compiler.run(null, null, null,
                "-cp", System.getProperty("java.class.path"), "-d", classes.toString(), copy.toString()),
                "App.java did not compile with the test handler");
    }

    /* Each line is kept with the seconds since the start, for the messages of failed assertions */
    private void readOutput() {
        try (BufferedReader lines = process.inputReader()) {
            long start = System.nanoTime();
            String line;

            while ((line = lines.readLine()) != null) {
                synchronized (output) {
                    output.add(String.format("%6.2f  %s", (System.nanoTime() - start) / 1e9, line));
                    output.notifyAll();
                }
            }
        }
        catch (IOException e) {
            /* The process was ended by close() */
        }
    }

    void awaitOutput(String text, int seconds) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);

        synchronized (output) {
            while (count(text) == 0) {
                long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                assertTrue(remaining > 0, "\"" + text + "\" not printed within " + seconds + " seconds:\n" + this);
                output.wait(remaining);
            }
        }
    }

    /* What follows the text on each line that has it */
    List<String> after(String text) {
        synchronized (output) {
            return output.stream()
                    .filter(line -> line.contains(text))
                    .map(line -> line.substring(line.indexOf(text) + text.length()))
                    .toList();
        }
    }

    long count(String text) {
        synchronized (output) {
            return output.stream().filter(line -> line.contains(text)).count();
        }
    }

    void assertExits(int seconds) throws InterruptedException {
        assertTrue(process.waitFor(seconds, TimeUnit.SECONDS), "still running after " + seconds + " seconds:\n" + this);
        reader.join(5000);
        assertEquals(1, process.exitValue(), "exit code:\n" + this);
    }

    @Override
    public String toString() {
        synchronized (output) {
            return String.join("\n", output);
        }
    }

    @Override
    public void close() throws InterruptedException {
        process.destroyForcibly().waitFor();
    }
}
