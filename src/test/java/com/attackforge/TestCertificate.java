package com.attackforge;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/* A self-signed certificate for localhost. The one file is the server's key store and the client's trust store. */
class TestCertificate {
    static final String PASSWORD = "changeit";

    final Path keyStore;
    final SSLContext serverContext;

    TestCertificate(Path directory) throws Exception {
        keyStore = directory.resolve("keystore.p12");

        Process keytool = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "mock", "-keyalg", "RSA", "-validity", "2",
                "-dname", "CN=localhost", "-ext", "SAN=dns:localhost",
                "-storetype", "PKCS12", "-keystore", keyStore.toString(), "-storepass", PASSWORD)
                .redirectErrorStream(true)
                .start();
        String output = new String(keytool.getInputStream().readAllBytes());

        if (keytool.waitFor() != 0) {
            throw new IllegalStateException("keytool failed: " + output);
        }

        KeyStore store = KeyStore.getInstance("PKCS12");

        try (InputStream input = Files.newInputStream(keyStore)) {
            store.load(input, PASSWORD.toCharArray());
        }

        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, PASSWORD.toCharArray());

        serverContext = SSLContext.getInstance("TLS");
        serverContext.init(keys.getKeyManagers(), null, null);
    }
}
