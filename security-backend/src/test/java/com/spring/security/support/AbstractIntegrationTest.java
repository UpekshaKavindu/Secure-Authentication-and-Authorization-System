package com.spring.security.support;

import com.icegreen.greenmail.util.GreenMail;
import com.icegreen.greenmail.util.ServerSetup;
import jakarta.annotation.PreDestroy;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MongoDBContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.utility.DockerImageName;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)

public abstract class AbstractIntegrationTest {


    static final MongoDBContainer MONGO =
            new MongoDBContainer(DockerImageName.parse("mongo:7.0"));

    static GreenMail SMTP;
    static {
        MONGO.start();
        SMTP = new GreenMail(new ServerSetup(3025, "127.0.0.1", ServerSetup.PROTOCOL_SMTP));
        SMTP.start();
        Runtime.getRuntime().addShutdownHook(
                new Thread(() -> SMTP.stop())
        );
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        // ---- Mongo ----
        r.add("spring.mongodb.uri", MONGO::getReplicaSetUrl);
        r.add("spring.mongodb.database", () -> "security_test");

        // ---- JWT ----
        // 64-byte secrets so SHA-256 produces a valid 256-bit HMAC key
        r.add("app.jwt.access-secret",
                () -> "test-access-secret-0123456789-0123456789-0123456789");
        r.add("app.jwt.access-expiration-ms", () -> "900000");
        r.add("app.jwt.refresh-expiration-ms", () -> "604800000");

        // ---- Security policies (deterministic values for tests) ----
        r.add("app.security.require-email-verification", () -> "true");
        r.add("app.security.max-failed-attempts", () -> "5");
        r.add("app.security.lock-duration-minutes", () -> "15");
        r.add("app.security.verification-token-expiration-ms", () -> "86400000");

        // ---- Cookies: non-secure so plain-HTTP test client can send them ----
        r.add("app.cookie.secure", () -> "false");
        r.add("app.cookie.same-site", () -> "Strict");

        // ---- Mail → Greenmail ----
        r.add("spring.mail.host", () -> "127.0.0.1");
        r.add("spring.mail.port", () -> "3025");
        r.add("spring.mail.username", () -> "");
        r.add("spring.mail.password", () -> "");
        r.add("spring.mail.properties.mail.smtp.auth", () -> "false");
        r.add("spring.mail.properties.mail.smtp.starttls.enable", () -> "false");
        r.add("spring.mail.properties.mail.smtp.starttls.required", () -> "false");
        r.add("app.mail.from", () -> "test@example.com");
        r.add("app.frontend.base-url", () -> "http://localhost:5173");

        // ---- CORS ----
        r.add("app.cors.allowed-origins", () -> "http://localhost:5173");

        // ---- Rate limiting: trust nothing from XFF during tests ----
        r.add("app.rate-limit.trusted-proxies", () -> "");
    }

//    @PreDestroy
//    void shutdownSmtp() {
//        SMTP.stop();
//    }
}