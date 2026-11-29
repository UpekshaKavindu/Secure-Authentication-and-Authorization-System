package com.spring.security;

import com.spring.security.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.mail.javamail.JavaMailSender;

import static org.assertj.core.api.Assertions.assertThat;

class SmokeTest extends AbstractIntegrationTest {

    @Autowired ApplicationContext ctx;
    @Autowired MongoTemplate mongo;
    @Autowired JavaMailSender mailSender;

    @Test
    void contextLoads() {
        assertThat(ctx).isNotNull();
    }

    @Test
    void mongoIsReachableAndIsReplicaSet() {
        // If this fails, @Transactional in AuthService will silently not work
        var hello = mongo.getDb().runCommand(new org.bson.Document("hello", 1));
        assertThat(hello.getBoolean("isWritablePrimary")).isTrue();
        assertThat(hello.getString("setName")).isNotBlank();
    }

    @Test
    void mailSenderIsWired() {
        assertThat(mailSender).isNotNull();
    }
}