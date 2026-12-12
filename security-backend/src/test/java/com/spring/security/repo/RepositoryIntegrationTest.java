package com.spring.security.repo;

import com.spring.security.models.Role;
import com.spring.security.models.User;
import com.spring.security.support.AbstractIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.*;

class RepositoryIntegrationTest extends AbstractIntegrationTest {

    @Autowired UserRepository userRepo;

    @BeforeEach
    void clean() {
        userRepo.deleteAll();
    }

    @Test
    void saveAndFindByEmail_roundTrips() {
        userRepo.save(User.builder()
                .email("a@b.com").password("hash").firstName("A").lastName("B")
                .role(Role.CUSTOMER).enabled(true).build());

        var found = userRepo.findByEmail("a@b.com");
        assertThat(found).isPresent();
        assertThat(found.get().getFirstName()).isEqualTo("A");
        assertThat(found.get().getRole()).isEqualTo(Role.CUSTOMER);
        // id populated by Mongo
        assertThat(found.get().getId()).isNotBlank();
    }

    @Test
    void duplicateEmail_throwsDuplicateKeyException() {
        userRepo.save(User.builder()
                .email("a@b.com").password("h").firstName("A").lastName("B")
                .role(Role.CUSTOMER).build());

        assertThatThrownBy(() -> userRepo.save(User.builder()
                .email("a@b.com").password("h2").firstName("A2").lastName("B2")
                .role(Role.CUSTOMER).build()))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void existsByEmail_trueFalse() {
        userRepo.save(User.builder()
                .email("a@b.com").password("h").firstName("A").lastName("B")
                .role(Role.CUSTOMER).build());

        assertThat(userRepo.existsByEmail("a@b.com")).isTrue();
        assertThat(userRepo.existsByEmail("nobody@b.com")).isFalse();
    }
}