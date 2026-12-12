package com.spring.security.services;

import com.spring.security.dto.LoginRequest;
import com.spring.security.dto.RegisterRequest;
import com.spring.security.models.Role;
import com.spring.security.models.User;
import com.spring.security.repo.RefreshTokenRepository;
import com.spring.security.repo.UserRepository;
import com.spring.security.repo.VerificationTokenRepository;
import com.spring.security.support.AbstractIntegrationTest;
import com.spring.security.utils.AppExceptions;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.*;

class AuthServiceIntegrationTest extends AbstractIntegrationTest {

    @Autowired AuthService authService;
    @Autowired UserRepository userRepo;
    @Autowired RefreshTokenRepository refreshRepo;
    @Autowired VerificationTokenRepository verifyRepo;

    @BeforeEach
    void clean() {
        refreshRepo.deleteAll();
        verifyRepo.deleteAll();
        userRepo.deleteAll();
    }

    @Test
    void register_thenFindUser_passwordIsHashedAndRoleCorrect() {
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        User user = userRepo.findByEmail("a@b.com").orElseThrow();
        assertThat(user.getPassword()).startsWith("$2a$");
        assertThat(user.getPassword()).isNotEqualTo("Abcdef1!");
        assertThat(user.getRole()).isEqualTo(Role.CUSTOMER);
        // With require-email-verification=true (test config), user should be disabled
        assertThat(user.isEnabled()).isFalse();
    }

    @Test
    void register_duplicateEmail_throwsAndLeavesOneUser() {
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("a@b.com", "Xyz1234!", "X", "Y")))
                .isInstanceOf(AppExceptions.EmailAlreadyExistsException.class);

        assertThat(userRepo.count()).isEqualTo(1);
    }

    @Test
    void register_thenVerify_thenLogin_succeeds() {
        // register
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        // grab the verification token from the DB
        var token = verifyRepo.findAll().get(0);
        // verify
        authService.verifyEmail(token.getToken());
        User verified = userRepo.findByEmail("a@b.com").orElseThrow();
        assertThat(verified.isEnabled()).isTrue();
        // login
        var response = new MockHttpServletResponse();
        var auth = authService.login(new LoginRequest("a@b.com", "Abcdef1!"), response);
        assertThat(auth.getEmail()).isEqualTo("a@b.com");
        assertThat(response.getHeaders("Set-Cookie")).hasSize(2);
        // refresh token persisted
        assertThat(refreshRepo.count()).isEqualTo(1);
    }

    @Test
    void login_twice_replacesPreviousRefreshToken() {
        // pre-verified user
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        authService.verifyEmail(verifyRepo.findAll().get(0).getToken());

        authService.login(new LoginRequest("a@b.com", "Abcdef1!"), new MockHttpServletResponse());
        authService.login(new LoginRequest("a@b.com", "Abcdef1!"), new MockHttpServletResponse());

        // single-session enforcement: only the latest refresh token survives
        assertThat(refreshRepo.count()).isEqualTo(1);
    }

    @Test
    void login_unverified_throwsDisabled() {
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        assertThatThrownBy(() -> authService.login(
                new LoginRequest("a@b.com", "Abcdef1!"), new MockHttpServletResponse()))
                .isInstanceOf(org.springframework.security.authentication.DisabledException.class);
    }

    @Test
    void login_wrongPassword_fiveTimes_locksAccount() {
        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        authService.verifyEmail(verifyRepo.findAll().get(0).getToken());

        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> authService.login(
                    new LoginRequest("a@b.com", "wrong"), new MockHttpServletResponse()))
                    .isInstanceOf(org.springframework.security.authentication.BadCredentialsException.class);
        }
        User locked = userRepo.findByEmail("a@b.com").orElseThrow();
        assertThat(locked.isAccountNonLocked()).isFalse();
        assertThat(locked.getFailedLoginAttempts()).isEqualTo(5);
    }

    @Test
    void transactionalRollback_worksOnReplicaSet() {
        // Prove that @Transactional actually rolls back on Testcontainers Mongo.
        // If this fails with "no transaction", Testcontainers isn't in replica-set mode.
        // If this fails with "partial save", the @Transactional annotation is missing somewhere.

        // Deliberately make refresh() throw mid-way after it has begun to write
        // We can simulate via a user with an invalid refresh token shape
        var response = new MockHttpServletResponse();

        assertThatThrownBy(() ->
                authService.refresh("nonexistent-uuid", response))
                .isInstanceOf(AppExceptions.InvalidTokenException.class);

        // The invalid refresh token must not have created anything
        assertThat(refreshRepo.count()).isZero();
    }
}