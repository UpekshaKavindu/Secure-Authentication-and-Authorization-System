package com.spring.security.services;

import com.spring.security.models.User;
import com.spring.security.models.VerificationToken;
import com.spring.security.repo.VerificationTokenRepository;
import com.spring.security.utils.AppExceptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {

    @Mock VerificationTokenRepository repo;
    @InjectMocks EmailVerificationService service;

    private User user;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "verificationExpirationMs", 86_400_000L);
        user = User.builder().id("u1").email("a@b.com").build();
    }

    @Test
    void createToken_deletesExistingTokensForUser() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));

        service.createVerificationToken(user);

        verify(repo).deleteByUser_Id("u1");
    }

    @Test
    void createToken_hasCorrectExpiry() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));
        Instant before = Instant.now();

        service.createVerificationToken(user);

        ArgumentCaptor<VerificationToken> captor = ArgumentCaptor.forClass(VerificationToken.class);
        verify(repo).save(captor.capture());
        VerificationToken saved = captor.getValue();
        assertThat(saved.getExpiryDate()).isAfterOrEqualTo(before.plusMillis(86_400_000L - 1000));
        assertThat(saved.getExpiryDate()).isBeforeOrEqualTo(Instant.now().plusMillis(86_400_000L + 1000));
    }

    @Test
    void createToken_generatesUUIDFormat() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));
        service.createVerificationToken(user);
        ArgumentCaptor<VerificationToken> captor = ArgumentCaptor.forClass(VerificationToken.class);
        verify(repo).save(captor.capture());
        assertThat(captor.getValue().getToken()).matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    @Test
    void createToken_startsUnused() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));
        service.createVerificationToken(user);
        ArgumentCaptor<VerificationToken> captor = ArgumentCaptor.forClass(VerificationToken.class);
        verify(repo).save(captor.capture());
        assertThat(captor.getValue().isUsed()).isFalse();
    }

    @Test
    void validate_unknownToken_throws() {
        when(repo.findByToken("x")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.validateAndConsume("x"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("invalid");
    }

    @Test
    void validate_usedToken_throws() {
        VerificationToken t = VerificationToken.builder()
                .token("tok").used(true)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("tok")).thenReturn(Optional.of(t));

        assertThatThrownBy(() -> service.validateAndConsume("tok"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("already been used");
    }

    @Test
    void validate_expiredToken_throws() {
        VerificationToken t = VerificationToken.builder()
                .token("tok").used(false)
                .expiryDate(Instant.now().minusSeconds(1)).build();
        when(repo.findByToken("tok")).thenReturn(Optional.of(t));

        assertThatThrownBy(() -> service.validateAndConsume("tok"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void validate_validToken_marksUsedAndReturnsUser() {
        VerificationToken t = VerificationToken.builder()
                .token("tok").used(false).user(user)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("tok")).thenReturn(Optional.of(t));
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));

        User result = service.validateAndConsume("tok");

        assertThat(result).isEqualTo(user);
        assertThat(t.isUsed()).isTrue();
        verify(repo).save(t);
    }
}