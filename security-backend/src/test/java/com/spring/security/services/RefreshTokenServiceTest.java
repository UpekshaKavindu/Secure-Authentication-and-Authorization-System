package com.spring.security.services;

import com.spring.security.models.RefreshToken;
import com.spring.security.models.User;
import com.spring.security.repo.RefreshTokenRepository;
import com.spring.security.utils.AppExceptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    @Mock RefreshTokenRepository repo;
    @Mock JwtService jwtService;
    @InjectMocks RefreshTokenService service;

    private User user;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "refreshExpirationMs", 604_800_000L);
        user = User.builder().id("u1").email("a@b.com").build();
    }

    @Test
    void createToken_deletesPreviousTokens() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));

        service.createRefreshToken(user);

        verify(repo).deleteByUser_Id("u1");
    }

    @Test
    void createToken_isUUIDAndNotRevoked() {
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));
        RefreshToken t = service.createRefreshToken(user);
        assertThat(t.getToken()).matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        assertThat(t.isRevoked()).isFalse();
    }

    @Test
    void validate_unknown_throws() {
        when(repo.findByToken("x")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.validateToken("x"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("invalid");
    }

    @Test
    void validate_revoked_throws() {
        RefreshToken t = RefreshToken.builder()
                .token("x").revoked(true)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("x")).thenReturn(Optional.of(t));

        assertThatThrownBy(() -> service.validateToken("x"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("revoked");
    }

    @Test
    void validate_expired_throws() {
        RefreshToken t = RefreshToken.builder()
                .token("x").revoked(false)
                .expiryDate(Instant.now().minusSeconds(1)).build();
        when(repo.findByToken("x")).thenReturn(Optional.of(t));

        assertThatThrownBy(() -> service.validateToken("x"))
                .isInstanceOf(AppExceptions.InvalidTokenException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void validate_valid_returns() {
        RefreshToken t = RefreshToken.builder()
                .token("x").revoked(false)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("x")).thenReturn(Optional.of(t));
        assertThat(service.validateToken("x")).isEqualTo(t);
    }

    @Test
    void rotate_deletesOldAndCreatesNew() {
        RefreshToken old = RefreshToken.builder().token("old").revoked(false)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("old")).thenReturn(Optional.of(old));
        when(repo.save(any())).thenAnswer(i -> i.getArgument(0));

        RefreshToken newTok = service.rotateRefreshToken("old", user);

        assertThat(newTok.getToken()).isNotEqualTo("old");
        verify(repo).deleteByUser_Id("u1");
    }

    @Test
    void rotate_unknownToken_throws() {
        when(repo.findByToken("ghost")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.rotateRefreshToken("ghost", user))
                .isInstanceOf(AppExceptions.InvalidTokenException.class);
    }

    @Test
    void rotate_revokedToken_cascadesAndThrows() {
        RefreshToken revoked = RefreshToken.builder().token("r").revoked(true)
                .expiryDate(Instant.now().plusSeconds(3600)).build();
        when(repo.findByToken("r")).thenReturn(Optional.of(revoked));

        assertThatThrownBy(() -> service.rotateRefreshToken("r", user))
                .isInstanceOf(AppExceptions.InvalidTokenException.class);
        verify(repo).deleteByUser_Id("u1");
    }
}