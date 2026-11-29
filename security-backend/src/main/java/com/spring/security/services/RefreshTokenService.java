package com.spring.security.services;

import com.spring.security.models.RefreshToken;
import com.spring.security.models.User;
import com.spring.security.repo.RefreshTokenRepository;
import com.spring.security.utils.AppExceptions;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    @Value("${app.jwt.refresh-expiration-ms}")
    private long refreshExpirationMs;
    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    public RefreshToken createRefreshToken(User user) {
        // revoke all existing tokens for this user (rotation)
        refreshTokenRepository.deleteByUser_Id(user.getId());

        RefreshToken token = RefreshToken.builder()
                .token(UUID.randomUUID().toString())
                .user(user)
                .expiryDate(Instant.now().plusMillis(refreshExpirationMs))
                .revoked(false)
                .build();
        return refreshTokenRepository.save(token);
    }

    public Optional<RefreshToken> findByToken(String token) {
        return refreshTokenRepository.findByToken(token);
    }

    @Transactional
    public RefreshToken rotateRefreshToken(String oldTokenValue, User user) {
        RefreshToken old = refreshTokenRepository.findByToken(oldTokenValue)
                .orElseThrow(() -> new AppExceptions.InvalidTokenException("Refresh token invalid"));

        if (old.isRevoked()) {
            // Reuse of a rotated token → suspicious. Revoke the whole family.
            log.warn("Refresh token reuse detected for user {} — revoking all sessions", user.getEmail());
            refreshTokenRepository.deleteByUser_Id(user.getId());
            throw new AppExceptions.InvalidTokenException("Refresh token revoked");
        }

        old.setRevoked(true);
        refreshTokenRepository.save(old);
        return createRefreshToken(user);
    }

    public boolean isExpired(RefreshToken token) {
        return token.getExpiryDate().isBefore(Instant.now());
    }

    // Centralized validation — RuntimeException
    public RefreshToken validateToken(String tokenValue) {
        RefreshToken token = findByToken(tokenValue)
                .orElseThrow(() -> new AppExceptions.InvalidTokenException("Refresh token invalid"));

        if (token.isRevoked()) {
            throw new AppExceptions.InvalidTokenException("Refresh token revoked");
        }
        if (isExpired(token)) {
            throw new AppExceptions.InvalidTokenException("Refresh token expired");
        }
        return token;
    }
}
