package com.spring.security.services;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Date;

import static org.assertj.core.api.Assertions.*;

class JwtServiceTest {

    private static final String ACCESS_SECRET  = "test-access-secret-0123456789-0123456789-0123456789";
    private static final String OTHER_SECRET   = "another-secret-0123456789-0123456789-0123456789-xy";
    private static final long   ACCESS_EXP_MS  = 900_000L;

    private JwtService jwtService;

    @BeforeEach
    void setUp() {
        jwtService = new JwtService();
        // Spring @Value injection doesn't happen in a plain unit test — set the fields reflectively
        ReflectionTestUtils.setField(jwtService, "accessSecret",     ACCESS_SECRET);
        ReflectionTestUtils.setField(jwtService, "accessExpiration", ACCESS_EXP_MS);
    }

    // ── Generation ────────────────────────────────────────────────────────

    @Test
    void generatedAccessToken_hasThreeParts() {
        String token = jwtService.generateAccessToken("a@b.com");
        assertThat(token).isNotBlank();
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    void generatedAccessToken_subjectEqualsUsername() {
        String token = jwtService.generateAccessToken("a@b.com");
        assertThat(jwtService.extractUsername(token, ACCESS_SECRET)).isEqualTo("a@b.com");
    }

    @Test
    void generatedAccessToken_expiryMatchesConfiguredDuration() {
        String token = jwtService.generateAccessToken("a@b.com");
        var claims = Jwts.parser()
                .verifyWith(signingKey(ACCESS_SECRET))
                .build().parseSignedClaims(token).getPayload();
        long lifetimeMs = claims.getExpiration().getTime() - claims.getIssuedAt().getTime();
        // tolerance: the two calls happen microseconds apart, allow ±1s
        assertThat(lifetimeMs).isBetween(ACCESS_EXP_MS - 1_000, ACCESS_EXP_MS + 1_000);
    }

    // ── Validation: happy path ───────────────────────────────────────────

    @Test
    void validToken_matchingUsername_isAccepted() {
        String token = jwtService.generateAccessToken("a@b.com");
        assertThat(jwtService.isTokenValid(token, "a@b.com", ACCESS_SECRET)).isTrue();
    }

    @Test
    void validToken_differentUsername_isRejected() {
        String token = jwtService.generateAccessToken("a@b.com");
        assertThat(jwtService.isTokenValid(token, "x@y.com", ACCESS_SECRET)).isFalse();
    }

    // ── Validation: attacks ──────────────────────────────────────────────

    @Test
    void tokenSignedWithOtherSecret_isRejected() {
        String forged = Jwts.builder()
                .subject("a@b.com")
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(signingKey(OTHER_SECRET))
                .compact();
        assertThatThrownBy(() -> jwtService.isTokenValid(forged, "a@b.com", ACCESS_SECRET))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void algNoneToken_isRejected() {
        // header {"alg":"none"} / payload {"sub":"a@b.com"} / empty signature
        String header = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = b64("{\"sub\":\"a@b.com\",\"exp\":" + (System.currentTimeMillis()/1000 + 3600) + "}");
        String forged = header + "." + payload + ".";

        assertThatThrownBy(() -> jwtService.extractUsername(forged, ACCESS_SECRET))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void tamperedPayload_isRejected() {
        String real = jwtService.generateAccessToken("a@b.com");
        String[] parts = real.split("\\.");
        String tamperedPayload = b64("{\"sub\":\"attacker@evil.com\",\"exp\":9999999999}");
        String tampered = parts[0] + "." + tamperedPayload + "." + parts[2];

        assertThatThrownBy(() -> jwtService.extractUsername(tampered, ACCESS_SECRET))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void expiredToken_throwsExpiredJwtException() {
        JwtService shortLived = new JwtService();
        ReflectionTestUtils.setField(shortLived, "accessSecret", ACCESS_SECRET);
        ReflectionTestUtils.setField(shortLived, "accessExpiration", -1000L);   // already expired

        String expired = shortLived.generateAccessToken("a@b.com");
        assertThatThrownBy(() -> jwtService.isTokenValid(expired, "a@b.com", ACCESS_SECRET))
                .isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    void malformedToken_throwsJwtException() {
        assertThatThrownBy(() -> jwtService.extractUsername("not-a-jwt", ACCESS_SECRET))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void emptyToken_throwsIllegalArgumentExceptionOrJwtException() {
        assertThatThrownBy(() -> jwtService.extractUsername("", ACCESS_SECRET))
                .isInstanceOfAny(JwtException.class, IllegalArgumentException.class);
    }

    // ── Signing-key derivation ───────────────────────────────────────────

    @Test
    void signingKey_isDeterministicForSameSecret() {
        // Two services with the same secret must accept each other's tokens
        JwtService a = new JwtService();
        JwtService b = new JwtService();
        ReflectionTestUtils.setField(a, "accessSecret", ACCESS_SECRET);
        ReflectionTestUtils.setField(a, "accessExpiration", ACCESS_EXP_MS);
        ReflectionTestUtils.setField(b, "accessSecret", ACCESS_SECRET);
        ReflectionTestUtils.setField(b, "accessExpiration", ACCESS_EXP_MS);

        String token = a.generateAccessToken("a@b.com");
        assertThat(b.isTokenValid(token, "a@b.com", ACCESS_SECRET)).isTrue();
    }

    @Test
    void differentSecrets_produceDifferentKeys() {
        String token = jwtService.generateAccessToken("a@b.com");
        assertThatThrownBy(() -> jwtService.isTokenValid(token, "a@b.com", OTHER_SECRET))
                .isInstanceOf(JwtException.class);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private static javax.crypto.SecretKey signingKey(String secret) {
        try {
            byte[] hashed = MessageDigest.getInstance("SHA-256")
                    .digest(secret.getBytes(StandardCharsets.UTF_8));
            return Keys.hmacShaKeyFor(hashed);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static String b64(String s) {
        return java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}