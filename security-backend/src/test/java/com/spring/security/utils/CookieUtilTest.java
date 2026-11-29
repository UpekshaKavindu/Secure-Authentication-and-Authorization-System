package com.spring.security.utils;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

class CookieUtilTest {

    private CookieUtil cookieUtil;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        cookieUtil = new CookieUtil();
        ReflectionTestUtils.setField(cookieUtil, "secure",   true);
        ReflectionTestUtils.setField(cookieUtil, "sameSite", "Strict");
        response = new MockHttpServletResponse();
    }

    // ── Writing ──────────────────────────────────────────────────────────

    @Test
    void accessTokenCookie_hasAllSecurityFlags() {
        cookieUtil.createAccessTokenCookie(response, "jwt-value", 900);

        String setCookie = response.getHeader("Set-Cookie");
        assertThat(setCookie).contains("access_token=jwt-value");
        assertThat(setCookie).contains("HttpOnly");
        assertThat(setCookie).contains("Secure");
        assertThat(setCookie).contains("SameSite=Strict");
        assertThat(setCookie).contains("Path=/");
        assertThat(setCookie).contains("Max-Age=900");
    }

    @Test
    void refreshTokenCookie_usesRefreshNameAndLongerMaxAge() {
        cookieUtil.createRefreshTokenCookie(response, "uuid-value", 604800);

        String setCookie = response.getHeader("Set-Cookie");
        assertThat(setCookie).contains("refresh_token=uuid-value");
        assertThat(setCookie).contains("Max-Age=604800");
        assertThat(setCookie).contains("HttpOnly");
    }

    @Test
    void clearCookies_writesEmptyWithZeroMaxAge() {
        cookieUtil.clearCookies(response);

        var setCookies = response.getHeaders("Set-Cookie");
        assertThat(setCookies).hasSize(2);
        assertThat(setCookies).anyMatch(c ->
                c.contains("access_token=") && c.contains("Max-Age=0"));
        assertThat(setCookies).anyMatch(c ->
                c.contains("refresh_token=") && c.contains("Max-Age=0"));
    }

    // ── Reading ──────────────────────────────────────────────────────────

    @Test
    void getAccessToken_whenCookiePresent_returnsValue() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("access_token", "jwt-value"),
                new Cookie("other", "x"));
        assertThat(cookieUtil.getAccessTokenFromCookies(request)).isEqualTo("jwt-value");
    }

    @Test
    void getAccessToken_whenMissing_returnsNull() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("other", "x"));
        assertThat(cookieUtil.getAccessTokenFromCookies(request)).isNull();
    }

    @Test
    void getAccessToken_whenNoCookiesAtAll_returnsNull() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        // no setCookies — request.getCookies() returns null
        assertThat(cookieUtil.getAccessTokenFromCookies(request)).isNull();
    }
}