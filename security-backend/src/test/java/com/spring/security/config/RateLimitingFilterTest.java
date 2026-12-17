package com.spring.security.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitingFilterTest {

    private RateLimitingFilter filter;

    @BeforeEach
    void setUp() {
        filter = new RateLimitingFilter();
    }

    @Test
    void resolveClientIp_noTrustedProxies_returnsRemoteAddr() {
        ReflectionTestUtils.setField(filter, "trustedProxiesCsv", "");
        ReflectionTestUtils.invokeMethod(filter, "init");
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("1.2.3.4");
        req.addHeader("X-Forwarded-For", "9.9.9.9");
        String ip = ReflectionTestUtils.invokeMethod(filter, "resolveClientIp", req);
        assertThat(ip).isEqualTo("1.2.3.4");
    }

    @Test
    void resolveClientIp_trustedProxy_honoursXff() {
        ReflectionTestUtils.setField(filter, "trustedProxiesCsv", "1.2.3.4");
        ReflectionTestUtils.invokeMethod(filter, "init");
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("1.2.3.4");
        req.addHeader("X-Forwarded-For", "9.9.9.9, 1.2.3.4");
        String ip = ReflectionTestUtils.invokeMethod(filter, "resolveClientIp", req);
        assertThat(ip).isEqualTo("9.9.9.9");
    }
}