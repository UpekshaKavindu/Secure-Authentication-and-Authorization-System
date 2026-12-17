package com.spring.security.controllers;

import com.spring.security.dto.LoginRequest;
import com.spring.security.support.AbstractApiTest;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

class RateLimitingApiTest extends AbstractApiTest {

    @Test
    void login_eleventhRequest_returns429WithRetryAfter() throws Exception {
        // Fire 10 requests — all rate-limit-consumed.
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType("application/json")
                            .content("{\"email\":\"a@b.com\",\"password\":\"x\"}")
                            .with(req -> { req.setRemoteAddr("10.0.0.1"); return req; }))
                    .andReturn();
        }

        var r = mockMvc.perform(post("/api/auth/login")
                        .contentType("application/json")
                        .content("{\"email\":\"a@b.com\",\"password\":\"x\"}")
                        .with(req -> { req.setRemoteAddr("10.0.0.1"); return req; }))
                .andReturn();

        assertThat(r.getResponse().getStatus())
                .as("Part 1.2 B1 fix: must be 429, not 504")
                .isEqualTo(429);
        assertThat(r.getResponse().getHeader("Retry-After")).isEqualTo("60");
        assertThat(r.getResponse().getContentAsString())
                .contains("\"success\":false")
                .contains("\"error\":\"Too Many Requests\"");
    }

    @Test
    void register_isAlsoRateLimited() throws Exception {
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(post("/api/auth/register")
                            .contentType("application/json")
                            .content("{\"email\":\"a@b.com\",\"password\":\"Abcdef1!\",\"firstName\":\"A\",\"lastName\":\"B\"}")
                            .with(req -> { req.setRemoteAddr("10.0.0.2"); return req; }))
                    .andReturn();
        }
        var r = mockMvc.perform(post("/api/auth/register")
                        .contentType("application/json")
                        .content("{\"email\":\"a@b.com\",\"password\":\"Abcdef1!\",\"firstName\":\"A\",\"lastName\":\"B\"}")
                        .with(req -> { req.setRemoteAddr("10.0.0.2"); return req; }))
                .andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(429);
    }

    @Test
    void differentIpBuckets_areIsolated() throws Exception {
        // IP 10.0.0.3 exhausts its bucket
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType("application/json").content("{}")
                            .with(req -> { req.setRemoteAddr("10.0.0.3"); return req; }))
                    .andReturn();
        }
        // IP 10.0.0.4 must still be allowed
        var r = mockMvc.perform(post("/api/auth/login")
                        .contentType("application/json").content("{}")
                        .with(req -> { req.setRemoteAddr("10.0.0.4"); return req; }))
                .andReturn();
        assertThat(r.getResponse().getStatus())
                .as("Rate limit must be per-IP, not global")
                .isEqualTo(400);   // validation 400 (bad body), not 429
    }

    @Test
    void verifyEmail_isNotRateLimited() throws Exception {
        // Only login/register/resend are limited; verify must always work
        for (int i = 0; i < 15; i++) {
            var r = mockMvc.perform(get("/api/auth/verify-email")
                            .param("token", "x")
                            .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; }))
                    .andReturn();
            assertThat(r.getResponse().getStatus()).isIn(400, 401);   // not 429
        }
    }
}