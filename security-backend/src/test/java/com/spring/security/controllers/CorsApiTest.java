package com.spring.security.controllers;

import com.spring.security.support.AbstractApiTest;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

class CorsApiTest extends AbstractApiTest {

    @Test
    void preflight_fromAllowedOrigin_allowed() throws Exception {
        var r = mockMvc.perform(options("/api/auth/login")
                        .header("Origin", "http://localhost:5173")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "Content-Type"))
                .andReturn();

        assertThat(r.getResponse().getStatus()).isIn(200, 204);
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Origin"))
                .isEqualTo("http://localhost:5173");
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Credentials"))
                .isEqualTo("true");
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Methods"))
                .contains("POST");
    }

    @Test
    void preflight_fromDisallowedOrigin_hasNoAcao() throws Exception {
        var r = mockMvc.perform(options("/api/auth/login")
                        .header("Origin", "http://evil.example.com")
                        .header("Access-Control-Request-Method", "POST"))
                .andReturn();

        // Spring returns 403 with no ACAO; or 200 with no ACAO. Either is safe.
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Origin")).isNull();
    }

    @Test
    void actualRequest_fromAllowedOrigin_hasAcao() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")
                        .header("Origin", "http://localhost:5173"))
                .andReturn();

        // 401 (no auth) but CORS headers must still be present so the frontend can read it
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
        assertThat(r.getResponse().getHeader("Access-Control-Allow-Origin"))
                .isEqualTo("http://localhost:5173");
    }

    @Test
    void actualRequest_fromDisallowedOrigin_hasNoAcao() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")
                        .header("Origin", "http://evil.example.com"))
                .andReturn();

        assertThat(r.getResponse().getHeader("Access-Control-Allow-Origin")).isNull();
    }

    @Test
    void credentialsAllowedOnlyWithExplicitOrigin() throws Exception {
        // Critical security rule: Allow-Credentials=true requires explicit origin,
        // never "*". This test guards against a future config regression to "*".
        var r = mockMvc.perform(options("/api/auth/login")
                        .header("Origin", "http://localhost:5173")
                        .header("Access-Control-Request-Method", "POST"))
                .andReturn();

        String acao = r.getResponse().getHeader("Access-Control-Allow-Origin");
        assertThat(acao).isNotEqualTo("*");
        assertThat(acao).isEqualTo("http://localhost:5173");
    }
}