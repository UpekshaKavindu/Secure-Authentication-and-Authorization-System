package com.spring.security.controllers;

import com.spring.security.dto.LoginRequest;
import com.spring.security.dto.RegisterRequest;
import com.spring.security.models.Role;
import com.spring.security.models.User;
import com.spring.security.repo.UserRepository;
import com.spring.security.repo.VerificationTokenRepository;
import com.spring.security.support.AbstractApiTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

class SecurityHeadersApiTest extends AbstractApiTest {

    @Autowired UserRepository userRepo;
    @Autowired VerificationTokenRepository verifyRepo;

    @BeforeEach
    void clean() { verifyRepo.deleteAll(); userRepo.deleteAll(); }

    @Test
    void responses_includeContentSecurityPolicy() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        assertThat(r.getResponse().getHeader("Content-Security-Policy"))
                .isNotNull()
                .contains("default-src 'self'");
    }

    @Test
    void responses_includeXFrameOptionsSameOrigin() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        assertThat(r.getResponse().getHeader("X-Frame-Options"))
                .isEqualTo("SAMEORIGIN");
    }

    @Test
    void responses_includeXContentTypeOptionsNosniff() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        assertThat(r.getResponse().getHeader("X-Content-Type-Options"))
                .isEqualTo("nosniff");
    }

    @Test
    void responses_doNotIncludeLegacyXssProtection() throws Exception {
        // X-XSS-Protection is obsolete and can introduce vulnerabilities when mis-set
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        assertThat(r.getResponse().getHeader("X-XSS-Protection")).isNull();
    }

    @Test
    void responses_doNotLeakServerHeader() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        // Spring Boot disables the Server header by default; verify
        assertThat(r.getResponse().getHeader("Server")).isNull();
    }

    @Test
    void responses_doNotExposeStackTracesOnError() throws Exception {
        var r = postJson("/api/auth/login",
                new LoginRequest("nobody@x.com", "anything"));
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
        var body = r.getResponse().getContentAsString();
        assertThat(body)
                .doesNotContain("java.")
                .doesNotContain("at com.")
                .doesNotContain("Exception:");
    }
}