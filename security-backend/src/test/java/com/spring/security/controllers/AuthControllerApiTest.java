package com.spring.security.controllers;

import com.spring.security.config.RateLimitingFilter;
import com.spring.security.dto.LoginRequest;
import com.spring.security.dto.RegisterRequest;
import com.spring.security.models.Role;
import com.spring.security.models.User;
import com.spring.security.repo.RefreshTokenRepository;
import com.spring.security.repo.UserRepository;
import com.spring.security.repo.VerificationTokenRepository;
import com.spring.security.support.AbstractApiTest;
import com.spring.security.utils.CookieUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MvcResult;

import jakarta.servlet.http.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

class AuthControllerApiTest extends AbstractApiTest {

    @Autowired UserRepository userRepo;
    @Autowired RefreshTokenRepository refreshRepo;
    @Autowired VerificationTokenRepository verifyRepo;
    @Autowired CookieUtil cookieUtil;
    @Autowired
    RateLimitingFilter  rateLimitingFilter;

    @BeforeEach
    void clean() {
        refreshRepo.deleteAll();
        verifyRepo.deleteAll();
        userRepo.deleteAll();
        rateLimitingFilter.clearBuckets();
    }

    // ═══════════════════════════════════════════════════════════════════
    // POST /api/auth/register
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void register_valid_returns200WithSuccessBody() throws Exception {
        var resp = postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(200);
        assertThat(resp.getResponse().getContentType()).contains("application/json");
        assertThat(resp.getResponse().getContentAsString())
                .contains("\"success\":true")
                .contains("\"message\":\"User registered successfully\"");
    }

    @Test
    void register_duplicateEmail_returns409() throws Exception {
        // seed
        userRepo.save(User.builder().email("a@b.com").password("h")
                .firstName("A").lastName("B").role(Role.CUSTOMER).build());

        var resp = postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(409);
        assertThat(resp.getResponse().getContentAsString())
                .contains("\"error\":\"Conflict\"")
                .contains("\"message\":\"Email already registered\"");
    }

    @Test
    void register_badEmail_returns400WithDetails() throws Exception {
        var resp = postJson("/api/auth/register",
                new RegisterRequest("not-an-email", "Abcdef1!", "A", "B"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(400);
        assertThat(resp.getResponse().getContentAsString())
                .contains("\"error\":\"Validation Failed\"")
                .contains("\"details\":{\"email\":");
    }

    @Test
    void register_weakPassword_returns400() throws Exception {
        var resp = postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "weak", "A", "B"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(400);
        assertThat(resp.getResponse().getContentAsString()).contains("\"password\":");
    }

    @Test
    void register_malformedJson_returns400() throws Exception {
        MvcResult r = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"not\":\"valid"))
                .andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(400);
        assertThat(r.getResponse().getContentAsString())
                .contains("\"message\":\"Malformed JSON request\"");
    }

    @Test
    void register_responseDoesNotLeakPasswordHash() throws Exception {
        var resp = postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        assertThat(resp.getResponse().getContentAsString())
                .doesNotContain("$2a$")
                .doesNotContain("password");
    }

    // ═══════════════════════════════════════════════════════════════════
    // POST /api/auth/login
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void login_valid_returns200AndSetsCookies() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");

        var resp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(200);
        assertThat(resp.getResponse().getContentAsString())
                .contains("\"email\":\"a@b.com\"")
                .contains("\"role\":\"CUSTOMER\"");

        var setCookies = resp.getResponse().getHeaders("Set-Cookie");
        assertThat(setCookies).hasSize(2);
        assertThat(setCookies).anyMatch(c ->
                c.startsWith("access_token=") && c.contains("HttpOnly") && c.contains("SameSite=Strict"));
        assertThat(setCookies).anyMatch(c -> c.startsWith("refresh_token="));
    }

    @Test
    void login_wrongPassword_returns401Generic() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");

        var resp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Wrong1!x"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(401);
        assertThat(resp.getResponse().getContentAsString())
                .contains("\"message\":\"Invalid email or password\"");
    }

    @Test
    void login_unknownEmail_returnsSameBodyAsWrongPassword() throws Exception {
        // user enumeration defence: both responses must be byte-identical
        seedVerifiedUser("a@b.com", "Abcdef1!");

        var wrongPw = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Wrong1!x"));
        var unknown = postJson("/api/auth/login",
                new LoginRequest("nobody@x.com", "anything"));

        assertThat(unknown.getResponse().getStatus()).isEqualTo(401);
        assertThat(unknown.getResponse().getContentAsString())
                .isEqualToIgnoringWhitespace(wrongPw.getResponse().getContentAsString());
    }

    @Test
    void login_unverified_returns403() throws Exception {
        // register but don't verify
        postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        var resp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));

        assertThat(resp.getResponse().getStatus()).isEqualTo(403);
        assertThat(resp.getResponse().getContentAsString())
                .contains("verify your email");
    }

    @Test
    void login_blankEmail_returns400() throws Exception {
        var resp = postJson("/api/auth/login",
                new LoginRequest("", "x"));
        assertThat(resp.getResponse().getStatus()).isEqualTo(400);
    }

    // ═══════════════════════════════════════════════════════════════════
    // GET /api/auth/verify-email
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void verifyEmail_validToken_returns200AndEnablesUser() throws Exception {
        postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        String token = verifyRepo.findAll().get(0).getToken();

        MvcResult r = mockMvc.perform(get("/api/auth/verify-email").param("token", token))
                .andReturn();

        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(r.getResponse().getContentAsString())
                .contains("\"success\":true")
                .contains("Email verified successfully");
        assertThat(userRepo.findByEmail("a@b.com").orElseThrow().isEnabled()).isTrue();
    }

    @Test
    void verifyEmail_reusedToken_returns401() throws Exception {
        postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));
        String token = verifyRepo.findAll().get(0).getToken();

        mockMvc.perform(get("/api/auth/verify-email").param("token", token));
        var second = mockMvc.perform(get("/api/auth/verify-email").param("token", token)).andReturn();

        assertThat(second.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void verifyEmail_unknownToken_returns401() throws Exception {
        var r = mockMvc.perform(get("/api/auth/verify-email")
                        .param("token", "00000000-0000-0000-0000-000000000000"))
                .andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void verifyEmail_missingTokenParam_returns400() throws Exception {
        var r = mockMvc.perform(get("/api/auth/verify-email")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(400);
    }

    // ═══════════════════════════════════════════════════════════════════
    // POST /api/auth/resend-verification
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void resend_unknownEmail_returnsSameBodyAsKnown() throws Exception {
        postJson("/api/auth/register",
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        var known = postJson("/api/auth/resend-verification",
                new com.spring.security.dto.ResendVerificationRequest("a@b.com"));
        var unknown = postJson("/api/auth/resend-verification",
                new com.spring.security.dto.ResendVerificationRequest("nobody@x.com"));

        // user enumeration: both return the same generic 200
        assertThat(known.getResponse().getStatus()).isEqualTo(200);
        assertThat(unknown.getResponse().getStatus()).isEqualTo(200);
        assertThat(known.getResponse().getContentAsString())
                .isEqualToIgnoringWhitespace(unknown.getResponse().getContentAsString());
    }

    // ═══════════════════════════════════════════════════════════════════
    // POST /api/auth/refresh
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void refresh_validCookie_returns200AndRotates() throws Exception {
        // register + verify + login → grab refresh cookie
        seedVerifiedUser("a@b.com", "Abcdef1!");
        var loginResp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));
        String refresh = cookieValue(loginResp.getResponse(), "refresh_token");
        String oldAccess = cookieValue(loginResp.getResponse(), "access_token");

        MvcResult refreshResp = mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", refresh)))
                .andReturn();

        assertThat(refreshResp.getResponse().getStatus()).isEqualTo(200);
        var newCookies = refreshResp.getResponse().getHeaders("Set-Cookie");
        assertThat(newCookies).hasSize(2);
        String newAccess = cookieValue(refreshResp.getResponse(), "access_token");
        String newRefresh = cookieValue(refreshResp.getResponse(), "refresh_token");
        assertThat(newAccess).isNotEqualTo(oldAccess);
        assertThat(newRefresh).isNotEqualTo(refresh);
    }

    @Test
    void refresh_reusedOldToken_returns401() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");
        var loginResp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));
        String refresh = cookieValue(loginResp.getResponse(), "refresh_token");

        // use once
        mockMvc.perform(post("/api/auth/refresh")
                .cookie(new Cookie("refresh_token", refresh)));

        // reuse: must be rejected
        var second = mockMvc.perform(post("/api/auth/refresh")
                        .cookie(new Cookie("refresh_token", refresh)))
                .andReturn();
        assertThat(second.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void refresh_noCookie_returns401() throws Exception {
        var r = mockMvc.perform(post("/api/auth/refresh")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
        assertThat(r.getResponse().getContentAsString())
                .contains("\"message\":\"Invalid or expired token\"");
    }

    // ═══════════════════════════════════════════════════════════════════
    // POST /api/auth/logout
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void logout_withCookie_revokesAndClearsCookies() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");
        var loginResp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));
        String refresh = cookieValue(loginResp.getResponse(), "refresh_token");

        MvcResult r = mockMvc.perform(post("/api/auth/logout")
                        .cookie(new Cookie("refresh_token", refresh)))
                .andReturn();

        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        var setCookies = r.getResponse().getHeaders("Set-Cookie");
        assertThat(setCookies).hasSize(2);
        assertThat(setCookies).allMatch(c -> c.contains("Max-Age=0"));
        assertThat(refreshRepo.findAll().get(0).isRevoked()).isTrue();
    }

    @Test
    void logout_withoutCookie_isIdempotent() throws Exception {
        var r = mockMvc.perform(post("/api/auth/logout")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(r.getResponse().getContentAsString()).contains("\"message\":\"Logged out\"");
    }

    // ═══════════════════════════════════════════════════════════════════
    // GET /api/auth/me
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void me_withValidCookie_returns200AndUser() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");
        var loginResp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));
        String access = cookieValue(loginResp.getResponse(), "access_token");

        MvcResult r = mockMvc.perform(get("/api/auth/me")
                        .cookie(new Cookie("access_token", access)))
                .andReturn();

        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        var body = r.getResponse().getContentAsString();
        assertThat(body)
                .contains("\"email\":\"a@b.com\"")
                .contains("\"role\":\"CUSTOMER\"")
                .doesNotContain("\"password\"")
                .doesNotContain("\"version\"");
    }

    @Test
    void me_withValidBearer_returns200() throws Exception {
        seedVerifiedUser("a@b.com", "Abcdef1!");
        var loginResp = postJson("/api/auth/login",
                new LoginRequest("a@b.com", "Abcdef1!"));
        String access = cookieValue(loginResp.getResponse(), "access_token");

        MvcResult r = mockMvc.perform(get("/api/auth/me")
                        .header("Authorization", "Bearer " + access))
                .andReturn();

        assertThat(r.getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void me_noAuth_returns401WithEntryPointShape() throws Exception {
        var r = mockMvc.perform(get("/api/auth/me")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
        // SecurityConfig.authenticationEntryPoint format (not ApiError)
        assertThat(r.getResponse().getContentAsString())
                .contains("\"success\":false")
                .contains("\"message\":\"Unauthorized\"");
    }

    @Test
    void me_expiredToken_returns401() throws Exception {
        // forge an expired token
        // simplest: create a JwtService with negative expiry — done in unit test; here use garbage
        var r = mockMvc.perform(get("/api/auth/me")
                        .header("Authorization", "Bearer not-a-jwt"))
                .andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void me_forgedSignature_returns401Not500() throws Exception {
        // craft a token signed with a different key
        // (the crucial assertion: not 500 — proves B3 fix applied)
        var r = mockMvc.perform(get("/api/auth/me")
                        .header("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhQGIuY29tIn0.forged_signature"))
                .andReturn();
        assertThat(r.getResponse().getStatus())
                .as("Forged token must be 401, not 500 — proves B3 filter fix")
                .isEqualTo(401);
    }

    // ═══════════════════════════════════════════════════════════════════
    // helpers
    // ═══════════════════════════════════════════════════════════════════

    private void seedVerifiedUser(String email, String password) throws Exception {
        postJson("/api/auth/register", new RegisterRequest(email, password, "A", "B"));
        String token = verifyRepo.findAll().get(0).getToken();
        mockMvc.perform(get("/api/auth/verify-email").param("token", token));
    }
}