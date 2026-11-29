package com.spring.security.dto;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RequestValidationTest {

    private static Validator validator;
    private static ValidatorFactory factory;

    @BeforeAll
    static void init() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void close() { factory.close(); }

    private Set<ConstraintViolation<Object>> violations(Object dto) {
        return (Set) validator.validate(dto);
    }

    // ── RegisterRequest: email ───────────────────────────────────────────

    @Test
    void register_validEmail_passes() {
        var r = new RegisterRequest("a@b.co", "Abcdef1!", "A", "B");
        assertThat(violations(r)).isEmpty();
    }

    @Test
    void register_blankEmail_fails() {
        var r = new RegisterRequest("", "Abcdef1!", "A", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("email"));
    }

    @Test
    void register_malformedEmail_fails() {
        var r = new RegisterRequest("not-an-email", "Abcdef1!", "A", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("email"));
    }

    // ── RegisterRequest: password ────────────────────────────────────────

    @Test
    void register_passwordWithoutUppercase_fails() {
        var r = new RegisterRequest("a@b.co", "abcdef1!", "A", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    @Test
    void register_passwordWithoutDigit_fails() {
        var r = new RegisterRequest("a@b.co", "Abcdefg!", "A", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    @Test
    void register_passwordWithoutSpecial_fails() {
        var r = new RegisterRequest("a@b.co", "Abcdefg1", "A", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    @Test
    void register_passwordTooShort_fails() {
        var r = new RegisterRequest("a@b.co", "Ab1!", "A", "B");   // 4 chars
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    @Test
    void register_strongPassword_passes() {
        var r = new RegisterRequest("a@b.co", "Abcdef1!", "A", "B");
        assertThat(violations(r)).noneMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    // ── RegisterRequest: names ───────────────────────────────────────────

    @Test
    void register_blankFirstName_fails() {
        var r = new RegisterRequest("a@b.co", "Abcdef1!", "", "B");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("firstName"));
    }

    @Test
    void register_nullLastName_fails() {
        var r = new RegisterRequest("a@b.co", "Abcdef1!", "A", null);
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("lastName"));
    }

    // ── LoginRequest ────────────────────────────────────────────────────

    @Test
    void login_valid_passes() {
        var r = new LoginRequest();
        r.setEmail("a@b.co"); r.setPassword("anything");
        assertThat(violations(r)).isEmpty();
    }

    @Test
    void login_blankPassword_fails() {
        var r = new LoginRequest();
        r.setEmail("a@b.co"); r.setPassword("");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("password"));
    }

    @Test
    void login_malformedEmail_fails() {
        var r = new LoginRequest();
        r.setEmail("bad"); r.setPassword("x");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("email"));
    }

    // ── ResendVerificationRequest ───────────────────────────────────────

    @Test
    void resend_blankEmail_fails() {
        var r = new ResendVerificationRequest();
        r.setEmail("");
        assertThat(violations(r)).anyMatch(v -> v.getPropertyPath().toString().equals("email"));
    }
}