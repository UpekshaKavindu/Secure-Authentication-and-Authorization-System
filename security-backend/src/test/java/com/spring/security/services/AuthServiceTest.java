package com.spring.security.services;

import com.spring.security.dto.LoginRequest;
import com.spring.security.dto.RegisterRequest;
import com.spring.security.models.RefreshToken;
import com.spring.security.models.Role;
import com.spring.security.models.User;
import com.spring.security.repo.RefreshTokenRepository;
import com.spring.security.repo.UserRepository;
import com.spring.security.utils.AppExceptions;
import com.spring.security.utils.CookieUtil;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailSendException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock UserRepository userRepository;
    @Mock RefreshTokenRepository refreshTokenRepository;
    @Mock PasswordEncoder passwordEncoder;
    @Mock AuthenticationManager authenticationManager;
    @Mock JwtService jwtService;
    @Mock RefreshTokenService refreshTokenService;
    @Mock CookieUtil cookieUtil;
    @Mock MailService mailService;
    @Mock EmailVerificationService emailVerificationService;
    @Mock HttpServletResponse httpResponse;

    @InjectMocks AuthService authService;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(authService, "accessExpMs",        900_000L);
        ReflectionTestUtils.setField(authService, "refreshExpMs",       604_800_000L);
        ReflectionTestUtils.setField(authService, "maxFailedAttempts",  5);
        ReflectionTestUtils.setField(authService, "lockDurationMinutes", 15);
        ReflectionTestUtils.setField(authService, "requireEmailVerification", true);
    }

    // ═══════════════════════════════════════════════════════════════════
    // register()
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void register_duplicateEmail_throws() {
        when(userRepository.existsByEmail("a@b.com")).thenReturn(true);
        var req = new RegisterRequest("a@b.com", "Abcdef1!", "A", "B");

        assertThatThrownBy(() -> authService.register(req))
                .isInstanceOf(AppExceptions.EmailAlreadyExistsException.class);
        verify(userRepository, never()).save(any());
        verify(emailVerificationService, never()).createVerificationToken(any());
    }

    @Test
    void register_newUser_hashesPassword() {
        when(userRepository.existsByEmail("a@b.com")).thenReturn(false);
        when(passwordEncoder.encode("Abcdef1!")).thenReturn("$2a$10$hashed");
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));
        when(emailVerificationService.createVerificationToken(any()))
                .thenReturn(com.spring.security.models.VerificationToken.builder().token("tok").build());

        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getPassword()).isEqualTo("$2a$10$hashed");
        assertThat(captor.getValue().getPassword()).isNotEqualTo("Abcdef1!");
    }

    @Test
    void register_assignsCustomerRole() {
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("hash");
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));
        when(emailVerificationService.createVerificationToken(any()))
                .thenReturn(com.spring.security.models.VerificationToken.builder().token("tok").build());

        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getRole()).isEqualTo(Role.CUSTOMER);
    }

    @Test
    void register_withVerificationRequired_sendsEmail() {
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("hash");
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));
        when(emailVerificationService.createVerificationToken(any()))
                .thenReturn(com.spring.security.models.VerificationToken.builder().token("tok").build());

        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        verify(mailService).sendVerificationEmail(eq("a@b.com"), eq("A"), eq("tok"));
    }

    @Test
    void register_withVerificationDisabled_skipsEmail() {
        ReflectionTestUtils.setField(authService, "requireEmailVerification", false);
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("hash");
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        authService.register(new RegisterRequest("a@b.com", "Abcdef1!", "A", "B"));

        verifyNoInteractions(mailService, emailVerificationService);
    }

    @Test
    void register_mailFails_userStillSaved() {
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("hash");
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));
        when(emailVerificationService.createVerificationToken(any()))
                .thenReturn(com.spring.security.models.VerificationToken.builder().token("tok").build());
        doThrow(new MailSendException("smtp down"))
                .when(mailService).sendVerificationEmail(anyString(), anyString(), anyString());

        assertThatCode(() -> authService.register(
                new RegisterRequest("a@b.com", "Abcdef1!", "A", "B")))
                .doesNotThrowAnyException();
        verify(userRepository).save(any());
    }

    // ═══════════════════════════════════════════════════════════════════
    // login()
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void login_unknownEmail_throwsGenericException() {
        when(userRepository.findByEmail("nobody@x.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login(
                loginReq("nobody@x.com", "any"), httpResponse))
                .isInstanceOf(AppExceptions.UserNotFoundException.class)
                .hasMessageContaining("Invalid credentials");
    }

    @Test
    void login_wrongPassword_throwsBadCredentials() {
        User user = baseUser();
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any()))
                .thenThrow(new BadCredentialsException("bad"));

        assertThatThrownBy(() -> authService.login(
                loginReq("a@b.com", "wrong"), httpResponse))
                .isInstanceOf(BadCredentialsException.class);

        // Failed-attempt counter incremented
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository, atLeastOnce()).save(captor.capture());
        assertThat(captor.getAllValues()).anyMatch(u -> u.getFailedLoginAttempts() == 1);
    }

    @Test
    void login_fiveFailures_lockAccount() {
        User user = baseUser();
        user.setFailedLoginAttempts(4);
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any()))
                .thenThrow(new BadCredentialsException("bad"));

        assertThatThrownBy(() -> authService.login(
                loginReq("a@b.com", "wrong"), httpResponse))
                .isInstanceOf(BadCredentialsException.class);

        assertThat(user.isAccountNonLocked()).isFalse();
        assertThat(user.getFailedLoginAttempts()).isEqualTo(5);
        assertThat(user.getLockTime()).isNotNull();
    }

    @Test
    void login_lockedAccount_throwsAccountLocked() {
        User user = baseUser();
        user.setAccountNonLocked(false);
        user.setFailedLoginAttempts(5);
        user.setLockTime(LocalDateTime.now().minusMinutes(5));   // still within 15-min lock
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(
                loginReq("a@b.com", "anything"), httpResponse))
                .isInstanceOf(AppExceptions.AccountLockedException.class);
    }

    @Test
    void login_expiredLock_autoUnlocks() {
        User user = baseUser();
        user.setAccountNonLocked(false);
        user.setFailedLoginAttempts(5);
        user.setLockTime(LocalDateTime.now().minusMinutes(16));  // beyond 15-min lock
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any()))
                .thenReturn(mock(Authentication.class));
        setupSuccessfulLogin(user);

        authService.login(loginReq("a@b.com", "correct"), httpResponse);

        assertThat(user.isAccountNonLocked()).isTrue();
        assertThat(user.getFailedLoginAttempts()).isZero();
    }

    @Test
    void login_unverifiedUser_throwsDisabledException() {
        User user = baseUser();
        user.setEnabled(false);
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any()))
                .thenThrow(new DisabledException("disabled"));

        assertThatThrownBy(() -> authService.login(
                loginReq("a@b.com", "correct"), httpResponse))
                .isInstanceOf(DisabledException.class);
    }

    @Test
    void login_success_setsCookiesAndReturnsResponse() {
        User user = baseUser();
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any()))
                .thenReturn(mock(Authentication.class));
        setupSuccessfulLogin(user);

        var response = authService.login(loginReq("a@b.com", "correct"), httpResponse);

        assertThat(response.getEmail()).isEqualTo("a@b.com");
        assertThat(response.getRole()).isEqualTo("CUSTOMER");
        verify(cookieUtil).createAccessTokenCookie(eq(httpResponse), eq("access-jwt"), eq(900));
        verify(cookieUtil).createRefreshTokenCookie(eq(httpResponse), anyString(), eq(604800));
    }

    // ═══════════════════════════════════════════════════════════════════
    // verifyEmail()
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void verifyEmail_validToken_enablesUser() {
        User user = baseUser();
        user.setEnabled(false);
        when(emailVerificationService.validateAndConsume("tok")).thenReturn(user);

        authService.verifyEmail("tok");

        assertThat(user.isEnabled()).isTrue();
        verify(userRepository).save(user);
    }

    // ═══════════════════════════════════════════════════════════════════
    // resendVerification()
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void resendVerification_unknownEmail_doesNothing() {
        when(userRepository.findByEmail("x@y.com")).thenReturn(Optional.empty());
        authService.resendVerification("x@y.com");
        verifyNoInteractions(mailService, emailVerificationService);
    }

    @Test
    void resendVerification_verifiedUser_doesNotResend() {
        User user = baseUser();
        user.setEnabled(true);
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        authService.resendVerification("a@b.com");
        verifyNoInteractions(mailService);
    }

    @Test
    void resendVerification_unverifiedUser_sendsEmail() {
        User user = baseUser();
        user.setEnabled(false);
        when(userRepository.findByEmail("a@b.com")).thenReturn(Optional.of(user));
        when(emailVerificationService.createVerificationToken(user))
                .thenReturn(com.spring.security.models.VerificationToken.builder().token("tok2").build());

        authService.resendVerification("a@b.com");

        verify(mailService).sendVerificationEmail(eq("a@b.com"), anyString(), eq("tok2"));
    }

    // ═══════════════════════════════════════════════════════════════════
    // refresh() / logout()
    // ═══════════════════════════════════════════════════════════════════

    @Test
    void refresh_delegatesToServiceAndSetsCookies() {
        User user = baseUser();
        RefreshToken newTok = RefreshToken.builder().token("new-uuid").user(user).build();
        when(refreshTokenService.validateToken("old-uuid"))
                .thenReturn(RefreshToken.builder().token("old-uuid").user(user).build());
        when(refreshTokenService.rotateRefreshToken("old-uuid", user)).thenReturn(newTok);
        when(jwtService.generateAccessToken("a@b.com")).thenReturn("new-access");

        authService.refresh("old-uuid", httpResponse);

        verify(cookieUtil).createAccessTokenCookie(eq(httpResponse), eq("new-access"), anyInt());
        verify(cookieUtil).createRefreshTokenCookie(eq(httpResponse), eq("new-uuid"), anyInt());
    }

    @Test
    void logout_withToken_revokesAndClearsCookies() {
        RefreshToken t = RefreshToken.builder().token("uuid").revoked(false).build();
        when(refreshTokenService.findByToken("uuid")).thenReturn(Optional.of(t));

        authService.logout("uuid", httpResponse);

        assertThat(t.isRevoked()).isTrue();
        verify(refreshTokenRepository).save(t);
        verify(cookieUtil).clearCookies(httpResponse);
    }

    @Test
    void logout_withNullToken_onlyClearsCookies() {
        authService.logout(null, httpResponse);
        verify(cookieUtil).clearCookies(httpResponse);
        verifyNoInteractions(refreshTokenService, refreshTokenRepository);
    }

    // ═══════════════════════════════════════════════════════════════════
    // helpers
    // ═══════════════════════════════════════════════════════════════════

    private User baseUser() {
        return User.builder()
                .id("u1").email("a@b.com").password("$2a$10$hash")
                .firstName("A").lastName("B").role(Role.CUSTOMER)
                .enabled(true).accountNonLocked(true).failedLoginAttempts(0)
                .build();
    }

    private LoginRequest loginReq(String email, String pw) {
        return new LoginRequest(email, pw);
    }

    private void setupSuccessfulLogin(User user) {
        Authentication auth = mock(Authentication.class);
        when(auth.getPrincipal()).thenReturn(user);
        when(authenticationManager.authenticate(any()))
                .thenReturn(auth);
        when(jwtService.generateAccessToken(user.getEmail())).thenReturn("access-jwt");
        when(refreshTokenService.createRefreshToken(user))
                .thenReturn(RefreshToken.builder().token("refresh-uuid").user(user).build());
    }
}