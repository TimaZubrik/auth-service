package by.timaz.authservice.service;

import by.timaz.authservice.dao.entity.Credentials;
import by.timaz.authservice.dao.repository.CredentialsRepository;
import by.timaz.authservice.dto.AuthResponse;
import by.timaz.authservice.dto.CredentialsLogin;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CredentialsServiceTest {

    @Mock
    private CredentialsRepository credentialsRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private JWTService jwtService;

    @InjectMocks
    private CredentialsService credentialsService;

    private CredentialsLogin login;

    @BeforeEach
    void setup() {
        login = CredentialsLogin.builder()
                .email("test@em.com")
                .password("pass")
                .build();
    }

    @Test
    void register_savesAndReturnsTokens() {
        when(passwordEncoder.encode("pass")).thenReturn("hashed");
        Authentication authMock = mock(Authentication.class);
        when(authMock.isAuthenticated()).thenReturn(true);
        when(authenticationManager.authenticate(any()))
                .thenReturn(authMock);

        when(jwtService.generateAndSaveTokens(login))
                .thenReturn(new String[]{"rToken", "aToken"});

        AuthResponse resp = credentialsService.register(login);

        ArgumentCaptor<Credentials> captor = ArgumentCaptor.forClass(Credentials.class);
        verify(credentialsRepository).save(captor.capture());
        Credentials saved = captor.getValue();
        assertThat(saved.getEmail()).isEqualTo("test@em.com");
        assertThat(saved.getPassword_hash()).isEqualTo("hashed");

        assertThat(resp.getRefreshToken()).isEqualTo("rToken");
        assertThat(resp.getAccessToken()).isEqualTo("aToken");
    }

    @Test
    void verify_withValidCredentials_returnsTokens() {
        Authentication authMock = mock(Authentication.class);
        when(authMock.isAuthenticated()).thenReturn(true);
        when(authenticationManager.authenticate(any()))
                .thenReturn(authMock);

        when(jwtService.generateAndSaveTokens(login))
                .thenReturn(new String[]{"newR", "newA"});

        AuthResponse resp = credentialsService.verify(login);
        assertThat(resp.getRefreshToken()).isEqualTo("newR");
        assertThat(resp.getAccessToken()).isEqualTo("newA");
    }

    @Test
    void logoutWithHeaders_stripsBearerAndRevokes() {
        String access = "Bearer aTok";
        String refresh = "Bearer rTok";
        credentialsService.logoutWithHeaders(access, refresh);
        verify(jwtService).revokeTokens("aTok", "rTok");
    }

    @Test
    void refresh_stripsHeadersAndReturnsNewTokens() {
        String oldA = "Bearer oldA";
        String oldR = "Bearer oldR";
        when(jwtService.refreshAccessToken("oldR"))
                .thenReturn(new String[]{"r2", "a2"});

        AuthResponse resp = credentialsService.refresh(oldA, oldR);

        verify(jwtService).revokeTokens("oldA", "oldR");
        assertThat(resp.getAccessToken()).isEqualTo("a2");
        assertThat(resp.getRefreshToken()).isEqualTo("r2");
    }
}
