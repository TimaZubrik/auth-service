package by.timaz.authservice.service;

import by.timaz.authservice.dao.entity.RefreshToken;
import by.timaz.authservice.dao.repository.RefreshTokenRepository;
import by.timaz.authservice.exception.token.InvalidTokenException;
import by.timaz.authservice.exception.token.WrongTokenTypeException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.anyLong;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JWTServiceTest {

    @Mock
    private RevokedTokenService revTokService;

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @InjectMocks
    private JWTService jwtService;

    private SecretKey key;
    private String secret = "supersecretkeysupersecretkey";

    @BeforeEach
    void init() {
        ReflectionTestUtils.setField(jwtService, "secret", secret);
        ReflectionTestUtils.setField(jwtService, "accessExp", 60_000L);
        ReflectionTestUtils.setField(jwtService, "refreshExp", 120_000L);

        byte[] encodedKey = Base64.getEncoder().encode(secret.getBytes());
        key = Keys.hmacShaKeyFor(encodedKey);
    }

    @Test
    void generateAccessToken_containsCorrectClaims() {
        String email = "user@example.com";
        String token = jwtService.generateAccessToken(email);

        Claims claims = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        assertThat(claims.getSubject()).isEqualTo(email);
        assertThat(claims.get("type", String.class)).isEqualTo("access");
        assertThat(claims.getExpiration()).isAfter(new Date());
    }

    @Test
    void generateRefreshToken_containsCorrectClaims() {
        String email = "user@domain.com";
        String token = jwtService.generateRefreshToken(email);

        Claims claims = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        assertThat(claims.get("type", String.class)).isEqualTo("refresh");
        assertThat(claims.getSubject()).isEqualTo(email);
    }

    @Test
    void validateToken_returnsTrueIfValid() {
        String token = jwtService.generateAccessToken("alice");
        UserDetails user = mock(UserDetails.class);
        when(user.getUsername()).thenReturn("alice");
        when(revTokService.isRevoked(anyString())).thenReturn(false);

        boolean valid = jwtService.validateToken(token, user);
        assertThat(valid).isTrue();
    }

    @Test
    void validateToken_returnsFalseIfRevokedOrExpired() {
        String token = jwtService.generateAccessToken("bob");
        UserDetails user = mock(UserDetails.class);
        when(user.getUsername()).thenReturn("bob");
        when(revTokService.isRevoked(anyString())).thenReturn(true);

        boolean valid = jwtService.validateToken(token, user);
        assertThat(valid).isFalse();
    }

    @Test
    void revokeTokens_deletesRefreshRecordAndRevokesBoth() {
        String refresh = jwtService.generateRefreshToken("x@y.com");
        String access = jwtService.generateAccessToken("x@y.com");
        RefreshToken stored = RefreshToken.builder()
                .refreshToken(refresh)
                .issued_at(new Date())
                .expires_at(new Date())
                .build();

        when(refreshTokenRepository.findByRefreshToken(refresh))
                .thenReturn(Optional.of(stored));

        jwtService.revokeTokens(access, refresh);

        verify(revTokService, times(2)).revokeToken(anyString(), anyLong());
        verify(refreshTokenRepository).delete(stored);
    }

    @Test
    void revokeTokens_throwsIfWrongType() {
        String fake = jwtService.generateAccessToken("a@b");
        assertThatThrownBy(() -> jwtService.revokeTokens(fake, fake))
                .isInstanceOf(WrongTokenTypeException.class);
    }

    @Test
    void refreshAccessToken_successAndGeneratesNew() {
        String oldRefresh = jwtService.generateRefreshToken("john");
        RefreshToken saved = RefreshToken.builder()
                .refreshToken(oldRefresh)
                .issued_at(new Date())
                .expires_at(new Date(new Date().getTime() + 60_000))
                .build();

        when(refreshTokenRepository.findByRefreshToken(oldRefresh))
                .thenReturn(Optional.of(saved));
        when(revTokService.isRevoked(oldRefresh)).thenReturn(false);

        String[] tokens = jwtService.refreshAccessToken(oldRefresh);

        assertThat(tokens).hasSize(2);
        assertThat(tokens[0]).isNotEqualTo(oldRefresh);
    }

    @Test
    void refreshAccessToken_invalidThrows() {
        String oldRefresh = jwtService.generateRefreshToken("mike");
        RefreshToken saved = RefreshToken.builder()
                .refreshToken(oldRefresh)
                .issued_at(new Date())
                .expires_at(new Date(new Date().getTime() - 1))
                .build();

        when(refreshTokenRepository.findByRefreshToken(oldRefresh))
                .thenReturn(Optional.of(saved));
        when(revTokService.isRevoked(oldRefresh)).thenReturn(true);

        assertThatThrownBy(() -> jwtService.refreshAccessToken(oldRefresh))
                .isInstanceOf(InvalidTokenException.class);

        verify(refreshTokenRepository).delete(saved);
    }
}
