package by.timaz.authservice.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ZSetOperations;

import java.time.Instant;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RevokedTokenServiceTest {

    @Mock
    private RedisTemplate<String, String> redisTemplate;

    @InjectMocks
    private RevokedTokenService revokedTokenService;

    @Test
    void revokeToken_addsToZSetWithCorrectScore() {
        ZSetOperations<String, String> ops = mock(ZSetOperations.class);
        when(redisTemplate.opsForZSet()).thenReturn(ops);

        String jti = "id123";
        long futureMillis = Instant.now().toEpochMilli() + 5000;
        revokedTokenService.revokeToken(jti, futureMillis);

        long expectedScore = Instant.ofEpochMilli(futureMillis).getEpochSecond();
        verify(ops).add("revokedTokens", jti, expectedScore);
    }

    @Test
    void isRevoked_cleansUpExpiredAndChecksScore() {
        ZSetOperations<String, String> ops = mock(ZSetOperations.class);
        when(redisTemplate.opsForZSet()).thenReturn(ops);

        String jti = "tokenX";
        when(ops.score("revokedTokens", jti)).thenReturn(1.0);

        boolean result = revokedTokenService.isRevoked(jti);
        assertThat(result).isTrue();

        long now = Instant.now().getEpochSecond();
        verify(ops).removeRangeByScore("revokedTokens", 0, now);
    }

    @Test
    void isRevoked_returnsFalseWhenNotPresent() {
        ZSetOperations<String, String> ops = mock(ZSetOperations.class);
        when(redisTemplate.opsForZSet()).thenReturn(ops);
        when(ops.score("revokedTokens", "none")).thenReturn(null);

        assertThat(revokedTokenService.isRevoked("none")).isFalse();
    }
}
