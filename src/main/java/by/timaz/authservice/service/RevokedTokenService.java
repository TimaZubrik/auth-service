package by.timaz.authservice.service;

import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class RevokedTokenService {

    private static final String REVOKED_SET = "revokedTokens";
    private final RedisTemplate<String, String> redisTemplate;

    public void revokeToken(String jti, long ttlMillis) {
        long ttl = Instant.ofEpochMilli(ttlMillis).getEpochSecond();
        redisTemplate.opsForZSet().add(REVOKED_SET, jti, ttl);
    }

    public boolean isRevoked(String jti) {
        long now = Instant.now().getEpochSecond();
        redisTemplate.opsForZSet().removeRangeByScore(REVOKED_SET, 0, now);
        return redisTemplate.opsForZSet().score(REVOKED_SET, jti) != null;
    }

}
