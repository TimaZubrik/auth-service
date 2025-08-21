package by.timaz.authservice.service;

import by.timaz.authservice.dao.entity.RefreshToken;
import by.timaz.authservice.dao.repository.RefreshTokenRepository;
import by.timaz.authservice.dto.CredentialsLogin;
import by.timaz.authservice.exception.ResourceNotFoundException;
import by.timaz.authservice.exception.token.InvalidTokenException;
import by.timaz.authservice.exception.token.WrongTokenTypeException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

@Service
@RequiredArgsConstructor
public class JWTService {
    @Value("${jwt.secret}")
    private String secret;
    @Value("${jwt.access.exp}")
    private long accessExp;
    @Value("${jwt.refresh.exp}")
    private long refreshExp;

    private final RevokedTokenService revTokService;
    private final RefreshTokenRepository refreshTokenRepository;

    public String generateAccessToken(String email, UUID userId) {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> claims = new HashMap<>();
        Date now = new Date();
        return Jwts.builder()
                .claims()
                .add(claims)
                .add("type", "access")
                .add("userId", userId)
                .id(jti)
                .subject(email)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + accessExp))
                .and()
                .signWith(getKey())
                .compact();
    }

    public String generateRefreshToken(String email, UUID userId) {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> claims = new HashMap<>();
        Date now = new Date();
        return Jwts.builder()
                .claims()
                .add(claims)
                .add("type", "refresh")
                .add("userId", userId)
                .id(jti)
                .subject(email)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + refreshExp))
                .and()
                .signWith(getKey())
                .compact();
    }
    public String[] generateAndSaveTokens(CredentialsLogin credentials) {
        String email = credentials.getEmail();
        UUID userId = credentials.getUserId();
        String refresh = generateRefreshToken(email, userId);
        String access = generateAccessToken(email,userId);

        RefreshToken refreshToken = RefreshToken.builder()
                .refreshToken(refresh)
                .issued_at(extractClaim(refresh, Claims::getIssuedAt))
                .expires_at(extractClaim(refresh, Claims::getExpiration))
                .userId(extractUserId(refresh))
                .build();
        refreshTokenRepository.save(refreshToken);

        return new String[]{refresh, access};
    }

    private SecretKey getKey() {
        byte[] encodedKey = Base64.getEncoder().encode(secret.getBytes());
        return Keys.hmacShaKeyFor(encodedKey);
    }


    public boolean validateToken(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        final String jti = extractId(token);
        return (username.equals(userDetails.getUsername()) &&
                !isTokenExpired(token) &&
                !revTokService.isRevoked(jti));
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public String extractTokenType(String token) {
        Claims claims = extractAllClaims(token);
        return claims.get("type", String.class);
    }


    private String extractId(String token) {
        Claims claims = extractAllClaims(token);
        return claims.getId();
    }

    private UUID extractUserId(String token) {
        Claims claims = extractAllClaims(token);
        return UUID.fromString(claims.get("userId", String.class));
    }

    public void revokeTokens(String accessToken, String refreshToken) {
        String typeAccess = extractTokenType(accessToken);
        String typeRefresh = extractTokenType(refreshToken);

        if(typeAccess.equals("access") && typeRefresh.equals("refresh")) {
            String jti1 = extractId(accessToken);
            long ttl1 = extractExpiration(accessToken).getTime();
            String jti2 = extractId(refreshToken);
            long ttl2 = extractExpiration(refreshToken).getTime();
            revTokService.revokeToken(jti1,ttl1);
            revTokService.revokeToken(jti2,ttl2);

            var tokenToRevoke = refreshTokenRepository.findByRefreshToken(refreshToken)
                    .orElseThrow(()->new ResourceNotFoundException("Refresh_token","refresh_token",refreshToken));
            refreshTokenRepository.delete(tokenToRevoke);
        }else {
            throw new WrongTokenTypeException();
        }

    }

    public String[] refreshAccessToken(String token) {
        RefreshToken refreshToken = refreshTokenRepository.findByRefreshToken(token)
                .orElseThrow(() -> new ResourceNotFoundException("RefreshToken","refresh_token",token));

        if(revTokService.isRevoked(token) ||
           isTokenExpired(token) ||
           !extractTokenType(token).equals("refresh"))
        {
            refreshTokenRepository.delete(refreshToken);
            throw new InvalidTokenException("Refresh");
        }
        String email = extractUsername(token);
        UUID userId = extractUserId(token);

        return generateAndSaveTokens(CredentialsLogin.builder()
                .email(email)
                .userId(userId)
                .build());

    }
}
