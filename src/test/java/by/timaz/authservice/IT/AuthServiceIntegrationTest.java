package by.timaz.authservice.IT;

import by.timaz.authservice.AuthServiceApplication;
import by.timaz.authservice.dao.entity.RefreshToken;
import by.timaz.authservice.dao.repository.RefreshTokenRepository;
import by.timaz.authservice.dto.AuthResponse;
import by.timaz.authservice.dto.CredentialsLogin;
import by.timaz.authservice.service.CredentialsService;
import by.timaz.authservice.service.JWTService;
import by.timaz.authservice.service.RevokedTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@SpringBootTest(
        classes = AuthServiceApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT
)
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ActiveProfiles("test")
class AuthServiceIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> postgreSQLContainer =
            new PostgreSQLContainer<>(DockerImageName.parse("postgres:17.5-alpine3.22"))
                    .withDatabaseName("testdb")
                    .withUsername("test")
                    .withPassword("test");

    @Container
    static final GenericContainer<?> redisContainer =
            new GenericContainer<>(DockerImageName.parse("redis:6.2.7-alpine"))
                    .withExposedPorts(6379);

    @DynamicPropertySource
    static void setProperties(DynamicPropertyRegistry registry) {
        registry.add(
                "spring.datasource.url",
                postgreSQLContainer::getJdbcUrl
        );
        registry.add(
                "spring.datasource.username",
                postgreSQLContainer::getUsername
        );
        registry.add(
                "spring.datasource.password",
                postgreSQLContainer::getPassword
        );

        registry.add(
                "spring.data.redis.host",
                redisContainer::getHost
        );
        registry.add(
                "spring.data.redis.port",
                () -> redisContainer.getMappedPort(6379).toString()
        );
        registry.add(
                "spring.data.redis.password",
                () -> ""
        );

        registry.add("jwt.secret",     () -> "testsecretkeytestsecretkey");
        registry.add("jwt.access.exp", () -> "60000");
        registry.add("jwt.refresh.exp",() -> "120000");

        registry.add("eureka.client.enabled", () -> "false");
    }

    @Autowired
    private CredentialsService credentialsService;

    @Autowired
    private JWTService jwtService;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private RevokedTokenService revokedTokenService;

    @Test
    void registration_createsCredentialsAndPersistsRefreshToken() {
        CredentialsLogin login = CredentialsLogin.builder()
                .email("ivan@example.com")
                .password("password123")
                .build();

        AuthResponse resp = credentialsService.register(login);

        assertThat(resp.getAccessToken()).isNotBlank();
        assertThat(resp.getRefreshToken()).isNotBlank();

        Optional<RefreshToken> stored =
                refreshTokenRepository.findByRefreshToken(resp.getRefreshToken());
        assertThat(stored)
                .isPresent()
                .get()
                .extracting(RefreshToken::getRefreshToken)
                .isEqualTo(resp.getRefreshToken());

        String subject = jwtService.extractUsername(resp.getAccessToken());
        assertThat(subject).isEqualTo(login.getEmail());
    }

    @Test
    void refreshEndpoint_revokesOldAndIssuesNewTokens() {
        CredentialsLogin login = CredentialsLogin.builder()
                .email("petr@example.com")
                .password("secret321")
                .build();

        AuthResponse first = credentialsService.register(login);
        String oldA = first.getAccessToken();
        String oldR = first.getRefreshToken();

        AuthResponse second = credentialsService.refresh(
                "Bearer " + oldA,
                "Bearer " + oldR
        );

        assertThat(second.getAccessToken()).isNotEqualTo(oldA);
        assertThat(second.getRefreshToken()).isNotEqualTo(oldR);

        assertThat(refreshTokenRepository.findByRefreshToken(oldR)).isNotPresent();

        String jtiA = jwtService.extractId(oldA);
        String jtiR = jwtService.extractId(oldR);
        assertThat(revokedTokenService.isRevoked(jtiA)).isTrue();
        assertThat(revokedTokenService.isRevoked(jtiR)).isTrue();

        assertThat(
                refreshTokenRepository.findByRefreshToken(second.getRefreshToken())
        ).isPresent();
    }

    @Test
    void logout_revokesBothTokensAndRemovesRefresh() {
        CredentialsLogin login = CredentialsLogin.builder()
                .email("anna@example.com")
                .password("pwd")
                .build();

        AuthResponse resp = credentialsService.register(login);
        String access = resp.getAccessToken();
        String refresh = resp.getRefreshToken();

        credentialsService.logoutWithHeaders(
                "Bearer " + access,
                "Bearer " + refresh
        );

        assertThat(revokedTokenService.isRevoked(jwtService.extractId(access)))
                .isTrue();
        assertThat(revokedTokenService.isRevoked(jwtService.extractId(refresh)))
                .isTrue();

        assertThat(refreshTokenRepository.findByRefreshToken(refresh))
                .isNotPresent();
    }
}
