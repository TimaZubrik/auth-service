package by.timaz.authservice.service;

import by.timaz.authservice.dao.entity.Credentials;
import by.timaz.authservice.dao.repository.CredentialsRepository;
import by.timaz.authservice.dto.AuthResponse;
import by.timaz.authservice.dto.CredentialsLogin;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CredentialsService {

    private final CredentialsRepository credentialsRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JWTService jwtService;


    public AuthResponse register(CredentialsLogin credentialsLogin) {
        // ЗАГЛУШКА ДЛЯ USER_ID!!!!!!!!!!!!
        UUID uuid = UUID.randomUUID();
        credentialsLogin.setUserId(uuid);
        Credentials saveCred = Credentials.builder()
                .email(credentialsLogin.getEmail())
                .password_hash(passwordEncoder.encode(credentialsLogin.getPassword()))
                .user_id(uuid)
                .build();

            credentialsRepository.save(saveCred);

            return verify(credentialsLogin);
    }

    public AuthResponse verify(CredentialsLogin credentials) {

        var auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        credentials.getEmail(),
                        credentials.getPassword())
        );
        if(credentials.getUserId()==null){
            credentials.setUserId(
                    credentialsRepository.findByEmail(credentials.getEmail())
                                         .get()
                                         .getUser_id());
        }
        if(auth.isAuthenticated()) {
            var tokens = jwtService.generateAndSaveTokens(credentials);
            return AuthResponse.builder()
                    .refreshToken(tokens[0])
                    .accessToken(tokens[1])
                    .build();
        }
        return null;
    }

    public void logoutWithHeaders(String accessHeader, String refreshHeader) {
        String accessToken = headerToToken(accessHeader);
        String refreshToken = headerToToken(refreshHeader);
        jwtService.revokeTokens(accessToken, refreshToken);
    }

    public AuthResponse refresh(String accessHeader, String refreshHeader) {
        String accessToken = headerToToken(accessHeader);
        String refreshToken = headerToToken(refreshHeader);

        String[] tokens=jwtService.refreshAccessToken(refreshToken);
        jwtService.revokeTokens(accessToken, refreshToken);

        return AuthResponse.builder()
                .refreshToken(tokens[0])
                .accessToken(tokens[1])
                .build();
    }

    private String headerToToken(String header) {
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7);
        }else{
            return header;
        }
    }
}
