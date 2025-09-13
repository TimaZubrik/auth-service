package by.timaz.authservice.controller;

import by.timaz.authservice.dto.AuthResponse;
import by.timaz.authservice.dto.CredentialsLogin;
import by.timaz.authservice.service.CredentialsService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequiredArgsConstructor
@RequestMapping(path = "/auth/")
public class AuthController {

    private final CredentialsService credentialsService;

    @PostMapping( "login")
    public  ResponseEntity<AuthResponse> login(@RequestBody @Valid CredentialsLogin credentials) {
        return new ResponseEntity<>(credentialsService.verify(credentials), HttpStatus.OK);
    }

    @PostMapping("register")
    public ResponseEntity<AuthResponse> register(@RequestBody @Valid CredentialsLogin request) {
            return new ResponseEntity<>(credentialsService.register(request), HttpStatus.CREATED);
    }

    @PostMapping("logout")
    public ResponseEntity<?> logout( @RequestHeader("Authorization") String accessHeader,
                                     @RequestHeader("X-Refresh-Token") String refreshHeader) {
        credentialsService.logoutWithHeaders(accessHeader, refreshHeader);
        return new ResponseEntity<>(HttpStatus.OK);
    }

    @PostMapping("refresh")
    public ResponseEntity<AuthResponse> refresh(@RequestHeader("Authorization") String accessHeader,
                                                @RequestHeader("X-Refresh-Token") String refreshHeader) {

        return new ResponseEntity<>(credentialsService.refresh(accessHeader, refreshHeader),HttpStatus.CREATED);
    }

    @GetMapping("test")
    public ResponseEntity<String> test() {
        return new ResponseEntity<>("Connection test passed", HttpStatus.OK);
    }
}
