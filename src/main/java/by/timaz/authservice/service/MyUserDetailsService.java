package by.timaz.authservice.service;

import by.timaz.authservice.dao.repository.CredentialsRepository;
import by.timaz.authservice.dto.CredentialsDetails;
import by.timaz.authservice.exception.ResourceNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class MyUserDetailsService implements UserDetailsService {

    private final CredentialsRepository credentialsRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        var credentials =  credentialsRepository.findByEmail(username)
                .orElseThrow(() -> new ResourceNotFoundException("User","email",username));

        return new CredentialsDetails(credentials);
    }
}
