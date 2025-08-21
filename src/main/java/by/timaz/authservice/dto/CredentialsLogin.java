package by.timaz.authservice.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.UUID;


@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class CredentialsLogin {

    @NotBlank(message = "Email cannot be empty")
    @Email(message = "Incorrect email")
    private String email;

    @NotBlank(message = "Password cannot be empty")
    private String password;

    private UUID userId;
}
