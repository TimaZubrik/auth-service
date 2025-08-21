package by.timaz.authservice.exception.token;

public class InvalidTokenException extends RuntimeException {
    public InvalidTokenException(String type) {
        super("Invalid "+type+" token");
    }
}
