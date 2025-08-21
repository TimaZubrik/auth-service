package by.timaz.authservice.exception.token;

public class WrongTokenTypeException extends RuntimeException {
    public WrongTokenTypeException() {
        super("Wrong token type");
    }
}
