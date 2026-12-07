package com.gm.logintir.security;

import java.nio.charset.StandardCharsets;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

public class LimitedBcryptPasswordEncoder implements PasswordEncoder {
    private final BCryptPasswordEncoder delegate = new BCryptPasswordEncoder(12);

    @Override
    public String encode(CharSequence rawPassword){
        if (!isValidLength(rawPassword)){
            throw new IllegalArgumentException("Password must be at most 72 UTF-8 bytes");
        }
        return delegate.encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword){
        return isValidLength(rawPassword) && delegate.matches(rawPassword, encodedPassword);
    }

    @Override
    public boolean upgradeEncoding(String encodedPassword){
        return delegate.upgradeEncoding(encodedPassword);
    }

    public static boolean isValidLength(CharSequence password){
        return password != null && password.toString().getBytes(StandardCharsets.UTF_8).length <= 72;
    }
}
