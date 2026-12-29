package com.gm.logintir.service;

import com.gm.logintir.model.AppUser;
import com.gm.logintir.repository.AppUserRepository;
import java.util.Locale;
import java.util.UUID;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AppUserService{
    private static final String emailClaim = "https://api.logintir.com/email";
    private static final String verifiedClaim = "https://api.logintir.com/email_verified";
    private final AppUserRepository repository;

    public AppUserService(AppUserRepository repository){
        this.repository = repository;
    }

    public static boolean hasVerifiedIdentity(Jwt jwt){
        return Boolean.TRUE.equals(jwt.getClaims().get(verifiedClaim))
                && jwt.getClaims().get(emailClaim) instanceof String email
                && !email.isBlank() && email.length() <= 255
                && jwt.getSubject() != null && !jwt.getSubject().isBlank() && jwt.getSubject().length() <= 255;
    }

    @Transactional
    public AppUser findOrCreateUser(Jwt jwt){
        String issuer = jwt.getIssuer().toString();
        String subject = jwt.getSubject();
        String email = jwt.getClaimAsString(emailClaim).trim().toLowerCase(Locale.ROOT);
        repository.upsert(UUID.randomUUID(), issuer, subject, email);
        return repository.findByIssuerAndSubject(issuer, subject);
    }
}
