package com.gm.logintir.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.gm.logintir.model.AppUser;
import com.gm.logintir.repository.AppUserRepository;
import com.gm.logintir.service.AppUserService;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.jwt.Jwt;

@SpringBootTest
class AppUserServiceTests{
    @Autowired
    private AppUserService service;

    @Autowired
    private AppUserRepository repository;

    private Jwt identity(String subject, String email){
        return Jwt.withTokenValue("test").header("alg", "RS256").issuer("https://logintir.eu.auth0.com/")
                .subject(subject).claim("https://api.logintir.com/email", email)
                .claim("https://api.logintir.com/email_verified", true).build();
    }

    @Test
    void concurrentProvisioningAndEmailChangesPreserveIdentity() throws Exception{
        String subject = "test|" + UUID.randomUUID();
        Jwt jwt = identity(subject, "Test@example.com");
        CyclicBarrier start = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)){
            var first = pool.submit(() -> {
                start.await(5, TimeUnit.SECONDS);
                return service.findOrCreateUser(jwt);
            });
            start.await(5, TimeUnit.SECONDS);
            AppUser user = service.findOrCreateUser(jwt);
            assertThat(first.get(10, TimeUnit.SECONDS).getId()).isEqualTo(user.getId());
            assertThat(user.getEmail()).isEqualTo("test@example.com");
            AppUser updated = service.findOrCreateUser(identity(subject, "new@example.com"));
            assertThat(updated.getId()).isEqualTo(user.getId());
            assertThat(updated.getEmail()).isEqualTo("new@example.com");
        }finally{
            AppUser user = repository.findByIssuerAndSubject(jwt.getIssuer().toString(), subject);
            if (user != null){
                repository.delete(user);
            }
        }
    }
}
