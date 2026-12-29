package com.gm.logintir.auth;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.gm.logintir.config.SecurityConfiguration;
import com.gm.logintir.controller.AuthController;
import com.gm.logintir.model.AppUser;
import com.gm.logintir.service.AppUserService;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(AuthController.class)
@Import(SecurityConfiguration.class)
@ImportAutoConfiguration(OAuth2ResourceServerAutoConfiguration.class)
class AuthenticationApiTests{
    private static final String issuer = "https://logintir.eu.auth0.com/";
    private static final String audience = "https://api.logintir.com";
    private static HttpServer server;
    private static RSAKey key;

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AppUserService service;

    @DynamicPropertySource
    static void configureKeys(DynamicPropertyRegistry registry) throws Exception{
        key = new RSAKeyGenerator(2048).keyID("test").generate();
        byte[] keys = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/keys", exchange -> {
            try (exchange){
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, keys.length);
                exchange.getResponseBody().write(keys);
            }
        });
        server.start();
        registry.add("spring.security.oauth2.resourceserver.jwt.jwk-set-uri",
                () -> "http://127.0.0.1:" + server.getAddress().getPort() + "/keys");
    }

    @AfterAll
    static void shutdown(){
        server.stop(0);
    }

    private String bearer(String tokenIssuer, String target, int lifetime, boolean verified) throws Exception{
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(tokenIssuer).audience(target)
                .subject("auth0|test").expirationTime(Date.from(Instant.now().plusSeconds(lifetime)))
                .claim(audience + "/email", "test@example.com")
                .claim(audience + "/email_verified", verified).build();
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").build(), claims);
        token.sign(new RSASSASigner(key));
        return "Bearer " + token.serialize();
    }

    @Test
    void acceptsVerifiedUserWithoutSession() throws Exception{
        AppUser user = mock(AppUser.class);
        UUID id = UUID.randomUUID();
        when(user.getId()).thenReturn(id);
        when(user.getEmail()).thenReturn("test@example.com");
        when(service.findOrCreateUser(any())).thenReturn(user);
        mockMvc.perform(get("/api/auth/me").header("Authorization", bearer(issuer, audience, 300, true)))
                .andExpect(status().isOk()).andExpect(header().doesNotExist("Set-Cookie"))
                .andExpect(jsonPath("$.id").value(id.toString()))
                .andExpect(jsonPath("$.email").value("test@example.com"));
    }

    @Test
    void deniesMissingInvalidAndUnverifiedTokens() throws Exception{
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Authentication required"));
        for (String token : new String[]{"Bearer invalid", bearer("https://wrong.example/", audience, 300, true),
                bearer(issuer, "other", 300, true), bearer(issuer, audience, -300, true)}){
            mockMvc.perform(get("/api/auth/me").header("Authorization", token))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").exists());
        }
        mockMvc.perform(get("/api/auth/me").header("Authorization", bearer(issuer, audience, 300, false)))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").exists());
        verifyNoInteractions(service);
    }

    @Test
    void allowsFrontendPreflight() throws Exception{
        mockMvc.perform(options("/api/auth/me").header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "Authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
    }
}
