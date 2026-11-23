package com.gm.logintir.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@WebMvcTest(AuthController.class)
@Import(SecurityConfiguration.class)
class AuthenticationApiTests {
    private static final UUID userId = UUID.fromString("5b9de91b-150d-408b-9710-85691c82f214");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private org.springframework.security.crypto.password.PasswordEncoder passwordEncoder;

    @MockitoBean
    private UserDetailsService userDetailsService;

    @BeforeEach
    void setUp(){
        when(userDetailsService.loadUserByUsername(anyString())).thenThrow(new UsernameNotFoundException("Unknown user"));
        doReturn(new AppUserDetails(userId, "user@example.com", passwordEncoder.encode("password")))
                .when(userDetailsService).loadUserByUsername("user@example.com");
    }

    @Test
    void loginRotatesSessionAndLogoutInvalidatesIt() throws Exception {
        MvcResult tokenResult = mockMvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();
        MockHttpSession session = (MockHttpSession) tokenResult.getRequest().getSession(false);
        String originalSessionId = session.getId();
        String body = tokenResult.getResponse().getContentAsString();
        String headerName = JsonPath.read(body, "$.headerName");
        String token = JsonPath.read(body, "$.token");

        mockMvc.perform(post("/api/auth/login").session(session).header(headerName, token)
                .param("email", "user@example.com").param("password", "password"))
                .andExpect(status().isNoContent());
        assertThat(session.getId()).isNotEqualTo(originalSessionId);
        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(userId.toString()))
                .andExpect(jsonPath("$.email").value("user@example.com"));

        MvcResult freshTokenResult = mockMvc.perform(get("/api/auth/csrf").session(session)).andReturn();
        String freshBody = freshTokenResult.getResponse().getContentAsString();
        String freshToken = JsonPath.read(freshBody, "$.token");
        mockMvc.perform(post("/api/auth/logout").session(session).header(headerName, freshToken))
                .andExpect(status().isNoContent());
        assertThat(session.isInvalid()).isTrue();
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void failuresAreGenericAndPrivateRoutesRequireAuthentication() throws Exception {
        MvcResult unknown = mockMvc.perform(post("/api/auth/login").with(csrf())
                .param("email", "unknown@example.com").param("password", "password"))
                .andExpect(status().isUnauthorized()).andReturn();
        mockMvc.perform(post("/api/auth/login").with(csrf())
                .param("email", "user@example.com").param("password", "wrong"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(unknown.getResponse().getContentAsString()));
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/health")).andExpect(status().isUnauthorized());
    }

    @Test
    void postsRequireValidCsrfTokens() throws Exception {
        mockMvc.perform(post("/api/auth/login")).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/login").with(csrf().useInvalidToken())).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/logout")).andExpect(status().isForbidden());
    }

    @Test
    void bcryptRejectsPasswordsLongerThan72Utf8Bytes(){
        String hash = passwordEncoder.encode("a".repeat(72));
        assertThat(passwordEncoder.matches("a".repeat(72) + "b", hash)).isFalse();
        assertThat(passwordEncoder.matches("é".repeat(37), hash)).isFalse();
        org.assertj.core.api.Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> passwordEncoder.encode("é".repeat(37)));
    }
}
