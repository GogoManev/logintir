package com.gm.logintir.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.gm.logintir.config.SecurityConfiguration;
import com.gm.logintir.controller.AuthController;
import com.gm.logintir.model.AppUserDetails;
import com.gm.logintir.repository.AppUserRepository;
import com.jayway.jsonpath.JsonPath;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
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

    @MockitoBean
    private AppUserRepository userRepository;

    @BeforeEach
    void setUp(){
        when(userDetailsService.loadUserByUsername(anyString())).thenThrow(new UsernameNotFoundException("Unknown user"));
        doReturn(new AppUserDetails(userId, "user@example.com", passwordEncoder.encode("password")))
                .when(userDetailsService).loadUserByUsername("user@example.com");
    }

    @Test
    void loginRotatesSessionAndLogoutInvalidatesItWithoutCsrfTokens() throws Exception{
        MockHttpSession session = new MockHttpSession();
        String originalSessionId = session.getId();

        mockMvc.perform(post("/api/auth/login").session(session)
                .header("Origin", "http://localhost").header("Sec-Fetch-Site", "same-origin")
                .param("email", "user@example.com").param("password", "password"))
                .andExpect(status().isNoContent());
        assertThat(session.getId()).isNotEqualTo(originalSessionId);
        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(userId.toString()))
                .andExpect(jsonPath("$.email").value("user@example.com"));

        mockMvc.perform(post("/api/auth/logout").session(session))
                .andExpect(status().isNoContent());
        assertThat(session.isInvalid()).isTrue();
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void failuresAreGenericAndPrivateRoutesRequireAuthentication() throws Exception {
        MvcResult unknown = mockMvc.perform(post("/api/auth/login")
                .param("email", "unknown@example.com").param("password", "password"))
                .andExpect(status().isUnauthorized()).andReturn();
        mockMvc.perform(post("/api/auth/login")
                .param("email", "user@example.com").param("password", "wrong"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(unknown.getResponse().getContentAsString()));
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/health")).andExpect(status().isUnauthorized());
    }

    @Test
    void crossOriginSessionPostsStillRequireCsrfTokens() throws Exception{
        mockMvc.perform(post("/api/auth/login").header("Origin", "http://other.example"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/logout").header("Sec-Fetch-Site", "same-site"))
                .andExpect(status().isForbidden());
    }

    @Test
    void registrationRequiresATokenFromTheSameSessionAndStoresABcryptHash() throws Exception{
        String credentials = """
                {"email":"  New@Example.com  ","password":"new-password"}
                """;
        MvcResult tokenResult = mockMvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();
        MockHttpSession session = (MockHttpSession) tokenResult.getRequest().getSession(false);
        String body = tokenResult.getResponse().getContentAsString();
        String headerName = JsonPath.read(body, "$.headerName");
        String token = JsonPath.read(body, "$.token");

        mockMvc.perform(post("/api/auth/register").session(session)
                .contentType(MediaType.APPLICATION_JSON).content(credentials))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/register").header(headerName, token)
                .contentType(MediaType.APPLICATION_JSON).content(credentials))
                .andExpect(status().isForbidden());
        verifyNoInteractions(userRepository);

        when(userRepository.insertIfEmailAvailable(any(UUID.class), eq("new@example.com"), anyString()))
                .thenAnswer(invocation -> {
                    String hash = invocation.getArgument(2);
                    assertThat(passwordEncoder.matches("new-password", hash)).isTrue();
                    return 1;
                }).thenReturn(0);
        mockMvc.perform(post("/api/auth/register").session(session).header(headerName, token)
                .contentType(MediaType.APPLICATION_JSON).content(credentials))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").isString())
                .andExpect(jsonPath("$.email").value("new@example.com"))
                .andExpect(jsonPath("$.password").doesNotExist());
        mockMvc.perform(get("/api/auth/me").session(session)).andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/register").session(session).header(headerName, token)
                .contentType(MediaType.APPLICATION_JSON).content(credentials))
                .andExpect(status().isConflict());
    }

    @Test
    void registrationRejectsInvalidCredentialsBeforeWriting() throws Exception{
        mockMvc.perform(post("/api/auth/register").with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("""
                        {"email":"not-an-email","password":"password"}
                        """))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/auth/register").with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("""
                        {"email":"new@example.com","password":"%s"}
                        """.formatted("é".repeat(37))))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(userRepository);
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
