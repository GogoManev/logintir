package com.gm.logintir.controller;

import com.gm.logintir.model.AppUser;
import com.gm.logintir.model.AppUserDetails;
import com.gm.logintir.repository.AppUserRepository;
import com.gm.logintir.security.LimitedBcryptPasswordEncoder;
import com.gm.logintir.config.OpenApiConfiguration;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
@Tag(name = OpenApiConfiguration.authTag)
public class AuthController {
    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(AppUserRepository userRepository, PasswordEncoder passwordEncoder){
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/csrf")
    @Operation(summary = "Get a CSRF token",
            description = "Send the token in the returned header when registering from the same session.")
    public ResponseEntity<CsrfResponse> csrf(@Parameter(hidden = true) CsrfToken token){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new CsrfResponse(token.getHeaderName(), token.getToken()));
    }

    @PostMapping(value = "/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Register an account", description = "Log in separately after registration.",
            parameters = @Parameter(name = "X-CSRF-TOKEN", required = true, in = ParameterIn.HEADER,
                    description = "Token returned by GET /api/auth/csrf in the same session."))
    @ApiResponse(responseCode = "201", description = "Account created", content = @Content(
            mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(implementation = UserResponse.class)))
    @ApiResponse(responseCode = "400", description = "Invalid email or password", content = @Content(
            mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(ref = OpenApiConfiguration.errorSchemaRef)))
    @ApiResponse(responseCode = "403", description = "Missing or invalid CSRF token", content = @Content(
            mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(ref = OpenApiConfiguration.errorSchemaRef)))
    @ApiResponse(responseCode = "409", description = "Email is already registered", content = @Content(
            mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(ref = OpenApiConfiguration.errorSchemaRef)))
    public ResponseEntity<?> register(@Valid @RequestBody RegistrationRequest credentials){
        if (!LimitedBcryptPasswordEncoder.isValidLength(credentials.password())){
            return invalidRegistrationRequest();
        }

        UUID id = UUID.randomUUID();
        String passwordHash = passwordEncoder.encode(credentials.password());
        if (userRepository.insertIfEmailAvailable(id, credentials.email(), passwordHash) == 0){
            return ResponseEntity.status(HttpStatus.CONFLICT).body(new ErrorResponse("Email is already registered"));
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(new UserResponse(id, credentials.email()));
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    ResponseEntity<ErrorResponse> invalidRegistrationRequest(){
        return ResponseEntity.badRequest().body(new ErrorResponse(
                "Provide a valid email of up to 255 characters and a nonblank password of up to 72 UTF-8 bytes"));
    }

    @GetMapping("/me")
    @Operation(summary = "Get the current user",
            security = @SecurityRequirement(name = OpenApiConfiguration.sessionCookieScheme))
    @ApiResponse(responseCode = "200", description = "Current user", useReturnTypeSchema = true)
    @ApiResponse(responseCode = "401", description = "Authentication required", content = @Content(
            mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(ref = OpenApiConfiguration.errorSchemaRef)))
    public UserResponse me(@Parameter(hidden = true) @AuthenticationPrincipal AppUserDetails user){
        return new UserResponse(user.id(), user.email());
    }

    public record CsrfResponse(String headerName, String token){}
    public record RegistrationRequest(
            @NotBlank @Email @Size(max = 255) @Schema(format = "email") String email,
            @NotBlank @Schema(format = "password", description = "Up to 72 UTF-8 bytes") String password){
        public RegistrationRequest{
            if (email != null){
                email = AppUser.normalizeEmail(email);
            }
        }
    }
    public record UserResponse(UUID id, String email){}
    public record ErrorResponse(String error){}
}
