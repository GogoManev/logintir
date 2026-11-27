package com.gm.logintir.auth;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
@Tag(name = OpenApiConfiguration.authTag)
public class AuthController {
    @GetMapping("/csrf")
    @Operation(summary = "Get a CSRF token",
            description = "Send the token in the returned header before login or logout. Fetch a fresh token after login and logout.")
    public ResponseEntity<CsrfResponse> csrf(@Parameter(hidden = true) CsrfToken token){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new CsrfResponse(token.getHeaderName(), token.getToken()));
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
    public record UserResponse(UUID id, String email){}
}
