package com.gm.logintir.controller;

import com.gm.logintir.model.AppUser;
import com.gm.logintir.service.AppUserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController{
    private final AppUserService appUserService;

    public AuthController(AppUserService appUserService){
        this.appUserService = appUserService;
    }

    @GetMapping("/me")
    @Operation(summary = "Get or provision the current verified user")
    public UserResponse me(@Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt){
        AppUser user = appUserService.findOrCreateUser(jwt);
        return new UserResponse(user.getId(), user.getEmail());
    }

    public record UserResponse(UUID id, String email){}
}
