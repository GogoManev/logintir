package com.gm.logintir.auth;

import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED_VALUE;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.ObjectSchema;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.media.StringSchema;
import io.swagger.v3.oas.models.parameters.Parameter;
import io.swagger.v3.oas.models.parameters.RequestBody;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.responses.ApiResponses;
import io.swagger.v3.oas.models.security.SecurityScheme;
import java.util.List;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

@Configuration(proxyBeanMethods = false)
@Profile("local")
class OpenApiConfiguration{
    static final String sessionCookieScheme = "sessionCookie";
    private static final String errorSchemaName = "AuthenticationError";
    static final String errorSchemaRef = "#/components/schemas/" + errorSchemaName;
    static final String authTag = "Authentication";

    @Bean
    OpenAPI logintirOpenApi(){
        ObjectSchema error = new ObjectSchema();
        error.addProperty("error", new StringSchema());
        error.required(List.of("error"));

        return new OpenAPI()
                .info(new Info().title("Logintir API").version("0.0.1-SNAPSHOT"))
                .components(new Components()
                        .addSecuritySchemes(sessionCookieScheme, new SecurityScheme()
                                .type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.COOKIE)
                                .name("JSESSIONID"))
                        .addSchemas(errorSchemaName, error));
    }

    @Bean
    OpenApiCustomizer authenticationOperations(){
        return openApi -> {
            ObjectSchema credentials = new ObjectSchema();
            credentials.addProperty("email", new StringSchema().format("email"));
            credentials.addProperty("password", new StringSchema().format("password"));
            credentials.required(List.of("email", "password"));

            Operation login = new Operation()
                    .operationId("login")
                    .summary("Log in with an existing account")
                    .description("Use the email and password of an account provisioned in PostgreSQL. "
                            + "First fetch a CSRF token with GET /api/auth/csrf in the same browser session.")
                    .addTagsItem(authTag)
                    .addParametersItem(csrfHeader())
                    .requestBody(new RequestBody().required(true).content(new Content()
                            .addMediaType(APPLICATION_FORM_URLENCODED_VALUE, new MediaType().schema(credentials))))
                    .responses(new ApiResponses()
                            .addApiResponse("204", new ApiResponse().description("Logged in"))
                            .addApiResponse("401", errorResponse("Email or password did not match an existing account"))
                            .addApiResponse("403", errorResponse("Missing or invalid CSRF token")));

            Operation logout = new Operation()
                    .operationId("logout")
                    .summary("Log out")
                    .addTagsItem(authTag)
                    .addParametersItem(csrfHeader())
                    .responses(new ApiResponses()
                            .addApiResponse("204", new ApiResponse().description("Logged out"))
                            .addApiResponse("403", errorResponse("Missing or invalid CSRF token")));

            openApi.path("/api/auth/login", new PathItem().post(login));
            openApi.path("/api/auth/logout", new PathItem().post(logout));
        };
    }

    private static Parameter csrfHeader(){
        return new Parameter().in("header").name("X-CSRF-TOKEN").required(true)
                .description("Token returned by GET /api/auth/csrf in the same session.")
                .schema(new StringSchema());
    }

    private static ApiResponse errorResponse(String description){
        return new ApiResponse().description(description).content(new Content()
                .addMediaType(APPLICATION_JSON_VALUE, new MediaType().schema(new Schema<>().$ref(errorSchemaRef))));
    }
}
