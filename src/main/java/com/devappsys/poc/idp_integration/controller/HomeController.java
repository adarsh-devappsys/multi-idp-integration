package com.devappsys.poc.idp_integration.controller;

import com.devappsys.poc.idp_integration.configuration.DynamicClientRegistrationRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequiredArgsConstructor
public class HomeController {
    private final DynamicClientRegistrationRepository repository;

    @PostMapping("/admin/idp/oidc")
    public void registerOidc(@RequestBody OidcConfig cfg) {

                    ClientRegistration keycloakOidc = ClientRegistration
            .withRegistrationId("keycloak-oidc")
            .authorizationUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/auth")
            .tokenUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/token")
            .clientId("spring-oidc-client")
            .clientSecret("kxpfed5fIpLRp6QTHanhzDlHWtlnC1Yo")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("openid", "profile", "email")
            .jwkSetUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/certs")
            .issuerUri("https://valura-auth.merc.org.in/realms/spring-saml-idp")
            .build();
        repository.add(keycloakOidc);
    }
    @GetMapping("/auth/providers/oidc")
    public List<OidcProviderResponse> listOidcProviders(HttpServletRequest request) {

        String baseUrl = request.getScheme() + "://" +
                request.getServerName() +
                (request.getServerPort() == 80 || request.getServerPort() == 443
                        ? ""
                        : ":" + request.getServerPort());

        return repository.findAll()
                .stream()
                .map(reg -> new OidcProviderResponse(
                        reg.getRegistrationId(),
                        reg.getClientName() != null
                                ? reg.getClientName()
                                : reg.getRegistrationId(),
                        baseUrl + "/oauth2/authorization/" + reg.getRegistrationId()
                ))
                .toList();
    }

    private ClientRegistration buildClientRegistration(OidcConfig cfg) {

        ClientRegistration.Builder builder =
                ClientRegistration.withRegistrationId(cfg.getRegistrationId())
                        .clientId(cfg.getClientId())
                        .clientSecret(cfg.getClientSecret())
                        .clientAuthenticationMethod(
                                ClientAuthenticationMethod.CLIENT_SECRET_BASIC
                        )
                        .clientName(cfg.getDisplayName())
                        .authorizationGrantType(
                                AuthorizationGrantType.AUTHORIZATION_CODE
                        )
                        .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                        .scope(cfg.getScopes().toArray(String[]::new));

        // ---- Preferred: Issuer-based discovery ----
        if (cfg.getIssuerUri() != null && !cfg.getIssuerUri().isBlank()) {
            builder.issuerUri(cfg.getIssuerUri());
        }
        // ---- Explicit endpoints (fallback) ----
        else {
            builder
                    .authorizationUri(cfg.getAuthorizationUri())
                    .tokenUri(cfg.getTokenUri())
                    .jwkSetUri(cfg.getJwkSetUri());
        }

        return builder.build();
    }


    @Data
    @AllArgsConstructor
    static class OidcProviderResponse {

        private String registrationId;
        private String displayName;
        private String loginUrl;
    }
    @Data
    static
    class OidcConfig{
        private String registrationId;

        private String clientId;
        private String clientSecret;
        private String displayName;
        private String issuerUri;

        // Optional override (if you don’t want issuer discovery)
        private String authorizationUri;
        private String tokenUri;
        private String jwkSetUri;

        private List<String> scopes;
    }
}
