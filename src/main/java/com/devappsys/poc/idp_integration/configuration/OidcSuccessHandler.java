package com.devappsys.poc.idp_integration.configuration;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

public class OidcSuccessHandler implements AuthenticationSuccessHandler {

    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException {

        OidcUser oidcUser = (OidcUser) authentication.getPrincipal();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("message", "OIDC Login successful");

        // Standard OIDC Claims
        result.put("subject", oidcUser.getSubject());
        result.put("email", oidcUser.getEmail());
        result.put("email_verified", oidcUser.getEmailVerified());
        result.put("name", oidcUser.getFullName());
        result.put("given_name", oidcUser.getGivenName());
        result.put("family_name", oidcUser.getFamilyName());

        // All claims
        result.put("claims", oidcUser.getClaims());

        // Tokens
        result.put("id_token", oidcUser.getIdToken().getTokenValue());
        result.put("access_token",
                oidcUser.getIdToken().getTokenValue() // replaced later w/ access token
        );

        // Real access token requires OAuth2AuthorizedClientService
        // but let's return ID token for now (JWT)

        response.setContentType("application/json");
        response.setStatus(HttpServletResponse.SC_OK);
        mapper.writeValue(response.getWriter(), result);
    }
}