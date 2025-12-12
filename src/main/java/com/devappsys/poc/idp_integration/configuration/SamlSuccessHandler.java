package com.devappsys.poc.idp_integration.configuration;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

public class SamlSuccessHandler implements AuthenticationSuccessHandler {

    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException {

        Saml2Authentication samlAuth = (Saml2Authentication) authentication;
        Saml2AuthenticatedPrincipal principal =
                (Saml2AuthenticatedPrincipal) samlAuth.getPrincipal();

        // Decode SAML Response XML
        String xml = "";
        try {
            xml = new String(
                    Base64.getDecoder().decode(samlAuth.getSaml2Response()),
                    StandardCharsets.UTF_8
            );
        } catch (Exception ex) {
            xml = "Unable to decode SAML Response: " + ex.getMessage();
        }

        // Build full output
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("message", "Login successful");

        // NameID
        result.put("nameId", principal.getName());

        // Attributes (multi-valued)
        result.put("attributes", principal.getAttributes());

        // Authentication details
        result.put("authorities", authentication.getAuthorities());
        result.put("details", authentication.getDetails());

        // Raw SAML Response XML
        result.put("samlResponseXml", xml);

        // Base64 raw (in case you need to debug it)
        result.put("samlResponseBase64", samlAuth.getSaml2Response());

        // Return as JSON
        response.setContentType("application/json");
        response.setStatus(HttpServletResponse.SC_OK);
        mapper.writeValue(response.getWriter(), result);
    }
}