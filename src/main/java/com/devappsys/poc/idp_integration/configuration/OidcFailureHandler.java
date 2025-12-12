package com.devappsys.poc.idp_integration.configuration;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

public class OidcFailureHandler implements AuthenticationFailureHandler {

    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public void onAuthenticationFailure(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception) throws IOException {

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("message", "OIDC Login Failed");
        result.put("error", exception.getMessage());
        result.put("exception", exception.getClass().getName());
        result.put("requestUri", request.getRequestURI());
        result.put("queryString", request.getQueryString());

        response.setContentType("application/json");
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);

        mapper.writeValue(response.getWriter(), result);
    }
}