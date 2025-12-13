package com.devappsys.poc.idp_integration.configuration;

import org.opensaml.security.x509.X509Support;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;

@Configuration
public class SecurityConfig {
//    @Bean
//    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
//        http
//                .authorizeHttpRequests((authorize) -> authorize
//                        .anyRequest().authenticated()
//                )
//                .formLogin(AbstractHttpConfigurer::disable)
//                .authorizeHttpRequests(auth -> auth
//                        // 🔓 PUBLIC endpoints
//                        .requestMatchers("/admin/idp/oidc").permitAll()
//
//                        // 🔐 everything else secured
//                        .anyRequest().authenticated()
//                )
////                .saml2Login(httpSecuritySaml2LoginConfigurer ->
////                        httpSecuritySaml2LoginConfigurer.successHandler(new SamlSuccessHandler()))
//                .oauth2Login(oauth -> oauth.failureHandler(new OidcFailureHandler()).successHandler(new OidcSuccessHandler()))
//        ;
//        return http.build();
//    }

@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
            .csrf(csrf -> csrf.disable())

            .authorizeHttpRequests(auth -> auth
                    // 🔓 PUBLIC API ENDPOINTS
                    .requestMatchers(
                            "/",
                            "/error",
                            "/admin/idp/**",
                            "/auth/providers/**",   // ✅ FIX HERE
                            "/oauth2/**",
                            "/login/**"
                    ).permitAll()

                    // 🔐 Everything else
                    .anyRequest().authenticated()
            )

            .formLogin(form -> form.disable())

            .oauth2Login(oauth -> oauth
                    .successHandler(new OidcSuccessHandler())
                    .failureHandler(new OidcFailureHandler())
            )

            .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((request, response, authException) -> {
                        response.setStatus(401);
                        response.setContentType("application/json");
                        response.getWriter().write("""
                    {
                      "error": "unauthenticated",
                      "path": "%s"
                    }
                """.formatted(request.getRequestURI()));
                    })
            );

    return http.build();
}

//    @Value("${metadata.location}")
//    String assertingPartyMetadataLocation;
//
//
//    @Bean
//    public RelyingPartyRegistrationRepository relyingPartyRegistrationRepository(){
//        RelyingPartyRegistration registration = RelyingPartyRegistrations
//                .fromMetadataLocation(assertingPartyMetadataLocation)
//                .registrationId("keycloak")
//                .build();
//        return new InMemoryRelyingPartyRegistrationRepository(registration);
//    }

//    @Value("${verification.key}")
//    File verificationKey;
//
//@Bean
//public ClientRegistrationRepository clientRegistrations() {
//    ClientRegistration keycloakOidc = ClientRegistration
//            .withRegistrationId("keycloak-oidc")
//            .authorizationUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/auth")
//            .tokenUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/token")
//            .clientId("spring-oidc-client")
//            .clientSecret("kxpfed5fIpLRp6QTHanhzDlHWtlnC1Yo")
//            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
//            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
//            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
//            .scope("openid", "profile", "email")
//            .jwkSetUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/certs")
//            .issuerUri("https://valura-auth.merc.org.in/realms/spring-saml-idp")
//            .build();
//
//    return new InMemoryClientRegistrationRepository(keycloakOidc);
//}
//
//    @Bean
//    public RelyingPartyRegistrationRepository relyingPartyRegistrations() throws Exception {
//        ClassLoader cl = getClass().getClassLoader();
//        InputStream is = cl.getResourceAsStream("certs/keycloak.crt");
//        if (is == null) {
//            throw new IllegalArgumentException("Certificate not found: classpath:certs/keycloak.crt");
//        }
//
//        String pem = new String(is.readAllBytes(), StandardCharsets.UTF_8);
//
//        // 2. Extract Base64 portion
//        String base64 = pem
//                .replace("-----BEGIN CERTIFICATE-----", "")
//                .replace("-----END CERTIFICATE-----", "")
//                .replaceAll("\\s+", ""); // remove whitespace/newlines
//
//        // 3. Decode certificate
//        X509Certificate certificate = X509Support.decodeCertificate(base64);
//        Saml2X509Credential credential = Saml2X509Credential.verification(certificate);
//        RelyingPartyRegistration registration = RelyingPartyRegistration
//                .withRegistrationId("keycloak")
//                .assertingPartyMetadata((party) -> party
//                        .entityId("https://valura-auth.merc.org.in/realms/spring-saml-idp")
//                        .singleSignOnServiceLocation("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/saml")
//                        .wantAuthnRequestsSigned(false)
//                        .verificationX509Credentials((c) -> c.add(credential))
//                )
//                .build();
//        InputStream isDas = cl.getResourceAsStream("certs/devappsys.crt");
//        if (isDas == null) {
//            throw new IllegalArgumentException("Certificate not found: classpath:certs/keycloak.crt");
//        }
//
//        String pemDas = new String(isDas.readAllBytes(), StandardCharsets.UTF_8);
//
//        // 2. Extract Base64 portion
//        String base64Das = pemDas
//                .replace("-----BEGIN CERTIFICATE-----", "")
//                .replace("-----END CERTIFICATE-----", "")
//                .replaceAll("\\s+", ""); // remove whitespace/newlines
//
//        // 3. Decode certificate
//        X509Certificate certificateDas = X509Support.decodeCertificate(base64Das);
//        Saml2X509Credential credentialDas = Saml2X509Credential.verification(certificateDas);
//        RelyingPartyRegistration registrationDas = RelyingPartyRegistration
//                .withRegistrationId("devappsys")
//                .assertingPartyMetadata((party) -> party
//                        .entityId("https://valura-auth.merc.org.in/realms/spring-saml-idp-1")
//                        .singleSignOnServiceLocation("https://valura-auth.merc.org.in/realms/spring-saml-idp-1/protocol/saml")
//                        .wantAuthnRequestsSigned(false)
//                        .verificationX509Credentials((c) -> c.add(credentialDas))
//                )
//                .build();
//        return new InMemoryRelyingPartyRegistrationRepository(registration,registrationDas);
//    }

    @Bean
    public DynamicClientRegistrationRepository clientRegistrationRepository() {
//            ClientRegistration keycloakOidc = ClientRegistration
//            .withRegistrationId("keycloak-oidc")
//            .authorizationUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/auth")
//            .tokenUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/token")
//            .clientId("spring-oidc-client")
//            .clientSecret("kxpfed5fIpLRp6QTHanhzDlHWtlnC1Yo")
//            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
//            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
//            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
//            .scope("openid", "profile", "email")
//            .jwkSetUri("https://valura-auth.merc.org.in/realms/spring-saml-idp/protocol/openid-connect/certs")
//            .issuerUri("https://valura-auth.merc.org.in/realms/spring-saml-idp")
//            .build();

        DynamicClientRegistrationRepository repo = new DynamicClientRegistrationRepository();
//        repo.add(keycloakOidc); // initial ones
        return repo;
    }


}
