package com.devappsys.poc.idp_integration.configuration;

import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class DynamicClientRegistrationRepository
        implements ClientRegistrationRepository {

    private final Map<String, ClientRegistration> registrations =
            new ConcurrentHashMap<>();

    @Override
    public ClientRegistration findByRegistrationId(String registrationId) {
        return registrations.get(registrationId);
    }

    public void add(ClientRegistration registration) {
        registrations.put(registration.getRegistrationId(), registration);
    }

    public void remove(String registrationId) {
        registrations.remove(registrationId);
    }

    public Collection<ClientRegistration> findAll() {
        return registrations.values();
    }
}