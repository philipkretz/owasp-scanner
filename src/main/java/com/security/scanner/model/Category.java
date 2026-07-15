package com.security.scanner.model;

import java.util.Set;

public final class Category {

    public static final String INJECTION = "injection";
    public static final String ACCESS_CONTROL = "access-control";
    public static final String CRYPTOGRAPHIC = "cryptographic";
    public static final String MISCONFIGURATION = "misconfiguration";
    public static final String VULNERABLE_COMPONENTS = "vulnerable-components";
    public static final String AUTHENTICATION = "authentication";
    public static final String INTEGRITY = "integrity";
    public static final String LOGGING = "logging";
    public static final String DESIGN = "design";
    public static final String API_SECURITY = "api-security";
    public static final String NETWORK = "network";

    public static final Set<String> ALL = Set.of(
            INJECTION, ACCESS_CONTROL, CRYPTOGRAPHIC, MISCONFIGURATION,
            VULNERABLE_COMPONENTS, AUTHENTICATION, INTEGRITY, LOGGING,
            DESIGN, API_SECURITY, NETWORK
    );

    private Category() {
    }
}
