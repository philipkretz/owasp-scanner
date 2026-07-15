package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.HttpClientService;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

@Component
public class PasswordPolicyScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(PasswordPolicyScanner.class);

    private static final String[] REGISTRATION_PATHS = {
            "/register", "/signup", "/api/register", "/api/signup",
            "/api/v1/users/register", "/auth/register", "/create-account"
    };

    private static final String[] WEAK_PASSWORDS = {
            "password", "123456", "admin", "test", "password123",
            "qwerty", "abc123", "letmein", "welcome", "12345678"
    };

    private final HttpClientService httpClient;

    public PasswordPolicyScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Password Policy"; }

    @Override
    public String getCategoryKey() { return Category.AUTHENTICATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(context.getTargetUrl());

        for (String path : REGISTRATION_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    String body = response.getBody();
                    if (body != null && body.toLowerCase().contains("<form")) {
                        boolean hasPasswordRequirements = body.toLowerCase().contains("minimum")
                                || body.toLowerCase().contains("at least")
                                || body.toLowerCase().contains("must contain")
                                || body.toLowerCase().contains("password policy")
                                || body.toLowerCase().contains("strength");

                        if (!hasPasswordRequirements) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.MEDIUM,
                                    "No visible password policy at " + path,
                                    "The registration form does not display password strength requirements.",
                                    testUrl,
                                    "No password policy indicators found in form",
                                    "Enforce minimum password length (12+), complexity requirements, and check against breached password lists."
                            ));
                            break;
                        }
                    }
                }
            } catch (IOException e) {
                log.debug("Password policy test failed for {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            try {
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(endpoint);
                if (response.getStatusCode() == 200) {
                    String body = response.getBody();
                    if (body != null && body.toLowerCase().contains("<form")) {
                        boolean hasPasswordRequirements = body.toLowerCase().contains("minimum")
                                || body.toLowerCase().contains("at least")
                                || body.toLowerCase().contains("must contain")
                                || body.toLowerCase().contains("password policy")
                                || body.toLowerCase().contains("strength");

                        if (!hasPasswordRequirements) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.MEDIUM,
                                    "No visible password policy at discovered endpoint",
                                    "The registration form does not display password strength requirements.",
                                    endpoint,
                                    "No password policy indicators found in form",
                                    "Enforce minimum password length (12+), complexity requirements, and check against breached password lists."
                            ));
                            break;
                        }
                    }
                }
            } catch (IOException e) {
                log.debug("Password policy test failed for {}: {}", endpoint, e.getMessage());
            }
        }

        return findings;
    }
}
