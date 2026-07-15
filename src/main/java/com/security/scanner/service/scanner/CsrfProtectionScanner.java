package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CsrfProtectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(CsrfProtectionScanner.class);

    private static final String[] FORM_PATHS = {
            "/login", "/register", "/signup", "/contact", "/feedback",
            "/settings", "/profile", "/admin/settings",
            "/api/password/change", "/api/email/update"
    };

    private static final Pattern CSRF_TOKEN_PATTERN = Pattern.compile(
            "(csrf|xsrf|_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken)",
            Pattern.CASE_INSENSITIVE
    );

    @Override
    public String getName() { return "CSRF Protection"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : FORM_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    String body = response.getBody();
                    if (body == null) continue;

                    String lower = body.toLowerCase();
                    boolean hasForm = lower.contains("<form");
                    boolean hasCsrfToken = CSRF_TOKEN_PATTERN.matcher(body).find();

                    if (hasForm && !hasCsrfToken) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "Missing CSRF token in form at " + path,
                                "A form was found without a CSRF protection token.",
                                testUrl,
                                "Form found without CSRF token hidden field",
                                "Add CSRF tokens to all state-changing forms. Use SameSite cookie attribute."
                        ));
                    }
                }
            } catch (IOException e) {
                log.debug("CSRF test failed for {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            for (String path : FORM_PATHS) {
                if (endpoint.contains(path)) {
                    try {
                        String testUrl = endpoint.startsWith("http") ? endpoint : baseUrl + endpoint;
                        SimpleHttpResponse response = context.get(testUrl);

                        if (response.getStatusCode() == 200) {
                            String body = response.getBody();
                            if (body == null) continue;

                            String lower = body.toLowerCase();
                            boolean hasForm = lower.contains("<form");
                            boolean hasCsrfToken = CSRF_TOKEN_PATTERN.matcher(body).find();

                            if (hasForm && !hasCsrfToken) {
                                findings.add(new Finding(
                                        getName(), getCategoryKey(), Severity.MEDIUM,
                                        "Missing CSRF token in form at " + endpoint,
                                        "A discovered endpoint has a form without a CSRF protection token.",
                                        testUrl,
                                        "Form found without CSRF token hidden field",
                                        "Add CSRF tokens to all state-changing forms. Use SameSite cookie attribute."
                                ));
                            }
                        }
                    } catch (IOException e) {
                        log.debug("CSRF test failed for discovered endpoint {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }

        return findings;
    }
}
