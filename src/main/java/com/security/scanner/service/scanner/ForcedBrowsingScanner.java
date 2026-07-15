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

@Component
public class ForcedBrowsingScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ForcedBrowsingScanner.class);

    private static final String[] PROTECTED_PATHS = {
            "/admin", "/admin/", "/admin/dashboard", "/admin/users",
            "/dashboard", "/dashboard/settings",
            "/console", "/management", "/internal",
            "/api/admin", "/api/internal",
            "/wp-admin", "/wp-admin/",
            "/phpmyadmin", "/phpMyAdmin",
            "/manager/html", "/manager/status",
            "/debug", "/debug/pprof",
            "/.git/config", "/.env"
    };

    private static final int[] ACCESSIBLE_CODES = {200, 301, 302, 303, 307, 308};

    @Override
    public String getName() { return "Forced Browsing"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : PROTECTED_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.getWithoutRedirect(testUrl);
                int code = response.getStatusCode();

                boolean accessible = false;
                for (int accessCode : ACCESSIBLE_CODES) {
                    if (code == accessCode) {
                        accessible = true;
                        break;
                    }
                }

                if (accessible && !isLoginRedirect(response)) {
                    Severity severity = path.contains(".env") || path.contains(".git") ? Severity.HIGH : Severity.MEDIUM;
                    findings.add(new Finding(
                            getName(), getCategoryKey(), severity,
                            "Protected path accessible without authentication: " + path,
                            "A restricted path is accessible without authentication.",
                            testUrl,
                            "HTTP " + code + " - " + com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 200),
                            "Implement proper authentication checks on all protected endpoints."
                    ));
                }
            } catch (IOException e) {
                log.debug("Forced browsing test failed for {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            for (String path : PROTECTED_PATHS) {
                if (endpoint.contains(path)) {
                    try {
                        String testUrl = endpoint.startsWith("http") ? endpoint : baseUrl + endpoint;
                        SimpleHttpResponse response = context.getWithoutRedirect(testUrl);
                        int code = response.getStatusCode();

                        boolean accessible = false;
                        for (int accessCode : ACCESSIBLE_CODES) {
                            if (code == accessCode) {
                                accessible = true;
                                break;
                            }
                        }

                        if (accessible && !isLoginRedirect(response)) {
                            Severity severity = path.contains(".env") || path.contains(".git") ? Severity.HIGH : Severity.MEDIUM;
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), severity,
                                    "Protected path accessible without authentication: " + endpoint,
                                    "A discovered endpoint is accessible without authentication.",
                                    testUrl,
                                    "HTTP " + code + " - " + com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 200),
                                    "Implement proper authentication checks on all protected endpoints."
                            ));
                        }
                    } catch (IOException e) {
                        log.debug("Forced browsing test failed for discovered endpoint {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }

        return findings;
    }

    private boolean isLoginRedirect(SimpleHttpResponse response) {
        String location = response.getHeaderValue("location");
        if (location == null) return false;
        String lower = location.toLowerCase();
        return lower.contains("login") || lower.contains("signin") || lower.contains("auth");
    }
}
