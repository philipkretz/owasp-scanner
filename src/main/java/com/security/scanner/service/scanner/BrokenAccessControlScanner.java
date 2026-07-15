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
public class BrokenAccessControlScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(BrokenAccessControlScanner.class);

    private static final String[] COMMON_PATHS = {
            "/admin", "/admin/dashboard", "/admin/users", "/admin/settings",
            "/api/users", "/api/admin", "/api/internal",
            "/user/profile", "/account/settings", "/dashboard",
            "/manage", "/manage/users", "/management",
            "/panel", "/control", "/system"
    };

    @Override
    public String getName() { return "Broken Access Control"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        checkInsecureHttpMethods(context, baseUrl, findings);
        checkCommonPaths(context, baseUrl, findings);
        checkDirectoryTraversal(context, baseUrl, findings);

        return findings;
    }

    private void checkInsecureHttpMethods(ScanContext context, String baseUrl, List<Finding> findings) {
        String[] methods = {"PUT", "DELETE", "PATCH", "OPTIONS"};
        for (String method : methods) {
            try {
                SimpleHttpResponse response = context.get(baseUrl);
                if (response.hasHeader("allow")) {
                    String allowedMethods = response.getHeaderValue("allow");
                    if (allowedMethods.contains("PUT") || allowedMethods.contains("DELETE")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "Dangerous HTTP methods enabled",
                                "The server allows potentially dangerous HTTP methods: " + allowedMethods,
                                baseUrl, "Allow header: " + allowedMethods,
                                "Disable unnecessary HTTP methods. Only allow GET, POST, and necessary methods."
                        ));
                        break;
                    }
                }
            } catch (IOException e) {
                log.debug("Failed to check HTTP methods for {}: {}", baseUrl, e.getMessage());
            }
        }
    }

    private void checkCommonPaths(ScanContext context, String baseUrl, List<Finding> findings) {
        for (String path : COMMON_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    String body = response.getBody().toLowerCase();
                    boolean looksAccessible = !body.contains("login")
                            && !body.contains("unauthorized")
                            && !body.contains("forbidden")
                            && !body.contains("sign in");

                    if (looksAccessible && !body.isEmpty()) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Potential unrestricted access: " + path,
                                "A potentially restricted path returned a 200 OK response without authentication.",
                                testUrl, "Response code: 200, length: " + response.getBody().length(),
                                "Implement proper authentication and authorization checks on all sensitive endpoints."
                        ));
                        break;
                    }
                }
            } catch (IOException e) {
                log.debug("Failed to check path {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            for (String path : COMMON_PATHS) {
                if (endpoint.contains(path)) {
                    try {
                        String testUrl = endpoint.startsWith("http") ? endpoint : baseUrl + endpoint;
                        SimpleHttpResponse response = context.get(testUrl);

                        if (response.getStatusCode() == 200) {
                            String body = response.getBody().toLowerCase();
                            boolean looksAccessible = !body.contains("login")
                                    && !body.contains("unauthorized")
                                    && !body.contains("forbidden")
                                    && !body.contains("sign in");

                            if (looksAccessible && !body.isEmpty()) {
                                findings.add(new Finding(
                                        getName(), getCategoryKey(), Severity.HIGH,
                                        "Potential unrestricted access: " + endpoint,
                                        "A discovered endpoint returned a 200 OK response without authentication.",
                                        testUrl, "Response code: 200, length: " + response.getBody().length(),
                                        "Implement proper authentication and authorization checks on all sensitive endpoints."
                                ));
                                break;
                            }
                        }
                    } catch (IOException e) {
                        log.debug("Failed to check discovered endpoint {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }
    }

    private void checkDirectoryTraversal(ScanContext context, String baseUrl, List<Finding> findings) {
        try {
            String testUrl = baseUrl + "/images/../../../etc/passwd";
            SimpleHttpResponse response = context.get(testUrl);
            if (response.getBody() != null && response.getBody().contains("root:")) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.CRITICAL,
                        "Directory traversal vulnerability",
                        "The application is vulnerable to path traversal, allowing access to system files.",
                        testUrl, "File content includes /etc/passwd data",
                        "Validate and sanitize file paths. Use a chroot jail or sandbox for file operations."
                ));
            }
        } catch (IOException e) {
            log.debug("Directory traversal test failed: {}", e.getMessage());
        }
    }
}
