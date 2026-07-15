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
public class MisconfigurationScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(MisconfigurationScanner.class);

    private static final String[] INTERESTING_PATHS = {
            "/.env", "/.git/config", "/.git/HEAD",
            "/robots.txt", "/sitemap.xml",
            "/.htaccess", "/web.config",
            "/server-status", "/server-info",
            "/phpinfo.php", "/info.php", "/test.php",
            "/wp-config.php.bak", "/wp-config.php.old",
            "/backup.sql", "/dump.sql", "/database.sql",
            "/.DS_Store", "/Thumbs.db",
            "/debug", "/trace", "/actuator", "/actuator/env",
            "/actuator/health", "/actuator/info",
            "/swagger-ui.html", "/swagger-ui/", "/api-docs",
            "/console", "/admin", "/admin/login",
            "/.well-known/security.txt"
    };

    private static final String[] DIRECTORY_LISTING_MARKERS = {
            "<title>Index of /",
            "Directory listing for",
            "Index of /",
            "<pre>\n<a href=\"../\">../</a>"
    };

    private final HttpClientService httpClient;

    public MisconfigurationScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Security Misconfiguration"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(context.getTargetUrl());

        for (String path : INTERESTING_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    if (isDangerousPath(path, response)) {
                        findings.add(createFinding(path, response, testUrl));
                    }
                }

                if (response.getStatusCode() == 301 || response.getStatusCode() == 302) {
                    String location = response.getHeaderValue("location");
                    if (location != null && (location.contains("login") || location.contains("admin"))) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.INFO,
                                "Restricted area found: " + path,
                                "The path redirects to a login page, indicating a restricted area.",
                                testUrl, "Redirect to: " + location,
                                "Ensure proper access controls are in place."
                        ));
                    }
                }
            } catch (IOException e) {
                log.debug("Failed to check path {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            try {
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(endpoint);
                if (response.getStatusCode() == 200) {
                    if (isDangerousPath(endpoint, response)) {
                        findings.add(createFinding(endpoint, response, endpoint));
                    }
                }
            } catch (IOException e) {
                log.debug("Failed to check discovered endpoint {}: {}", endpoint, e.getMessage());
            }
        }

        checkDirectoryListing(baseUrl, findings, context);

        return findings;
    }

    private void checkDirectoryListing(String baseUrl, List<Finding> findings, ScanContext context) {
        String[] testPaths = {"/images/", "/static/", "/uploads/", "/files/", "/assets/"};
        for (String path : testPaths) {
            try {
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(baseUrl + path);
                if (response.getStatusCode() == 200) {
                    String body = response.getBody().toLowerCase();
                    for (String marker : DIRECTORY_LISTING_MARKERS) {
                        if (body.contains(marker.toLowerCase())) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.MEDIUM,
                                    "Directory listing enabled: " + path,
                                    "The web server exposes directory contents at " + path,
                                    baseUrl + path,
                                    "Directory listing content detected",
                                    "Disable directory listing in web server configuration."
                            ));
                            break;
                        }
                    }
                }
            } catch (IOException e) {
                log.debug("Failed to check directory listing: {}", e.getMessage());
            }
        }
    }

    private boolean isDangerousPath(String path, SimpleHttpResponse response) {
        String body = response.getBody().toLowerCase();
        if (path.equals("/.env")) {
            return body.contains("db_") || body.contains("password") || body.contains("secret") || body.contains("key=");
        }
        if (path.contains(".git")) {
            return body.contains("[core]") || body.contains("ref:");
        }
        if (path.equals("/phpinfo.php") || path.equals("/info.php") || path.equals("/test.php")) {
            return body.contains("php version") || body.contains("phpinfo()");
        }
        if (path.equals("/robots.txt")) {
            return body.contains("disallow:");
        }
        if (path.equals("/.htaccess") || path.equals("/web.config")) {
            return body.contains("rewrite") || body.contains("redirect");
        }
        if (path.contains("actuator")) {
            return body.contains("status") || body.contains("health") || body.contains("env");
        }
        if (path.contains("swagger") || path.contains("api-docs")) {
            return body.contains("swagger") || body.contains("openapi");
        }
        if (path.endsWith(".sql")) {
            return body.contains("create table") || body.contains("insert into");
        }
        if (path.equals("/.DS_Store")) {
            return response.getBody().length() > 0;
        }
        if (path.equals("/.well-known/security.txt")) {
            return body.contains("contact:");
        }
        return false;
    }

    private Finding createFinding(String path, SimpleHttpResponse response, String testUrl) {
        if (path.equals("/.env")) {
            return new Finding(getName(), getCategoryKey(), Severity.CRITICAL,
                    ".env file exposed", "The .env file is publicly accessible and may contain credentials.",
                    testUrl, com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                    "Move .env outside the web root and restrict access.");
        }
        if (path.contains(".git")) {
            return new Finding(getName(), getCategoryKey(), Severity.CRITICAL,
                    "Git repository exposed", "Git configuration files are publicly accessible.",
                    testUrl, com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                    "Block access to .git directories in the web server configuration.");
        }
        if (path.contains("actuator")) {
            return new Finding(getName(), getCategoryKey(), Severity.HIGH,
                    "Spring Actuator exposed", "The Spring Boot actuator endpoint is publicly accessible.",
                    testUrl, com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                    "Restrict actuator endpoints using Spring Security or management.endpoints.web.exposure.include.");
        }
        if (path.contains("swagger") || path.contains("api-docs")) {
            return new Finding(getName(), getCategoryKey(), Severity.MEDIUM,
                    "API documentation exposed", "Swagger/OpenAPI documentation is publicly accessible.",
                    testUrl, com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                    "Disable Swagger in production or restrict access to authorized users.");
        }
        return new Finding(getName(), getCategoryKey(), Severity.MEDIUM,
                "Sensitive path accessible: " + path,
                "A potentially sensitive path is publicly accessible.",
                testUrl, com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                "Restrict access to sensitive paths.");
    }
}
