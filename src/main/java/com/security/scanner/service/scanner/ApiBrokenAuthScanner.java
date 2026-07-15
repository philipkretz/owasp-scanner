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
public class ApiBrokenAuthScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiBrokenAuthScanner.class);

    private static final String[] API_PATHS = {
            "/api/users", "/api/admin", "/api/settings",
            "/api/v1/users", "/api/v1/admin",
            "/api/profile", "/api/account",
            "/api/data", "/api/reports"
    };

    private final HttpClientService httpClient;

    public ApiBrokenAuthScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API Broken Authentication (API2)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : API_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) httpClient.get(testUrl);

                if (response.getStatusCode() == 200) {
                    String authHeader = response.getHeaderValue("WWW-Authenticate");
                    if (authHeader == null) {
                        String body = response.getBody();
                        if (body != null && body.length() > 10 && !body.contains("401") && !body.contains("unauthorized")) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.HIGH,
                                    "API endpoint accessible without authentication: " + path,
                                    "An API endpoint returns data without requiring authentication.",
                                    testUrl,
                                    com.security.scanner.service.ScannerUtils.truncate(body, 200),
                                    "Require authentication on all API endpoints that access sensitive data."
                            ));
                        }
                    }
                }
            } catch (IOException e) {
                log.debug("API broken auth test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }
}
