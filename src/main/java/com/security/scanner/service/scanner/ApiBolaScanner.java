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
public class ApiBolaScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiBolaScanner.class);

    private static final String[] IDOR_PATHS = {
            "/api/users/1", "/api/users/2",
            "/api/orders/1", "/api/orders/2",
            "/api/profile/1", "/api/profile/2",
            "/api/v1/users/1", "/api/v1/users/2",
            "/api/accounts/1", "/api/accounts/2"
    };

    private final HttpClientService httpClient;

    public ApiBolaScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API BOLA (API1)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : IDOR_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) httpClient.get(testUrl);

                if (response.getStatusCode() == 200 && containsSensitiveData(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.HIGH,
                            "API BOLA: Unauthorized access at " + path,
                            "The API endpoint returns sensitive data without authentication.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                            "Implement object-level authorization checks on all API endpoints."
                    ));
                }
            } catch (IOException e) {
                log.debug("API BOLA test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private boolean containsSensitiveData(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        return lower.contains("email") || lower.contains("password")
                || lower.contains("phone") || lower.contains("address")
                || lower.contains("credit_card") || lower.contains("ssn");
    }
}
