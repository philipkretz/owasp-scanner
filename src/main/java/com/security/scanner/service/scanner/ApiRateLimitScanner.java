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
public class ApiRateLimitScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiRateLimitScanner.class);

    private static final int REQUEST_COUNT = 50;

    private static final String[] API_ENDPOINTS = {
            "/api/login", "/api/auth/login", "/api/users",
            "/api/search", "/api/data"
    };

    private final HttpClientService httpClient;

    public ApiRateLimitScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API Rate Limiting (API4)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : API_ENDPOINTS) {
            try {
                String testUrl = baseUrl + path;
                int rateLimitedCount = 0;

                for (int i = 0; i < REQUEST_COUNT; i++) {
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);
                    int status = response.getStatusCode();

                    if (status == 429 || status == 503) {
                        rateLimitedCount++;
                    }

                    String retryAfter = response.getHeaderValue("Retry-After");
                    if (retryAfter != null) {
                        rateLimitedCount++;
                    }
                }

                if (rateLimitedCount == 0) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.HIGH,
                            "No rate limiting on API endpoint: " + path,
                            "Sent " + REQUEST_COUNT + " rapid requests without throttling.",
                            testUrl,
                            "No 429 or Retry-After headers received",
                            "Implement rate limiting on all API endpoints, especially authentication and data access."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("API rate limit test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }
}
