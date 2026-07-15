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
public class RateLimitDetectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(RateLimitDetectionScanner.class);

    private static final int REQUEST_COUNT = 30;

    private final HttpClientService httpClient;

    public RateLimitDetectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Rate Limit Detection"; }

    @Override
    public String getCategoryKey() { return Category.DESIGN; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        int rateLimitedCount = 0;
        int lastStatus = 200;

        for (int i = 0; i < REQUEST_COUNT; i++) {
            try {
                SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(targetUrl);
                lastStatus = response.getStatusCode();

                if (lastStatus == 429 || lastStatus == 503) {
                    rateLimitedCount++;
                }

                String retryAfter = response.getHeaderValue("Retry-After");
                if (retryAfter != null) {
                    rateLimitedCount++;
                }

                String body = response.getBody();
                if (body != null && (body.toLowerCase().contains("rate limit")
                        || body.toLowerCase().contains("too many requests")
                        || body.toLowerCase().contains("throttl"))) {
                    rateLimitedCount++;
                }
            } catch (IOException e) {
                log.debug("Rate limit test attempt {} failed: {}", i, e.getMessage());
            }
        }

        if (rateLimitedCount == 0) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.MEDIUM,
                    "No rate limiting detected",
                    "Sent " + REQUEST_COUNT + " rapid requests without triggering rate limiting.",
                    targetUrl,
                    "Last response status: " + lastStatus + " (no 429/503 received)",
                    "Implement rate limiting on all endpoints. Use exponential backoff headers (Retry-After)."
            ));
        }

        return findings;
    }
}
