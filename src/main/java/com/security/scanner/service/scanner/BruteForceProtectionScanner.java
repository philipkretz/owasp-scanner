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
public class BruteForceProtectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(BruteForceProtectionScanner.class);

    private static final String[] LOGIN_PATHS = {
            "/login", "/api/login", "/auth/login", "/api/auth/login",
            "/api/v1/auth/login", "/signin", "/api/signin"
    };

    private static final int ATTEMPT_COUNT = 15;

    private final HttpClientService httpClient;

    public BruteForceProtectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Brute Force Protection"; }

    @Override
    public String getCategoryKey() { return Category.AUTHENTICATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(targetUrl);

        for (String path : LOGIN_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse initialResponse = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                if (initialResponse.getStatusCode() != 200 && initialResponse.getStatusCode() != 302) {
                    continue;
                }

                int rateLimitedCount = 0;
                int lastStatus = 0;

                for (int i = 0; i < ATTEMPT_COUNT; i++) {
                    try {
                        org.apache.hc.client5.http.classic.methods.HttpPost post =
                                new org.apache.hc.client5.http.classic.methods.HttpPost(testUrl);
                        post.setHeader("Content-Type", "application/x-www-form-urlencoded");
                        post.setHeader("User-Agent", "OWASP-Scanner/1.0");
                        post.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(
                                "username=bruteforce_test_user&password=wrong_password_" + i,
                                java.nio.charset.StandardCharsets.UTF_8));

                        SimpleHttpResponse response = org.apache.hc.client5.http.impl.classic.HttpClients.createDefault().execute(post, resp -> {
                            org.apache.hc.core5.http.HttpEntity entity = resp.getEntity();
                            String body = entity != null ? org.apache.hc.core5.http.io.entity.EntityUtils.toString(entity, java.nio.charset.StandardCharsets.UTF_8) : "";
                            org.apache.hc.core5.http.io.entity.EntityUtils.consume(entity);
                            return new SimpleHttpResponse(resp.getCode(), resp.getHeaders(), body);
                        });

                        lastStatus = response.getStatusCode();
                        if (lastStatus == 429 || lastStatus == 503) {
                            rateLimitedCount++;
                        }

                        String body = response.getBody();
                        if (body != null && (body.toLowerCase().contains("locked")
                                || body.toLowerCase().contains("too many")
                                || body.toLowerCase().contains("rate limit")
                                || body.toLowerCase().contains("captcha"))) {
                            rateLimitedCount++;
                        }
                    } catch (IOException e) {
                        log.debug("Brute force attempt {} failed: {}", i, e.getMessage());
                    }
                }

                if (rateLimitedCount == 0) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.HIGH,
                            "No brute force protection at " + path,
                            "Sent " + ATTEMPT_COUNT + " failed login attempts without rate limiting or account lockout.",
                            testUrl,
                            "Last response status: " + lastStatus + " (no 429/503 received)",
                            "Implement rate limiting, account lockout, or CAPTCHA after failed login attempts."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("Brute force test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }
}
