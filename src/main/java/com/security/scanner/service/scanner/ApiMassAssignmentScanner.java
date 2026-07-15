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
public class ApiMassAssignmentScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiMassAssignmentScanner.class);

    private static final String[] API_PATHS = {
            "/api/users", "/api/profile", "/api/account",
            "/api/v1/users", "/api/v1/profile"
    };

    private static final String[] EXTRA_FIELDS = {
            "{\"name\":\"test\",\"role\":\"admin\"}",
            "{\"email\":\"test@test.com\",\"is_admin\":true}",
            "{\"user\":\"test\",\"admin\":true,\"permissions\":[\"*\"]}",
            "{\"id\":1,\"name\":\"test\",\"role\":\"superuser\"}"
    };

    private final HttpClientService httpClient;

    public ApiMassAssignmentScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API Mass Assignment (API3)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : API_PATHS) {
            for (String payload : EXTRA_FIELDS) {
                try {
                    String testUrl = baseUrl + path;
                    org.apache.hc.client5.http.classic.methods.HttpPost post =
                            new org.apache.hc.client5.http.classic.methods.HttpPost(testUrl);
                    post.setHeader("Content-Type", "application/json");
                    post.setHeader("User-Agent", "OWASP-Scanner/1.0");
                    post.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(
                            payload, java.nio.charset.StandardCharsets.UTF_8));

                    SimpleHttpResponse response = org.apache.hc.client5.http.impl.classic.HttpClients.createDefault().execute(post, resp -> {
                        org.apache.hc.core5.http.HttpEntity entity = resp.getEntity();
                        String body = entity != null ? org.apache.hc.core5.http.io.entity.EntityUtils.toString(entity, java.nio.charset.StandardCharsets.UTF_8) : "";
                        org.apache.hc.core5.http.io.entity.EntityUtils.consume(entity);
                        return new SimpleHttpResponse(resp.getCode(), resp.getHeaders(), body);
                    });

                    if (response.getStatusCode() == 200 || response.getStatusCode() == 201) {
                        String body = response.getBody();
                        if (body != null && (body.contains("admin") || body.contains("role"))) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.HIGH,
                                    "Mass assignment at " + path,
                                    "The API accepts extra fields that may modify privileged attributes.",
                                    testUrl,
                                    com.security.scanner.service.ScannerUtils.truncate(body, 300),
                                    "Use DTOs that explicitly define allowed fields. Reject unexpected properties."
                            ));
                            break;
                        }
                    }
                } catch (IOException e) {
                    log.debug("API mass assignment test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }
}
