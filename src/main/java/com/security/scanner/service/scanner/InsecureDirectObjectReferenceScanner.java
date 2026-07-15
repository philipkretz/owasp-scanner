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
public class InsecureDirectObjectReferenceScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(InsecureDirectObjectReferenceScanner.class);

    private static final String[] IDOR_PARAMS = {"id", "user_id", "userId", "account", "doc", "file", "order"};
    private static final String[] IDOR_PATHS = {"/api/users/", "/api/orders/", "/api/documents/", "/api/accounts/"};
    private static final String[] IDOR_VALUES = {"1", "2", "100", "admin", "test"};

    private final HttpClientService httpClient;

    public InsecureDirectObjectReferenceScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Insecure Direct Object Reference (IDOR)"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : IDOR_PATHS) {
            for (String value : IDOR_VALUES) {
                try {
                    String testUrl = baseUrl + path + value;
                    SimpleHttpResponse response = (SimpleHttpResponse) httpClient.get(testUrl);

                    if (response.getStatusCode() == 200 && containsUserData(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Potential IDOR at " + path + value,
                                "Sequential or predictable IDs return user-specific data without authorization checks.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                                "Implement authorization checks for every object access. Use UUIDs instead of sequential IDs."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("IDOR test failed: {}", e.getMessage());
                }
            }
        }

        for (String param : IDOR_PARAMS) {
            for (String value : IDOR_VALUES) {
                try {
                    String targetUrl = context.getTargetUrl();
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + value;
                    SimpleHttpResponse response = (SimpleHttpResponse) httpClient.get(testUrl);

                    if (response.getStatusCode() == 200 && containsUserData(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Potential IDOR via parameter: " + param,
                                "Predictable parameter values return user-specific data.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 200),
                                "Use indirect object references (UUIDs) and enforce authorization checks."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("IDOR param test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsUserData(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        return lower.contains("email") && (lower.contains("@") || lower.contains("phone"))
                || lower.contains("password") && lower.contains("hash")
                || lower.contains("credit_card") || lower.contains("ssn");
    }
}
