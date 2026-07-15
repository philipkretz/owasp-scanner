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
public class ApiFunctionAuthScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiFunctionAuthScanner.class);

    private static final String[] ADMIN_PATHS = {
            "/api/admin/users", "/api/admin/settings", "/api/admin/config",
            "/api/admin/delete", "/api/admin/export",
            "/api/v1/admin/users", "/api/v1/admin/roles",
            "/api/users/admin", "/api/system/config"
    };

    private final HttpClientService httpClient;

    public ApiFunctionAuthScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API Function Authorization (API5)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : ADMIN_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) httpClient.get(testUrl);

                if (response.getStatusCode() == 200) {
                    String body = response.getBody();
                    if (body != null && body.length() > 10) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Admin function accessible without authorization: " + path,
                                "An administrative API endpoint is accessible without proper role checks.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(body, 200),
                                "Implement role-based access control (RBAC) on all administrative endpoints."
                        ));
                    }
                }
            } catch (IOException e) {
                log.debug("API function auth test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }
}
