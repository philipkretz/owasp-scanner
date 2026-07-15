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
public class ApiVersioningScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ApiVersioningScanner.class);

    private static final String[] VERSION_PATHS = {
            "/api/v1/", "/api/v2/", "/api/v3/",
            "/api/1.0/", "/api/2.0/",
            "/api/", "/api"
    };

    private static final String[] DEPRECATED_MARKERS = {
            "deprecated", "sunset", "version", "upgrade",
            "old version", "legacy", "eol", "end of life"
    };

    private final HttpClientService httpClient;

    public ApiVersioningScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "API Versioning (API9)"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        List<String> accessibleVersions = new ArrayList<>();

        for (String path : VERSION_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    accessibleVersions.add(path);

                    String body = response.getBody();
                    if (body != null) {
                        String lower = body.toLowerCase();
                        for (String marker : DEPRECATED_MARKERS) {
                            if (lower.contains(marker.toLowerCase())) {
                                findings.add(new Finding(
                                        getName(), getCategoryKey(), Severity.LOW,
                                        "Deprecated API version accessible: " + path,
                                        "A deprecated or old API version is still accessible.",
                                        testUrl,
                                        "Contains: " + marker,
                                        "Remove deprecated API versions. Implement sunset policies."
                                ));
                                break;
                            }
                        }
                    }
                }
            } catch (IOException e) {
                log.debug("API versioning test failed for {}: {}", path, e.getMessage());
            }
        }

        if (accessibleVersions.size() > 2) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Multiple API versions accessible",
                    accessibleVersions.size() + " different API versions are accessible simultaneously.",
                    context.getTargetUrl(),
                    "Accessible versions: " + String.join(", ", accessibleVersions),
                    "Limit the number of concurrent API versions. Deprecate old versions with sunset headers."
            ));
        }

        return findings;
    }
}
