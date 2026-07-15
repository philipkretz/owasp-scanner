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
public class CacheControlScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(CacheControlScanner.class);

    private static final String[] SENSITIVE_PATHS = {
            "/login", "/account", "/profile", "/settings",
            "/dashboard", "/admin", "/api/user", "/api/account",
            "/checkout", "/payment", "/invoice"
    };

    private final HttpClientService httpClient;

    public CacheControlScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Cache Control"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();
        String baseUrl = context.getBaseUrl();

        try {
            SimpleHttpResponse response = context.getRootResponse();
            checkCacheHeaders(response, targetUrl, findings);
        } catch (Exception e) {
            log.debug("Cache control test failed for root: {}", e.getMessage());
        }

        for (String path : SENSITIVE_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);
                if (response.getStatusCode() == 200) {
                    checkCacheHeaders(response, testUrl, findings);
                }
            } catch (IOException e) {
                log.debug("Cache control test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private void checkCacheHeaders(SimpleHttpResponse response, String url, List<Finding> findings) {
        String cacheControl = response.getHeaderValue("Cache-Control");
        String pragma = response.getHeaderValue("Pragma");

        boolean hasCacheControl = cacheControl != null && (
                cacheControl.contains("no-store") || cacheControl.contains("no-cache"));
        boolean hasPragma = pragma != null && pragma.contains("no-cache");

        if (!hasCacheControl && !hasPragma) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Missing cache control headers",
                    "The page may be cached by browsers or proxies, potentially exposing sensitive data.",
                    url,
                    "Cache-Control: " + cacheControl + "\nPragma: " + pragma,
                    "Add 'Cache-Control: no-store, no-cache, must-revalidate' to sensitive pages."
            ));
        }
    }
}
