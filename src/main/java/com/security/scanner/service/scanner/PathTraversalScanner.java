package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.HttpClientService;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.ScannerUtils;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
public class PathTraversalScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(PathTraversalScanner.class);

    private static final String[] PAYLOADS = {
            "../../../etc/passwd",
            "....//....//....//etc/passwd",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..\\..\\..\\windows\\system32\\config\\sam",
            "..%5c..%5c..%5cwindows%5csystem32%5cconfig%5csam",
            "..\\..\\..\\etc\\passwd",
            "%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            "/etc/passwd%00",
            "....//....//....//etc/passwd%00"
    };

    private static final String[] TRAVERSAL_MARKER = {
            "root:x:0:0", "root:!:0:0", "[boot loader]",
            "[fonts]", "[extensions]"
    };

    private final HttpClientService httpClient;

    public PathTraversalScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Path Traversal"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        String[] injectablePaths = {"/images/", "/files/", "/download/", "/view/", "/static/", "/assets/"};

        for (String injectablePath : injectablePaths) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = baseUrl + injectablePath + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && ScannerUtils.containsMarker(response.getBody(), TRAVERSAL_MARKER)) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "Path traversal vulnerability at " + injectablePath,
                                "The application allows reading arbitrary files via path traversal.",
                                testUrl,
                                "Response contains file system content indicating successful traversal",
                                "Validate and sanitize file paths. Use a whitelist of allowed files."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Path traversal test failed for {}: {}", injectablePath, e.getMessage());
                }
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = endpoint + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && ScannerUtils.containsMarker(response.getBody(), TRAVERSAL_MARKER)) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "Path traversal vulnerability at discovered endpoint",
                                "The application allows reading arbitrary files via path traversal at " + endpoint,
                                testUrl,
                                "Response contains file system content indicating successful traversal",
                                "Validate and sanitize file paths. Use a whitelist of allowed files."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Path traversal test failed for discovered endpoint {}: {}", endpoint, e.getMessage());
                }
            }
        }

        return findings;
    }
}
