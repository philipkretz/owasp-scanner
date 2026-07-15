package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

@Component
public class ErrorPageInformationScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ErrorPageInformationScanner.class);

    private static final String[] ERROR_PATHS = {
            "/this-page-does-not-exist-abc123",
            "/nonexistent-page-xyz789",
            "/404-page",
            "/api/nonexistent-endpoint"
    };

    private static final String[] VERBOSE_MARKERS = {
            "Exception", "Stack Trace", "Traceback",
            "at com.", "at org.", "at java.", "at javax.",
            "Caused by:", "NullPointerException",
            "File not found", "Path:", "Directory:",
            "Database error", "SQLSTATE", "PDOException",
            "Warning:", "Fatal error", "Parse error",
            "Apache/ ", "nginx/", "PHP/",
            "Server at", "Port "
    };

    @Override
    public String getName() { return "Error Page Information"; }

    @Override
    public String getCategoryKey() { return Category.LOGGING; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : ERROR_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() >= 400 && containsVerboseInfo(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.MEDIUM,
                            "Verbose error page at " + path,
                            "Error pages reveal implementation details that aid attackers.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                            "Configure custom error pages that do not leak stack traces or server information."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("Error page test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private boolean containsVerboseInfo(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String marker : VERBOSE_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
