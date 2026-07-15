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
public class DebugModeExposureScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(DebugModeExposureScanner.class);

    private static final String[] DEBUG_PATHS = {
            "/debug", "/debug/vars", "/debug/pprof",
            "/actuator/env", "/actuator/configprops", "/actuator/beans",
            "/trace", "/metrics", "/dump",
            "/__debug__", "/_profiler", "/_profiler/phpinfo"
    };

    private static final String[] DEBUG_MARKERS = {
            "stack trace", "stacktrace", "Exception in thread",
            "at com.", "at org.", "at java.", "at javax.",
            "Caused by:", "NullPointerException",
            "debug mode", "debug=true", "APP_DEBUG",
            "Whoops", "Whoops!",
            "SQLSTATE", "PDOException"
    };

    private final HttpClientService httpClient;

    public DebugModeExposureScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Debug Mode Exposure"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();
        String baseUrl = context.getBaseUrl();

        for (String path : DEBUG_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200 && containsDebugInfo(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.HIGH,
                            "Debug information exposed at " + path,
                            "The application exposes debug endpoints or stack traces to unauthenticated users.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                            "Disable debug mode in production. Remove debug endpoints and actuator exposure."
                    ));
                }
            } catch (IOException e) {
                log.debug("Debug mode test failed for {}: {}", path, e.getMessage());
            }
        }

        try {
            String errorUrl = baseUrl + "/this-page-does-not-exist-12345";
            SimpleHttpResponse response = context.get(errorUrl);
            if (response.getStatusCode() >= 400 && containsDebugInfo(response.getBody())) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "Verbose error pages leaking debug information",
                        "Error pages display stack traces or debug information.",
                        errorUrl,
                        com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                        "Configure custom error pages. Never display stack traces to end users."
                ));
            }
        } catch (IOException e) {
            log.debug("Error page test failed: {}", e.getMessage());
        }

        return findings;
    }

    private boolean containsDebugInfo(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String marker : DEBUG_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
