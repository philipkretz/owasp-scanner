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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
public class SsrfScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SsrfScanner.class);

    private static final String[] INTERNAL_TARGETS = {
            "http://127.0.0.1",
            "http://localhost",
            "http://169.254.169.254",
            "http://0.0.0.0",
            "http://[::1]",
            "http://metadata.google.internal",
            "http://192.168.1.1",
            "http://10.0.0.1"
    };

    private static final String[] SSRF_PARAMS = {
            "url", "uri", "path", "link", "href", "src", "dest", "target",
            "redirect", "feed", "img", "image", "fetch", "load", "page"
    };

    private static final String[] INTERNAL_MARKERS = {
            "ami-id", "instance-id", "local-ipv4", "public-keys",
            "hostname", "instance-type",
            "root:x:0:0", "root:!:0:0",
            "169.254.169.254", "metadata.google"
    };

    private final HttpClientService httpClient;

    public SsrfScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Server-Side Request Forgery (SSRF)"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        for (String param : SSRF_PARAMS) {
            for (String internalTarget : INTERNAL_TARGETS) {
                try {
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(internalTarget, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && containsInternalMarker(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "SSRF vulnerability via parameter: " + param,
                                "The application makes HTTP requests to internal resources based on user input.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                                "Validate and whitelist allowed URLs. Block requests to internal IP ranges. "
                                        + "Use a network-level firewall to prevent SSRF."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("SSRF test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsInternalMarker(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String marker : INTERNAL_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
