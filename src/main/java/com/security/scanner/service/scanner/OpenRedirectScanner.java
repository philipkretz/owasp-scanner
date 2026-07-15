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
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
public class OpenRedirectScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(OpenRedirectScanner.class);

    private static final String[] REDIRECT_PARAMS = {
            "url", "redirect", "next", "return", "goto", "rurl", "dest",
            "destination", "redir", "redirect_url", "redirect_uri", "return_url",
            "checkout_url", "continue", "return_to", "ref", "referer"
    };

    private static final String[] REDIRECT_PAYLOADS = {
            "https://evil.com",
            "//evil.com",
            "/\\evil.com",
            "https://evil.com%00.target.com",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>"
    };

    private final HttpClientService httpClient;

    public OpenRedirectScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Open Redirect"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        for (String param : REDIRECT_PARAMS) {
            for (String payload : REDIRECT_PAYLOADS) {
                try {
                    String testUrl = context.getTargetUrl() + (context.getTargetUrl().contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().getWithoutRedirect(testUrl);
                    int code = response.getStatusCode();

                    if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308)) {
                        String location = response.getHeaderValue("location");
                        if (location != null && (location.contains("evil.com") || location.startsWith("javascript:") || location.startsWith("data:"))) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.HIGH,
                                    "Open redirect via parameter: " + param,
                                    "The application redirects to an arbitrary external URL based on user input.",
                                    testUrl,
                                    "Redirect to: " + location,
                                    "Validate redirect targets against a whitelist of allowed domains."
                            ));
                            break;
                        }
                    }
                } catch (IOException e) {
                    log.debug("Open redirect test failed: {}", e.getMessage());
                }
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (!endpoint.contains("?")) continue;
            for (String paramName : extractParamNames(endpoint)) {
                for (String payload : REDIRECT_PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, payload);
                        SimpleHttpResponse response = context.getHttpClient().getWithoutRedirect(testUrl);
                        int code = response.getStatusCode();

                        if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308)) {
                            String location = response.getHeaderValue("location");
                            if (location != null && (location.contains("evil.com") || location.startsWith("javascript:") || location.startsWith("data:"))) {
                                findings.add(new Finding(
                                        getName(), getCategoryKey(), Severity.HIGH,
                                        "Open redirect via discovered parameter: " + paramName,
                                        "The application redirects to an arbitrary external URL via the " + paramName + " parameter.",
                                        testUrl,
                                        "Redirect to: " + location,
                                        "Validate redirect targets against a whitelist of allowed domains."
                                ));
                                break;
                            }
                        }
                    } catch (IOException e) {
                        log.debug("Open redirect test failed for discovered endpoint: {}", e.getMessage());
                    }
                }
            }
        }

        return findings;
    }

    private List<String> extractParamNames(String urlWithQuery) {
        List<String> params = new ArrayList<>();
        try {
            URI uri = new URI(urlWithQuery);
            String query = uri.getRawQuery();
            if (query != null) {
                for (String pair : query.split("&")) {
                    int eq = pair.indexOf('=');
                    if (eq > 0) {
                        params.add(pair.substring(0, eq));
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Failed to parse URL: {}", urlWithQuery);
        }
        return params;
    }

    private String replaceParamValue(String urlWithQuery, String paramName, String newValue) {
        try {
            URI uri = new URI(urlWithQuery);
            String query = uri.getRawQuery();
            if (query == null) return urlWithQuery;
            StringBuilder newQuery = new StringBuilder();
            for (String pair : query.split("&")) {
                int eq = pair.indexOf('=');
                if (eq > 0 && pair.substring(0, eq).equals(paramName)) {
                    newQuery.append(paramName).append("=").append(URLEncoder.encode(newValue, StandardCharsets.UTF_8));
                } else {
                    newQuery.append(pair);
                }
                newQuery.append("&");
            }
            newQuery.setLength(newQuery.length() - 1);
            return uri.getScheme() + "://" + uri.getAuthority() + uri.getPath() + "?" + newQuery;
        } catch (Exception e) {
            log.debug("Failed to replace param in URL: {}", urlWithQuery);
            return urlWithQuery;
        }
    }
}
