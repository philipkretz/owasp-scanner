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
public class XssScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(XssScanner.class);

    private static final String[] PAYLOADS = {
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "'\"><script>alert('XSS')</script>",
            "<iframe src=\"javascript:alert('XSS')\">",
            "<body onload=alert('XSS')>",
            "<input onfocus=alert('XSS') autofocus>",
            "<marquee onstart=alert('XSS')>",
            "javascript:alert('XSS')",
            "<details open ontoggle=alert('XSS')>",
            "<a href=\"javascript:alert('XSS')\">click</a>",
            "{{7*7}}",
            "${7*7}",
            "<%= 7*7 %>"
    };

    private final HttpClientService httpClient;

    public XssScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Cross-Site Scripting (XSS)"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        for (String payload : PAYLOADS) {
            try {
                String testUrl = appendPayload(context.getTargetUrl(), payload);
                SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                if (response.getBody() != null && response.getBody().contains(payload)) {
                    Severity severity = determineXssSeverity(payload);
                    findings.add(new Finding(
                            getName(), getCategoryKey(), severity,
                            "Reflected XSS vulnerability detected",
                            "The application reflects user input without proper encoding. "
                                    + "Payload: " + payload,
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(extractReflection(response.getBody(), payload), 500),
                            "Implement context-aware output encoding. "
                                    + "Apply Content-Security-Policy header. "
                                    + "Use HTML entity encoding for user-supplied data."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("Request failed for XSS test on {}: {}", context.getTargetUrl(), e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (!endpoint.contains("?")) continue;
            for (String paramName : extractParamNames(endpoint)) {
                for (String payload : PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, payload);
                        SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                        if (response.getBody() != null && response.getBody().contains(payload)) {
                            Severity severity = determineXssSeverity(payload);
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), severity,
                                    "Reflected XSS vulnerability detected at " + paramName,
                                    "The application reflects user input without proper encoding via the " + paramName + " parameter. "
                                            + "Payload: " + payload,
                                    testUrl,
                                    com.security.scanner.service.ScannerUtils.truncate(extractReflection(response.getBody(), payload), 500),
                                    "Implement context-aware output encoding. "
                                            + "Apply Content-Security-Policy header. "
                                            + "Use HTML entity encoding for user-supplied data."
                            ));
                            break;
                        }
                    } catch (IOException e) {
                        log.debug("Request failed for XSS test on {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }

        return findings;
    }

    private String appendPayload(String url, String payload) {
        String separator = url.contains("?") ? "&" : "?";
        return url + separator + "q=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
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

    private Severity determineXssSeverity(String payload) {
        if (payload.contains("<script")) return Severity.CRITICAL;
        if (payload.contains("onerror") || payload.contains("onload") || payload.contains("onfocus")) return Severity.HIGH;
        if (payload.contains("javascript:")) return Severity.HIGH;
        return Severity.MEDIUM;
    }

    private String extractReflection(String body, String payload) {
        int index = body.indexOf(payload);
        if (index < 0) return "";
        int start = Math.max(0, index - 100);
        int end = Math.min(body.length(), index + payload.length() + 100);
        return body.substring(start, end);
    }
}
