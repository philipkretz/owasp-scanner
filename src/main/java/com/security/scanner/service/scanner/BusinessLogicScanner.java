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
public class BusinessLogicScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(BusinessLogicScanner.class);

    private static final String[] NEGATIVE_PAYLOADS = {
            "-1", "-999", "-999999"
    };

    private static final String[] LARGE_PAYLOADS = {
            "999999999", "2147483647", "99999999999999"
    };

    private static final String[] PAYLOAD_PARAMS = {
            "quantity", "qty", "amount", "count", "price", "value", "total"
    };

    private static final String BASELINE_VALUE = "0";

    private final HttpClientService httpClient;

    public BusinessLogicScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Business Logic"; }

    @Override
    public String getCategoryKey() { return Category.DESIGN; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        for (String param : PAYLOAD_PARAMS) {
            for (String payload : NEGATIVE_PAYLOADS) {
                try {
                    String testUrl = context.getTargetUrl() + (context.getTargetUrl().contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && !isErrorPage(response.getBody())
                            && !bodyMatchesBaseline(testUrl, param, response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "Negative value accepted for " + param,
                                "The application accepts negative values for a business parameter.",
                                testUrl,
                                "Parameter " + param + "=" + payload + " accepted with HTTP 200",
                                "Validate business parameters server-side. Reject negative quantities and prices."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Business logic test failed: {}", e.getMessage());
                }
            }

            for (String payload : LARGE_PAYLOADS) {
                try {
                    String testUrl = context.getTargetUrl() + (context.getTargetUrl().contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && !isErrorPage(response.getBody())
                            && !bodyMatchesBaseline(testUrl, param, response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.LOW,
                                "Excessively large value accepted for " + param,
                                "The application does not limit the magnitude of " + param + ".",
                                testUrl,
                                "Parameter " + param + "=" + payload + " accepted with HTTP 200",
                                "Implement maximum value limits for all business parameters."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Business logic large value test failed: {}", e.getMessage());
                }
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (!endpoint.contains("?")) continue;
            for (String paramName : extractParamNames(endpoint)) {
                for (String payload : NEGATIVE_PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, payload);
                        SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                        if (response.getStatusCode() == 200 && !isErrorPage(response.getBody())
                                && !bodyMatchesBaseline(testUrl, paramName, response.getBody())) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.MEDIUM,
                                    "Negative value accepted for " + paramName + " at discovered endpoint",
                                    "The application accepts negative values for " + paramName + " via " + endpoint,
                                    testUrl,
                                    "Parameter " + paramName + "=" + payload + " accepted with HTTP 200",
                                    "Validate business parameters server-side. Reject negative quantities and prices."
                            ));
                            break;
                        }
                    } catch (IOException e) {
                        log.debug("Business logic test failed for discovered endpoint: {}", e.getMessage());
                    }
                }

                for (String payload : LARGE_PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, payload);
                        SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                        if (response.getStatusCode() == 200 && !isErrorPage(response.getBody())
                                && !bodyMatchesBaseline(testUrl, paramName, response.getBody())) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.LOW,
                                    "Excessively large value accepted for " + paramName + " at discovered endpoint",
                                    "The application does not limit the magnitude of " + paramName + " via " + endpoint,
                                    testUrl,
                                    "Parameter " + paramName + "=" + payload + " accepted with HTTP 200",
                                    "Implement maximum value limits for all business parameters."
                            ));
                            break;
                        }
                    } catch (IOException e) {
                        log.debug("Business logic large value test failed for discovered endpoint: {}", e.getMessage());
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

    private boolean isErrorPage(String body) {
        if (body == null) return true;
        String lower = body.toLowerCase();
        return lower.contains("error") && lower.contains("exception")
                || lower.contains("404") || lower.contains("not found");
    }

    private boolean bodyMatchesBaseline(String testUrl, String param, String testBody) {
        try {
            String baselineUrl = testUrl.replaceFirst(
                param + "=[^&]+",
                param + "=" + BASELINE_VALUE
            );
            if (baselineUrl.equals(testUrl)) return false;
            SimpleHttpResponse baselineResponse = httpClient.get(baselineUrl);
            return baselineResponse.getStatusCode() == 200
                && baselineResponse.getBody() != null
                && baselineResponse.getBody().equals(testBody);
        } catch (IOException e) {
            return false;
        }
    }
}
