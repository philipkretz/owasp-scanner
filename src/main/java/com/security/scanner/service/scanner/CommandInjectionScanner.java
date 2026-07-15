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
public class CommandInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(CommandInjectionScanner.class);

    private static final String[] PAYLOADS = {
            "; ls",
            "| ls",
            "|| ls",
            "`ls`",
            "$(ls)",
            "; cat /etc/passwd",
            "| cat /etc/passwd",
            "; id",
            "| id",
            "`id`",
            "$(id)",
            "; sleep 5",
            "| sleep 5"
    };

    private static final String[] RESPONSE_MARKERS = {
            "root:", "uid=", "gid=", "bin/", "usr/",
            "[input]", "total ", "drwx"
    };

    private final HttpClientService httpClient;

    public CommandInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Command Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        String[] injectablePaths = {"/ping", "/cmd", "/exec", "/system", "/run", "/shell"};

        for (String path : injectablePaths) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = baseUrl + path + "?cmd=" + URLEncoder.encode("echo test" + payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && ScannerUtils.containsMarker(response.getBody(), RESPONSE_MARKERS)) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "Command injection vulnerability at " + path,
                                "The application appears to execute system commands from user input.",
                                testUrl,
                                "Response contains command execution output",
                                "Never pass user input to system commands. Use language-native APIs instead."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Command injection test failed for {}: {}", path, e.getMessage());
                }
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (!endpoint.contains("?")) continue;
            for (String paramName : extractParamNames(endpoint)) {
                for (String payload : PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, "echo test" + payload);
                        SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                        if (response.getStatusCode() == 200 && ScannerUtils.containsMarker(response.getBody(), RESPONSE_MARKERS)) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.CRITICAL,
                                    "Command injection vulnerability at " + paramName,
                                    "The application appears to execute system commands via the " + paramName + " parameter.",
                                    testUrl,
                                    "Response contains command execution output",
                                    "Never pass user input to system commands. Use language-native APIs instead."
                            ));
                            break;
                        }
                    } catch (IOException e) {
                        log.debug("Command injection test failed for discovered endpoint {}: {}", endpoint, e.getMessage());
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
