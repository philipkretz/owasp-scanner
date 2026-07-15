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
public class SqlInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SqlInjectionScanner.class);

    private static final String[] PAYLOADS = {
            "' OR '1'='1",
            "' OR '1'='1' --",
            "' OR '1'='1' /*",
            "1' OR '1'='1",
            "admin'--",
            "' UNION SELECT NULL--",
            "' UNION SELECT NULL,NULL--",
            "1; DROP TABLE users--",
            "' AND 1=CONVERT(int, (SELECT @@version))--",
            "1' AND SLEEP(5)--",
            "1' AND BENCHMARK(10000000,SHA1('test'))--"
    };

    private static final String[] SQL_ERROR_PATTERNS = {
            "sql syntax",
            "mysql_fetch",
            "ORA-\\d{5}",
            "PostgreSQL.*ERROR",
            "SQLite/JDBCDriver",
            "SQLServer JDBC Driver",
            "Unclosed quotation mark",
            "Microsoft OLE DB Provider for SQL",
            "ODBC SQL Server Driver",
            "sql command not properly ended",
            "You have an error in your SQL syntax",
            "Warning:.*mysql_",
            "valid MySQL result",
            "pg_query\\(\\)",
            "SQLite3::",
            "quoted string not properly terminated"
    };

    private final HttpClientService httpClient;

    public SqlInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "SQL Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        for (String payload : PAYLOADS) {
            try {
                String testUrl = appendPayload(context.getTargetUrl(), payload);
                SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                if (responseContainsSqlError(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.CRITICAL,
                            "SQL Injection vulnerability detected",
                            "The application appears vulnerable to SQL injection. "
                                    + "The input parameter reflects SQL error messages.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(extractErrorSnippet(response.getBody()), 500),
                            "Use parameterized queries/prepared statements. "
                                    + "Apply input validation and use an ORM framework."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("Request failed for SQL injection test on {}: {}", context.getTargetUrl(), e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (!endpoint.contains("?")) continue;
            for (String paramName : extractParamNames(endpoint)) {
                for (String payload : PAYLOADS) {
                    try {
                        String testUrl = replaceParamValue(endpoint, paramName, payload);
                        SimpleHttpResponse response = context.getHttpClient().get(testUrl);

                        if (responseContainsSqlError(response.getBody())) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.CRITICAL,
                                    "SQL Injection vulnerability detected at " + paramName,
                                    "The application appears vulnerable to SQL injection via the " + paramName + " parameter.",
                                    testUrl,
                                    com.security.scanner.service.ScannerUtils.truncate(extractErrorSnippet(response.getBody()), 500),
                                    "Use parameterized queries/prepared statements. "
                                            + "Apply input validation and use an ORM framework."
                            ));
                            break;
                        }
                    } catch (IOException e) {
                        log.debug("Request failed for SQL injection test on {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }

        return findings;
    }

    private String appendPayload(String url, String payload) {
        String separator = url.contains("?") ? "&" : "?";
        return url + separator + "id=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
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

    private boolean responseContainsSqlError(String body) {
        if (body == null || body.isEmpty()) return false;
        String lowerBody = body.toLowerCase();
        for (String pattern : SQL_ERROR_PATTERNS) {
            if (lowerBody.matches("(?s).*" + pattern.toLowerCase() + ".*")) {
                return true;
            }
        }
        return false;
    }

    private String extractErrorSnippet(String body) {
        if (body == null) return "";
        for (String pattern : SQL_ERROR_PATTERNS) {
            java.util.regex.Matcher matcher = java.util.regex.Pattern
                    .compile("(?si).{0,100}" + pattern + ".{0,100}")
                    .matcher(body);
            if (matcher.find()) {
                return matcher.group();
            }
        }
        return body.substring(0, Math.min(200, body.length()));
    }
}
