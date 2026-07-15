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
public class NosqlInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(NosqlInjectionScanner.class);

    private static final String[] PAYLOADS = {
            "{\"$gt\": \"\"}",
            "{\"$ne\": \"\"}",
            "{\"$regex\": \".*\"}",
            "{\"$where\": \"1==1\"}",
            "{\"$gt\": null}",
            "'; return db.collection.find(); var dummy='",
            "{\"$exists\": true}",
            "{\"$nin\": []}",
            "{\"$or\": [{\"$gt\": \"\"}, {\"$ne\": \"\"}]}",
            "{\"$and\": [{\"$gt\": \"\"}]}"
    };

    private static final String[] NOSQL_ERROR_PATTERNS = {
            "MongoError",
            "MongoServerError",
            "SyntaxError",
            "ReferenceError",
            "mongo",
            " BSON",
            "E11000",
            "CastError",
            "MongooseError",
            "findAndModify",
            "where echolocation",
            "db.collection"
    };

    private final HttpClientService httpClient;

    public NosqlInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "NoSQL Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        String[] injectableParams = {"id", "user", "search", "query", "filter", "email"};

        for (String param : injectableParams) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && containsNoSqlError(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "NoSQL injection vulnerability via parameter: " + param,
                                "The application appears vulnerable to NoSQL injection through query parameter manipulation.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                                "Validate and sanitize input. Use typed queries instead of string interpolation."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("NoSQL injection test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsNoSqlError(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String pattern : NOSQL_ERROR_PATTERNS) {
            if (lower.contains(pattern.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
