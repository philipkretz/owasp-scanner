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
public class GraphQlIntrospectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(GraphQlIntrospectionScanner.class);

    private static final String INTROSPECTION_QUERY = "{\"query\":\"{ __schema { queryType { name } mutationType { name } types { name kind description fields { name type { name kind } } } } }\"}";

    private static final String[] GRAPHQL_PATHS = {
            "/graphql", "/api/graphql", "/v1/graphql",
            "/graphiql", "/graphql/console", "/gql"
    };

    private static final String[] INTROSPECTION_MARKERS = {
            "__schema", "__type", "queryType", "mutationType",
            "subscriptionType", "directives"
    };

    private final HttpClientService httpClient;

    public GraphQlIntrospectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "GraphQL Introspection"; }

    @Override
    public String getCategoryKey() { return Category.API_SECURITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : GRAPHQL_PATHS) {
            try {
                String testUrl = baseUrl + path;
                org.apache.hc.client5.http.classic.methods.HttpPost post =
                        new org.apache.hc.client5.http.classic.methods.HttpPost(testUrl);
                post.setHeader("Content-Type", "application/json");
                post.setHeader("User-Agent", "OWASP-Scanner/1.0");
                post.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(
                        INTROSPECTION_QUERY, java.nio.charset.StandardCharsets.UTF_8));

                SimpleHttpResponse response = org.apache.hc.client5.http.impl.classic.HttpClients.createDefault().execute(post, resp -> {
                    org.apache.hc.core5.http.HttpEntity entity = resp.getEntity();
                    String body = entity != null ? org.apache.hc.core5.http.io.entity.EntityUtils.toString(entity, java.nio.charset.StandardCharsets.UTF_8) : "";
                    org.apache.hc.core5.http.io.entity.EntityUtils.consume(entity);
                    return new SimpleHttpResponse(resp.getCode(), resp.getHeaders(), body);
                });

                if (response.getStatusCode() == 200 && containsIntrospection(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.HIGH,
                            "GraphQL introspection enabled at " + path,
                            "The GraphQL endpoint allows full schema introspection.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                            "Disable introspection in production. Use persisted queries instead."
                    ));
                    break;
                }
            } catch (IOException e) {
                log.debug("GraphQL introspection test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private boolean containsIntrospection(String body) {
        if (body == null || body.isEmpty()) return false;
        for (String marker : INTROSPECTION_MARKERS) {
            if (body.contains(marker)) {
                return true;
            }
        }
        return false;
    }
}
