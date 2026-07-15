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

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class ExposedSourceMapScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ExposedSourceMapScanner.class);

    private static final String[] JS_PATHS = {
            "/static/js/bundle.js", "/static/js/main.js",
            "/js/app.js", "/js/main.js", "/js/bundle.js",
            "/assets/js/app.js", "/dist/bundle.js",
            "/build/bundle.js"
    };

    private static final Pattern SOURCE_MAP_PATTERN = Pattern.compile(
            "sourceMappingURL=([^\\s\"']+)", Pattern.CASE_INSENSITIVE
    );

    private final HttpClientService httpClient;

    public ExposedSourceMapScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Exposed Source Maps"; }

    @Override
    public String getCategoryKey() { return Category.VULNERABLE_COMPONENTS; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(context.getTargetUrl());

        try {
            String body = context.getRootResponse().getBody();

            if (body != null) {
                Matcher matcher = SOURCE_MAP_PATTERN.matcher(body);
                while (matcher.find()) {
                    String mapRef = matcher.group(1);
                    if (mapRef.endsWith(".map")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "Source map reference found in page",
                                "A sourceMappingURL reference points to a source map file.",
                                context.getTargetUrl(),
                                "sourceMappingURL: " + mapRef,
                                "Remove sourceMappingURL references and source map files from production builds."
                        ));
                    }
                }

                List<String> scriptSrcs = extractScriptSrcs(body);
                for (String src : scriptSrcs) {
                    String fullUrl = src.startsWith("http") ? src : baseUrl + (src.startsWith("/") ? "" : "/") + src;
                    checkSourceMap(fullUrl, findings, context);
                }
            }
        } catch (Exception e) {
            log.debug("Source map test failed: {}", e.getMessage());
        }

        for (String path : JS_PATHS) {
            String testUrl = baseUrl + path;
            checkSourceMap(testUrl, findings, context);
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            if (endpoint.endsWith(".js")) {
                checkSourceMap(endpoint, findings, context);
            }
        }

        return findings;
    }

    private void checkSourceMap(String url, List<Finding> findings, ScanContext context) {
        try {
            SimpleHttpResponse response = (SimpleHttpResponse) context.get(url);
            if (response.getStatusCode() == 200) {
                String body = response.getBody();
                if (body != null && body.contains("\"mappings\"") && body.contains("\"sources\"")) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.MEDIUM,
                            "Source map file accessible: " + url,
                            "A JavaScript source map file is publicly accessible, revealing source code.",
                            url,
                            com.security.scanner.service.ScannerUtils.truncate(body, 200),
                            "Remove source map files from production deployments."
                    ));
                }
            }
        } catch (Exception e) {
            log.debug("Source map fetch failed: {}", e.getMessage());
        }
    }

    private List<String> extractScriptSrcs(String html) {
        List<String> srcs = new ArrayList<>();
        Pattern p = Pattern.compile("<script[^>]+src=[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE);
        Matcher m = p.matcher(html);
        while (m.find()) {
            srcs.add(m.group(1));
        }
        return srcs;
    }
}
