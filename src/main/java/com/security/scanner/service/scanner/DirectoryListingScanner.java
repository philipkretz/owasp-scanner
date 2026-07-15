package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

@Component
public class DirectoryListingScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(DirectoryListingScanner.class);

    private static final String[] LISTING_PATHS = {
            "/images/", "/static/", "/uploads/", "/files/", "/assets/",
            "/media/", "/public/", "/resources/", "/download/",
            "/backup/", "/data/", "/temp/", "/tmp/",
            "/js/", "/css/", "/fonts/", "/img/"
    };

    private static final String[] LISTING_MARKERS = {
            "<title>Index of /",
            "Directory listing for",
            "Index of /",
            "<pre>\n<a href=\"../\">../</a>",
            "Parent Directory</a>",
            "<h1>Index of",
            "目录列表"
    };

    @Override
    public String getName() { return "Directory Listing"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        for (String path : LISTING_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200 && hasDirectoryListing(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.MEDIUM,
                            "Directory listing enabled at " + path,
                            "The web server exposes directory contents publicly.",
                            testUrl,
                            "Directory listing content detected",
                            "Disable directory listing in web server configuration (nginx: autoindex off; Apache: Options -Indexes)."
                    ));
                }
            } catch (IOException e) {
                log.debug("Directory listing test failed for {}: {}", path, e.getMessage());
            }
        }

        for (String endpoint : context.getDiscoveredEndpoints()) {
            for (String path : LISTING_PATHS) {
                if (endpoint.contains(path)) {
                    try {
                        String testUrl = endpoint.startsWith("http") ? endpoint : baseUrl + endpoint;
                        SimpleHttpResponse response = context.get(testUrl);

                        if (response.getStatusCode() == 200 && hasDirectoryListing(response.getBody())) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.MEDIUM,
                                    "Directory listing enabled at " + endpoint,
                                    "The web server exposes directory contents publicly.",
                                    testUrl,
                                    "Directory listing content detected",
                                    "Disable directory listing in web server configuration (nginx: autoindex off; Apache: Options -Indexes)."
                            ));
                        }
                    } catch (IOException e) {
                        log.debug("Directory listing test failed for discovered endpoint {}: {}", endpoint, e.getMessage());
                    }
                }
            }
        }

        return findings;
    }

    private boolean hasDirectoryListing(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String marker : LISTING_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
