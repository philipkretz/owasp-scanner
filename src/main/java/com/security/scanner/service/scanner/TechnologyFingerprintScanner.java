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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class TechnologyFingerprintScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(TechnologyFingerprintScanner.class);

    private static final Pattern[] TECH_PATTERNS = {
            Pattern.compile("WordPress\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Drupal\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Joomla!\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("jQuery\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Angular[\\s/]([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("React[\\s/][\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Vue\\.js\\s+([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Bootstrap\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("PHP/([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Python/([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Ruby/([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Express", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Laravel\\s+[\\d.]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Django/([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Spring/([\\d.]+)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("X-Powered-By:\\s*(\\S+)", Pattern.CASE_INSENSITIVE)
    };

    private final HttpClientService httpClient;

    public TechnologyFingerprintScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Technology Fingerprint"; }

    @Override
    public String getCategoryKey() { return Category.VULNERABLE_COMPONENTS; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String body = response.getBody();
            String headers = response.getAllHeadersAsString();

            List<String> technologies = new ArrayList<>();

            if (body != null) {
                for (Pattern pattern : TECH_PATTERNS) {
                    Matcher matcher = pattern.matcher(body);
                    while (matcher.find()) {
                        technologies.add(matcher.group());
                    }
                }
            }

            for (Pattern pattern : TECH_PATTERNS) {
                Matcher matcher = pattern.matcher(headers);
                while (matcher.find()) {
                    String tech = matcher.group();
                    if (!technologies.contains(tech)) {
                        technologies.add(tech);
                    }
                }
            }

            if (!technologies.isEmpty()) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.INFO,
                        "Technology stack identified",
                        "The following technologies were detected on the target.",
                        targetUrl,
                        String.join("\n", technologies),
                        "Keep all identified technologies updated to the latest stable versions."
                ));
            }
        } catch (Exception e) {
            log.debug("Technology fingerprint test failed: {}", e.getMessage());
        }

        return findings;
    }
}
