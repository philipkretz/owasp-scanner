package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.ScannerUtils;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class SecurityHeaderScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SecurityHeaderScanner.class);

    private static final Map<String, HeaderCheck> REQUIRED_HEADERS = Map.of(
            "content-security-policy", new HeaderCheck(
                    Severity.HIGH,
                    "Content-Security-Policy header is missing",
                    "CSP helps prevent XSS, clickjacking, and other injection attacks.",
                    "Implement a Content-Security-Policy header with appropriate directives."
            ),
            "x-frame-options", new HeaderCheck(
                    Severity.MEDIUM,
                    "X-Frame-Options header is missing",
                    "Without this header, the page may be vulnerable to clickjacking.",
                    "Add X-Frame-Options: DENY or SAMEORIGIN header."
            ),
            "x-content-type-options", new HeaderCheck(
                    Severity.MEDIUM,
                    "X-Content-Type-Options header is missing",
                    "Without nosniff, browsers may MIME-sniff responses.",
                    "Add X-Content-Type-Options: nosniff header."
            ),
            "strict-transport-security", new HeaderCheck(
                    Severity.HIGH,
                    "Strict-Transport-Security header is missing on HTTPS response",
                    "Without HSTS, the site is vulnerable to protocol downgrade attacks.",
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains header."
            ),
            "x-xss-protection", new HeaderCheck(
                    Severity.LOW,
                    "X-XSS-Protection header is missing",
                    "Legacy header but still useful as defense-in-depth for older browsers.",
                    "Add X-XSS-Protection: 1; mode=block header."
            ),
            "referrer-policy", new HeaderCheck(
                    Severity.MEDIUM,
                    "Referrer-Policy header is missing",
                    "Without this header, sensitive URL data may leak via Referer headers.",
                    "Add Referrer-Policy: strict-origin-when-cross-origin header."
            ),
            "permissions-policy", new HeaderCheck(
                    Severity.LOW,
                    "Permissions-Policy header is missing",
                    "Without this header, browser features are unrestricted by default.",
                    "Add Permissions-Policy header to restrict browser features."
            )
    );

    @Override
    public String getName() { return "Security Headers"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        try {
            SimpleHttpResponse response = ScannerUtils.followRedirectToFinal(context.getHttpClient(), context.getTargetUrl());

            checkMissingHeaders(response, context.getTargetUrl(), findings);
            checkWeakCsp(response, context.getTargetUrl(), findings);
            checkServerHeader(response, context.getTargetUrl(), findings);
        } catch (IOException e) {
            log.error("Failed to scan headers for {}: {}", context.getTargetUrl(), e.getMessage());
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.INFO,
                    "Unable to scan security headers",
                    "Could not connect to the target: " + e.getMessage(),
                    context.getTargetUrl(), e.getMessage(),
                    "Verify the target URL is accessible."
            ));
        }

        return findings;
    }

    private void checkMissingHeaders(SimpleHttpResponse response, String targetUrl, List<Finding> findings) {
        REQUIRED_HEADERS.forEach((headerName, check) -> {
            if (!response.hasHeader(headerName)) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), check.severity(),
                        check.message(), check.description(),
                        targetUrl, "Header '" + headerName + "' not found on final response",
                        check.remediation()
                ));
            }
        });
    }

    private void checkWeakCsp(SimpleHttpResponse response, String targetUrl, List<Finding> findings) {
        String csp = response.getHeaderValue("content-security-policy");
        if (csp != null) {
            if (csp.contains("'unsafe-inline'")) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "CSP allows unsafe-inline",
                        "Content-Security-Policy includes 'unsafe-inline' which weakens XSS protection.",
                        targetUrl, "CSP: " + csp,
                        "Remove 'unsafe-inline' and use nonces or hashes for inline scripts."
                ));
            }
            if (csp.contains("'unsafe-eval'")) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "CSP allows unsafe-eval",
                        "Content-Security-Policy includes 'unsafe-eval' which enables code injection.",
                        targetUrl, "CSP: " + csp,
                        "Remove 'unsafe-eval' from the Content-Security-Policy."
                ));
            }
            if (csp.contains("*") && !csp.contains("data:")) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.LOW,
                        "CSP uses wildcard source",
                        "Content-Security-Policy uses wildcard (*) as a source, reducing its effectiveness.",
                        targetUrl, "CSP: " + csp,
                        "Replace wildcards with specific allowed sources."
                ));
            }
        }
    }

    private void checkServerHeader(SimpleHttpResponse response, String targetUrl, List<Finding> findings) {
        String server = response.getHeaderValue("server");
        if (server != null && !server.isBlank()) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Server header reveals technology information",
                    "The Server header exposes: " + server,
                    targetUrl, "Server: " + server,
                    "Remove or obfuscate the Server header to reduce information leakage."
            ));
        }
    }

    private record HeaderCheck(Severity severity, String message, String description, String remediation) {}
}
