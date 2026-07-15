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
public class SensitiveDataExposureScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SensitiveDataExposureScanner.class);

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}");
    private static final Pattern PHONE_PATTERN = Pattern.compile(
            "(?:\\+?\\d{1,3}[-.\\s]?)?(?:\\(?\\d{2,4}\\)?[-.\\s]?)?\\d{3,4}[-.\\s]?\\d{3,4}");
    private static final Pattern AWS_KEY_PATTERN = Pattern.compile(
            "(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}");
    private static final Pattern PRIVATE_KEY_PATTERN = Pattern.compile(
            "-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----");
    private static final Pattern GENERIC_SECRET_PATTERN = Pattern.compile(
            "(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?token)"
                    + "\\s*[:=]\\s*['\"]?[^'\"\\s]{8,}['\"]?");

    private final HttpClientService httpClient;

    public SensitiveDataExposureScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Sensitive Data Exposure"; }

    @Override
    public String getCategoryKey() { return Category.CRYPTOGRAPHIC; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String body = response.getBody();

            checkEmails(body, targetUrl, findings);
            checkPrivateKeys(body, targetUrl, findings);
            checkAwsKeys(body, targetUrl, findings);
            checkGenericSecrets(body, targetUrl, findings);
            checkHtmlComments(body, targetUrl, findings);
            checkAutoComplete(body, targetUrl, findings);
        } catch (Exception e) {
            log.error("Failed to scan for sensitive data on {}: {}", targetUrl, e.getMessage());
        }

        return findings;
    }

    private void checkEmails(String body, String url, List<Finding> findings) {
        Matcher matcher = EMAIL_PATTERN.matcher(body);
        int count = 0;
        String sample = "";
        while (matcher.find() && count < 3) {
            if (sample.isEmpty()) sample = matcher.group();
            count++;
        }
        if (count > 0) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Email addresses exposed in page source (" + count + " found)",
                    "Email addresses found in the HTML source may be harvested for phishing.",
                    url, "Sample: " + sample + (count > 1 ? " (and " + (count - 1) + " more)" : ""),
                    "Use contact forms instead of exposing email addresses. Use CSS or JavaScript to obfuscate."
            ));
        }
    }

    private void checkPrivateKeys(String body, String url, List<Finding> findings) {
        Matcher matcher = PRIVATE_KEY_PATTERN.matcher(body);
        if (matcher.find()) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.CRITICAL,
                    "Private key exposed in page source",
                    "A private key (PEM format) was detected in the page source.",
                    url, "Pattern matched: " + matcher.group(),
                    "Immediately rotate the exposed key and remove it from public access."
            ));
        }
    }

    private void checkAwsKeys(String body, String url, List<Finding> findings) {
        Matcher matcher = AWS_KEY_PATTERN.matcher(body);
        if (matcher.find()) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.CRITICAL,
                    "AWS access key exposed in page source",
                    "An AWS access key ID was detected in the page source.",
                    url, "Key prefix: " + matcher.group().substring(0, 8) + "...",
                    "Revoke the exposed key immediately via AWS IAM. Use environment variables for credentials."
            ));
        }
    }

    private void checkGenericSecrets(String body, String url, List<Finding> findings) {
        Pattern secretPattern = Pattern.compile(
                "(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?token)"
                        + "\\s*[:=]\\s*['\"]([^'\"]{4,})['\"]");
        Matcher matcher = secretPattern.matcher(body);
        if (matcher.find()) {
            String secretValue = matcher.group(1);
            String masked = secretValue.substring(0, Math.min(3, secretValue.length())) + "****";
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.HIGH,
                    "Potential secret/token found in page source",
                    "A potential password, token, or secret was found in the HTML source.",
                    url, "Pattern matched with value starting: " + masked,
                    "Remove secrets from source code. Use environment variables or a secrets manager."
            ));
        }
    }

    private void checkHtmlComments(String body, String url, List<Finding> findings) {
        Pattern commentPattern = Pattern.compile("<!--([\\s\\S]*?)-->");
        Matcher matcher = commentPattern.matcher(body);
        int suspiciousComments = 0;
        String sample = "";
        while (matcher.find()) {
            String comment = matcher.group(1).toLowerCase();
            if (comment.contains("todo") || comment.contains("fixme") || comment.contains("password")
                    || comment.contains("admin") || comment.contains("debug") || comment.contains("test")) {
                suspiciousComments++;
                if (sample.isEmpty()) sample = matcher.group(1).trim().substring(0, Math.min(100, matcher.group(1).length()));
            }
        }
        if (suspiciousComments > 0) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Suspicious HTML comments found (" + suspiciousComments + ")",
                    "HTML comments contain potentially sensitive information.",
                    url, "Sample: " + sample,
                    "Remove HTML comments containing sensitive information before deploying to production."
            ));
        }
    }

    private void checkAutoComplete(String body, String url, List<Finding> findings) {
        if (body.contains("autocomplete=\"on\"")) {
            int count = body.split("autocomplete=\"on\"", -1).length - 1;
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "Autocomplete enabled on sensitive fields (" + count + " instances)",
                    "Forms allow browser autocomplete which may store sensitive data locally.",
                    url, count + " form fields with autocomplete=on",
                    "Set autocomplete=\"off\" on password and sensitive input fields."
            ));
        }
    }
}
