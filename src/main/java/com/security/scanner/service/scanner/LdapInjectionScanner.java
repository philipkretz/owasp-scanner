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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
public class LdapInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(LdapInjectionScanner.class);

    private static final String[] PAYLOADS = {
            "*",
            "*)(&",
            "*()(&",
            "admin)(|(password=*))",
            "uid=*))(|(uid=*",
            "*)(objectClass=*",
            "admin)(&)",
            "*|%26%26",
            "*)(|(cn=*))",
            "test)(!(cn=zzzzz)(&"
    };

    private static final String[] LDAP_ERROR_PATTERNS = {
            "javax.naming",
            "LDAPException",
            "InvalidDNException",
            "Unclosed parenthesis",
            "Protocol error",
            "Size limit exceeded",
            "Partial Results",
            "Operations Error",
            "ldap_search",
            "LDAP error",
            "DirectoryException"
    };

    private final HttpClientService httpClient;

    public LdapInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "LDAP Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        String[] injectableParams = {"user", "username", "uid", "search", "query", "filter"};

        for (String param : injectableParams) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && containsLdapError(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "LDAP injection vulnerability via parameter: " + param,
                                "The application appears to pass user input directly into an LDAP query.",
                                testUrl,
                                ScannerUtils.truncate(extractLdapError(response.getBody()), 300),
                                "Use parameterized LDAP queries. Never concatenate user input into LDAP filters."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("LDAP injection test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsLdapError(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String pattern : LDAP_ERROR_PATTERNS) {
            if (lower.contains(pattern.toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    private String extractLdapError(String body) {
        for (String pattern : LDAP_ERROR_PATTERNS) {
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
