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
public class SecurityTxtScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SecurityTxtScanner.class);

    private static final String[] SECURITY_TXT_PATHS = {
            "/.well-known/security.txt",
            "/security.txt"
    };

    private static final String[] REQUIRED_FIELDS = {
            "Contact:", "Expires:", "Encryption:"
    };

    @Override
    public String getName() { return "Security.txt"; }

    @Override
    public String getCategoryKey() { return Category.LOGGING; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = context.getBaseUrl();

        boolean found = false;
        for (String path : SECURITY_TXT_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = context.get(testUrl);

                if (response.getStatusCode() == 200) {
                    found = true;
                    String body = response.getBody();
                    if (body != null) {
                        List<String> missingFields = new ArrayList<>();
                        for (String field : REQUIRED_FIELDS) {
                            if (!body.contains(field)) {
                                missingFields.add(field);
                            }
                        }

                        if (!missingFields.isEmpty()) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.LOW,
                                    "Incomplete security.txt",
                                    "The security.txt file is missing required fields.",
                                    testUrl,
                                    "Missing fields: " + String.join(", ", missingFields),
                                    "Add all required fields: Contact, Expires, Encryption, Policy, Hiring."
                            ));
                        }
                    }
                    break;
                }
            } catch (IOException e) {
                log.debug("Security.txt test failed for {}: {}", path, e.getMessage());
            }
        }

        if (!found) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.LOW,
                    "No security.txt file found",
                    "The /.well-known/security.txt file is not present.",
                    context.getTargetUrl(),
                    "Checked: " + String.join(", ", SECURITY_TXT_PATHS),
                    "Create a security.txt file at /.well-known/security.txt per RFC 9116."
            ));
        }

        return findings;
    }
}
