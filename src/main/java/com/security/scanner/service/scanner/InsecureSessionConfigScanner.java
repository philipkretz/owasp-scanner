package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class InsecureSessionConfigScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(InsecureSessionConfigScanner.class);

    @Override
    public String getName() { return "Insecure Session Configuration"; }

    @Override
    public String getCategoryKey() { return Category.CRYPTOGRAPHIC; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        try {
            SimpleHttpResponse response = context.getRootResponse();
            List<String> setCookieHeaders = response.getSetCookieHeaders();

            if (setCookieHeaders.isEmpty()) {
                return findings;
            }

            for (String cookie : setCookieHeaders) {
                String lowerCookie = cookie.toLowerCase();

                if (lowerCookie.contains("session") || lowerCookie.contains("jsessionid")
                        || lowerCookie.contains("phpsessid") || lowerCookie.contains("connect.sid")
                        || lowerCookie.contains("asp.net_sessionid")) {

                    if (!lowerCookie.contains("secure")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Session cookie missing Secure flag",
                                "The session cookie is transmitted over unencrypted connections.",
                                context.getTargetUrl(),
                                "Cookie: " + com.security.scanner.service.ScannerUtils.truncate(cookie, 200),
                                "Add 'Secure' flag to session cookies to prevent transmission over HTTP."
                        ));
                    }

                    if (!lowerCookie.contains("httponly")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Session cookie missing HttpOnly flag",
                                "The session cookie is accessible to JavaScript, enabling XSS-based session theft.",
                                context.getTargetUrl(),
                                "Cookie: " + com.security.scanner.service.ScannerUtils.truncate(cookie, 200),
                                "Add 'HttpOnly' flag to session cookies."
                        ));
                    }

                    if (!lowerCookie.contains("samesite")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "Session cookie missing SameSite attribute",
                                "The session cookie lacks SameSite protection, enabling CSRF attacks.",
                                context.getTargetUrl(),
                                "Cookie: " + com.security.scanner.service.ScannerUtils.truncate(cookie, 200),
                                "Add 'SameSite=Strict' or 'SameSite=Lax' to session cookies."
                        ));
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Session config test failed: {}", e.getMessage());
        }

        return findings;
    }
}
