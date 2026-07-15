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
import java.util.ArrayList;
import java.util.List;

@Component
public class CryptographicFailureScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(CryptographicFailureScanner.class);

    private final HttpClientService httpClient;

    public CryptographicFailureScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Cryptographic Failures"; }

    @Override
    public String getCategoryKey() { return Category.CRYPTOGRAPHIC; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        checkHttpsRedirect(context, findings);
        checkMixedContent(context, findings);
        checkCookieSecurity(context, findings);

        return findings;
    }

    private void checkHttpsRedirect(ScanContext context, List<Finding> findings) {
        String targetUrl = context.getTargetUrl();
        if (!targetUrl.startsWith("http://")) {
            return;
        }

        try {
            List<ScannerUtils.RedirectHop> chain = ScannerUtils.followRedirectChain(context.getHttpClient(), targetUrl);

            if (chain.isEmpty()) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.HIGH,
                        "HTTP to HTTPS redirect not enforced",
                        "The HTTP version did not respond with a redirect.",
                        targetUrl, "No redirect response received",
                        "Configure an HTTP to HTTPS redirect (301 permanent redirect)."
                ));
                return;
            }

            boolean eventuallyReachesHttps = false;
            StringBuilder chainDescription = new StringBuilder();

            for (ScannerUtils.RedirectHop hop : chain) {
                chainDescription.append(hop.url()).append(" -> ").append(hop.statusCode()).append("\n");
                if (hop.url().startsWith("https://")) {
                    eventuallyReachesHttps = true;
                }
            }

            if (!eventuallyReachesHttps) {
                String lastHop = chain.isEmpty() ? targetUrl : chain.get(chain.size() - 1).targetUrl();
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.HIGH,
                        "HTTP to HTTPS redirect chain never reaches HTTPS",
                        "The redirect chain from " + targetUrl + " never reaches an HTTPS destination. "
                                + "This may indicate a multi-hop redirect issue where intermediate hops stay on HTTP.",
                        targetUrl,
                        "Redirect chain:\n" + chainDescription,
                        "Ensure at least one hop in the redirect chain points to an HTTPS URL. "
                                + "Ideally the first redirect should go directly to HTTPS."
                ));
            }

        } catch (IOException e) {
            log.debug("Could not test HTTP redirect: {}", e.getMessage());
        }
    }

    private void checkMixedContent(ScanContext context, List<Finding> findings) {
        String targetUrl = context.getTargetUrl();
        if (!targetUrl.startsWith("https://")) return;

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String body = response.getBody();
            if (body == null) return;

            int httpRefs = countOccurrences(body, "http://");
            if (httpRefs > 0) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "Mixed content detected (" + httpRefs + " HTTP references)",
                        "The HTTPS page contains " + httpRefs + " references to HTTP resources.",
                        targetUrl, "Found " + httpRefs + " http:// references in page source",
                        "Update all resource references to use HTTPS."
                ));
            }
        } catch (Exception e) {
            log.debug("Mixed content check failed: {}", e.getMessage());
        }
    }

    private void checkCookieSecurity(ScanContext context, List<Finding> findings) {
        String targetUrl = context.getTargetUrl();
        try {
            SimpleHttpResponse response = context.getRootResponse();
            String setCookie = response.getHeaderValue("set-cookie");
            if (setCookie == null) return;

            String lowerCookie = setCookie.toLowerCase();
            List<String> issues = new ArrayList<>();

            if (!lowerCookie.contains("secure")) {
                issues.add("missing Secure flag");
            }
            if (!lowerCookie.contains("httponly")) {
                issues.add("missing HttpOnly flag");
            }
            if (!lowerCookie.contains("samesite")) {
                issues.add("missing SameSite attribute");
            }

            if (!issues.isEmpty()) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "Insecure cookie configuration",
                        "Cookies are missing security attributes: " + String.join(", ", issues),
                        targetUrl, "Set-Cookie: " + setCookie.substring(0, Math.min(200, setCookie.length())),
                        "Add Secure, HttpOnly, and SameSite=Strict attributes to all cookies."
                ));
            }
        } catch (Exception e) {
            log.debug("Cookie security check failed: {}", e.getMessage());
        }
    }

    private int countOccurrences(String text, String sub) {
        int count = 0;
        int idx = 0;
        while ((idx = text.indexOf(sub, idx)) != -1) {
            count++;
            idx += sub.length();
        }
        return count;
    }
}
