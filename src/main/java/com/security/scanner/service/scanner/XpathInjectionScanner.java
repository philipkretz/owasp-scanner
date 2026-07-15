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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Component
public class XpathInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(XpathInjectionScanner.class);

    private static final String[] PAYLOADS = {
            "' or '1'='1",
            "' or '1'='1' --",
            "' or ''='",
            "x' or '1'='1",
            "') or ('1'='1",
            "' or 1=1 --",
            "admin' or '1'='1",
            "' or .='' --",
            "'] | //*[",
            "' or /*"
    };

    private static final String[] XPath_ERROR_PATTERNS = {
            "xpath",
            "XPathError",
            "xmlXPath",
            "SAXParseException",
            "XPathSyntaxException",
            "javax.xml.xpath",
            "org.xml.sax",
            "DOMException",
            "XPath evaluation",
            "expression syntax"
    };

    private final HttpClientService httpClient;

    public XpathInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "XPath Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        String[] injectableParams = {"user", "username", "id", "search", "query", "xml"};

        for (String param : injectableParams) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && containsXPathError(response.getBody())) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "XPath injection vulnerability via parameter: " + param,
                                "The application appears vulnerable to XPath injection through XML query manipulation.",
                                testUrl,
                                com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 300),
                                "Use parameterized XPath queries. Validate input against a strict whitelist."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("XPath injection test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsXPathError(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String pattern : XPath_ERROR_PATTERNS) {
            if (lower.contains(pattern.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
