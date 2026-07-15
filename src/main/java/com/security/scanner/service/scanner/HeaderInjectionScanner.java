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

@Component
public class HeaderInjectionScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(HeaderInjectionScanner.class);

    private static final String[] CRLF_PAYLOADS = {
            "test%0d%0aInjected-Header:%20true",
            "test%0D%0AX-Injected:%20true",
            "test%0d%0a%0d%0a<script>alert(1)</script>",
            "test\r\nX-Injected: true",
            "test%0d%0aSet-Cookie:%20injected=true"
    };

    private static final String[] INJECTION_HEADERS = {
            "X-Forwarded-For",
            "Referer",
            "User-Agent",
            "Accept-Language",
            "X-Api-Version"
    };

    private final HttpClientService httpClient;

    public HeaderInjectionScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Header Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        for (String header : INJECTION_HEADERS) {
            for (String payload : CRLF_PAYLOADS) {
                try {
                    org.apache.hc.client5.http.classic.methods.HttpGet request =
                            new org.apache.hc.client5.http.classic.methods.HttpGet(targetUrl);
                    request.setHeader(header, payload);
                    request.setHeader("User-Agent", "OWASP-Scanner/1.0");

                    SimpleHttpResponse response = context.getHttpClient().execute(request);

                    if (response.getHeaderValue("X-Injected") != null
                            || response.getHeaderValue("Injected-Header") != null) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Header injection via " + header,
                                "CRLF injection in HTTP header allows injection of arbitrary headers.",
                                targetUrl,
                                "Injected header reflected in response",
                                "Sanitize all user input that is used in HTTP headers. Filter \\r\\n characters."
                        ));
                        break;
                    }

                    String body = response.getBody();
                    if (body != null && (body.contains("<script>alert(1)</script>") || body.contains("Set-Cookie: injected"))) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "Response splitting via " + header,
                                "CRLF injection caused response splitting or content injection.",
                                targetUrl,
                                com.security.scanner.service.ScannerUtils.truncate(body, 200),
                                "Filter CRLF characters from all header inputs."
                        ));
                        break;
                    }
                } catch (IOException e) {
                    log.debug("Header injection test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }
}
