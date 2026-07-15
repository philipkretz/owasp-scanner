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
public class CorsMisconfigurationScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(CorsMisconfigurationScanner.class);

    private static final String[] ORIGINS_TO_TEST = {
            "https://evil.com",
            "https://attacker.com",
            "null",
            "https://subdomain.target.com"
    };

    private final HttpClientService httpClient;

    public CorsMisconfigurationScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "CORS Misconfiguration"; }

    @Override
    public String getCategoryKey() { return Category.ACCESS_CONTROL; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        for (String origin : ORIGINS_TO_TEST) {
            try {
                org.apache.hc.client5.http.classic.methods.HttpGet request =
                        new org.apache.hc.client5.http.classic.methods.HttpGet(targetUrl);
                request.setHeader("Origin", origin);
                request.setHeader("User-Agent", "OWASP-Scanner/1.0");

                SimpleHttpResponse response = context.getHttpClient().execute(request);

                String acao = response.getHeaderValue("Access-Control-Allow-Origin");
                String acac = response.getHeaderValue("Access-Control-Allow-Credentials");

                if (acao != null) {
                    if (acao.equals("*")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.MEDIUM,
                                "CORS wildcard Access-Control-Allow-Origin",
                                "The server reflects any Origin in Access-Control-Allow-Origin with a wildcard (*).",
                                targetUrl,
                                "Access-Control-Allow-Origin: " + acao,
                                "Restrict CORS to specific trusted origins. Never use * with credentials."
                        ));
                        break;
                    }

                    if (acao.equals(origin) && !origin.equals("null")) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.HIGH,
                                "CORS origin reflection vulnerability",
                                "The server reflects the arbitrary Origin header value in Access-Control-Allow-Origin.",
                                targetUrl,
                                "Origin: " + origin + " -> Access-Control-Allow-Origin: " + acao,
                                "Whitelist allowed origins explicitly. Never reflect unvalidated origins."
                        ));
                        break;
                    }

                    if (acao.equals(origin) && origin.equals("null") && "true".equalsIgnoreCase(acac)) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.CRITICAL,
                                "CORS null origin accepted with credentials",
                                "The server accepts 'null' origin with credentials, allowing file:// based attacks.",
                                targetUrl,
                                "Origin: null -> ACAO: " + acao + ", ACAC: " + acac,
                                "Never allow 'null' origin. Reject requests with Origin: null header."
                        ));
                        break;
                    }
                }
            } catch (IOException e) {
                log.debug("CORS test failed: {}", e.getMessage());
            }
        }

        return findings;
    }
}
