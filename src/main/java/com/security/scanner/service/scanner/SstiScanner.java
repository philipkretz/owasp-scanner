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
public class SstiScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SstiScanner.class);

    private static final String[] PAYLOADS = {
            "{{7*7}}",
            "${7*7}",
            "<%= 7*7 %>",
            "#{7*7}",
            "{{config}}",
            "{{self.__class__.__mro__}}",
            "${T(java.lang.Runtime).getRuntime().exec('id')}",
            "{{request.application.__self__._get_data_for_xml.__func__.__globals__['os'].popen('id').read()}}",
            "<%= system('id') %>",
            "{{''.__class__.__mro__[2].__subclasses__()}}"
    };

    private static final String[] SSTI_RESPONSE_MARKERS = {
            "{{config}}",
            "<Config",
            "os.popen",
            "subprocess",
            "subprocess.",
            "Popen"
    };

    private final HttpClientService httpClient;

    public SstiScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Server-Side Template Injection"; }

    @Override
    public String getCategoryKey() { return Category.INJECTION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        String[] injectableParams = {"name", "page", "template", "view", "content", "text", "message"};

        for (String param : injectableParams) {
            for (String payload : PAYLOADS) {
                try {
                    String testUrl = targetUrl + (targetUrl.contains("?") ? "&" : "?")
                            + param + "=" + URLEncoder.encode(payload, StandardCharsets.UTF_8);
                    SimpleHttpResponse response = (SimpleHttpResponse) context.getHttpClient().get(testUrl);

                    if (response.getStatusCode() == 200 && response.getBody() != null) {
                        String body = response.getBody();
                        if (payload.contains("7*7") && body.contains("49")
                                && !body.contains(payload) && !bodyMatchesBaseline(testUrl, param, body)) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.CRITICAL,
                                    "SSTI vulnerability via parameter: " + param,
                                    "The application evaluates template expressions in user input.",
                                    testUrl,
                                    "Expression " + payload + " returned 49 (7*7=49)",
                                    "Never render user input as template code. Use sandboxed template engines."
                            ));
                            break;
                        } else if (containsSstiMarker(body)) {
                            findings.add(new Finding(
                                    getName(), getCategoryKey(), Severity.CRITICAL,
                                    "SSTI vulnerability via parameter: " + param,
                                    "The application processes template expressions from user input.",
                                    testUrl,
                                    com.security.scanner.service.ScannerUtils.truncate(body, 300),
                                    "Use auto-escaping template engines. Never pass user input to render()."
                            ));
                            break;
                        }
                    }
                } catch (IOException e) {
                    log.debug("SSTI test failed: {}", e.getMessage());
                }
            }
        }

        return findings;
    }

    private boolean containsSstiMarker(String body) {
        if (body == null || body.isEmpty()) return false;
        for (String marker : SSTI_RESPONSE_MARKERS) {
            if (body.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private boolean bodyMatchesBaseline(String testUrl, String param, String testBody) {
        try {
            String baselineUrl = testUrl.replaceFirst(
                param + "=[^&]+",
                param + "=BASELINE_CHECK"
            );
            if (baselineUrl.equals(testUrl)) return false;
            SimpleHttpResponse baselineResponse = (SimpleHttpResponse) httpClient.get(baselineUrl);
            return baselineResponse.getStatusCode() == 200
                && baselineResponse.getBody() != null
                && baselineResponse.getBody().equals(testBody);
        } catch (IOException e) {
            return false;
        }
    }
}
