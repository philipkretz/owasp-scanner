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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class InsecureScriptIncludeScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(InsecureScriptIncludeScanner.class);

    private static final Pattern SCRIPT_SRC_PATTERN = Pattern.compile(
            "<script[^>]+src=[\"']([^\"']+)[\"'][^>]*>", Pattern.CASE_INSENSITIVE
    );

    @Override
    public String getName() { return "Insecure Script Include"; }

    @Override
    public String getCategoryKey() { return Category.INTEGRITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        if (!targetUrl.startsWith("https://")) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.HIGH,
                    "Site does not use HTTPS",
                    "Scripts are loaded over an insecure connection.",
                    targetUrl,
                    "URL scheme: " + targetUrl.substring(0, Math.min(targetUrl.indexOf("://") + 3, targetUrl.length())),
                    "Migrate to HTTPS to prevent man-in-the-middle attacks on script content."
            ));
            return findings;
        }

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String body = response.getBody();

            if (body == null) return findings;

            Matcher matcher = SCRIPT_SRC_PATTERN.matcher(body);
            List<String> httpScripts = new ArrayList<>();

            while (matcher.find()) {
                String src = matcher.group(1);
                if (src.startsWith("http://")) {
                    httpScripts.add(src);
                }
            }

            if (!httpScripts.isEmpty()) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.HIGH,
                        "Scripts loaded over HTTP on HTTPS page",
                        httpScripts.size() + " script(s) are loaded over insecure HTTP.",
                        targetUrl,
                        "Insecure scripts:\n" + String.join("\n", httpScripts),
                        "Update all script src attributes to use HTTPS or protocol-relative URLs."
                ));
            }

            Pattern linkPattern = Pattern.compile(
                    "<link[^>]+href=[\"']([^\"']+\\.css[^\"']*)[\"'][^>]*>", Pattern.CASE_INSENSITIVE);
            Matcher cssMatcher = linkPattern.matcher(body);
            List<String> httpCss = new ArrayList<>();

            while (cssMatcher.find()) {
                String href = cssMatcher.group(1);
                if (href.startsWith("http://")) {
                    httpCss.add(href);
                }
            }

            if (!httpCss.isEmpty()) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "Stylesheets loaded over HTTP on HTTPS page",
                        httpCss.size() + " stylesheet(s) are loaded over insecure HTTP.",
                        targetUrl,
                        "Insecure stylesheets:\n" + String.join("\n", httpCss),
                        "Update all link href attributes to use HTTPS."
                ));
            }
        } catch (Exception e) {
            log.debug("Insecure script include test failed: {}", e.getMessage());
        }

        return findings;
    }
}
