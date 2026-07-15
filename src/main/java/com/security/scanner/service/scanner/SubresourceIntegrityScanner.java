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
public class SubresourceIntegrityScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(SubresourceIntegrityScanner.class);

    private static final Pattern SCRIPT_SRC_PATTERN = Pattern.compile(
            "<script[^>]+src=[\"']([^\"']+)[\"'][^>]*>", Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SRI_PATTERN = Pattern.compile(
            "integrity=[\"'][^\"']+[\"']", Pattern.CASE_INSENSITIVE
    );

    @Override
    public String getName() { return "Subresource Integrity"; }

    @Override
    public String getCategoryKey() { return Category.INTEGRITY; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String body = response.getBody();

            if (body == null) return findings;

            Matcher scriptMatcher = SCRIPT_SRC_PATTERN.matcher(body);
            List<String> externalScripts = new ArrayList<>();
            int scriptsWithSri = 0;

            while (scriptMatcher.find()) {
                String src = scriptMatcher.group(1);
                if (src.startsWith("http://") || src.startsWith("https://") || src.startsWith("//")) {
                    externalScripts.add(src);
                    String fullTag = scriptMatcher.group();
                    if (SRI_PATTERN.matcher(fullTag).find()) {
                        scriptsWithSri++;
                    }
                }
            }

            if (!externalScripts.isEmpty() && scriptsWithSri == 0) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "No Subresource Integrity (SRI) on external scripts",
                        externalScripts.size() + " external script(s) loaded without SRI attributes.",
                        targetUrl,
                        "Scripts: " + String.join("\n", externalScripts.subList(0, Math.min(5, externalScripts.size()))),
                        "Add integrity attributes to all external script tags. Use SRI Hash Generator to compute hashes."
                ));
            }

            Pattern linkPattern = Pattern.compile(
                    "<link[^>]+href=[\"']([^\"']+\\.css[^\"']*)[\"'][^>]*>", Pattern.CASE_INSENSITIVE);
            Matcher linkMatcher = linkPattern.matcher(body);
            List<String> externalCss = new ArrayList<>();
            int cssWithSri = 0;

            while (linkMatcher.find()) {
                String href = linkMatcher.group(1);
                if (href.startsWith("http://") || href.startsWith("https://") || href.startsWith("//")) {
                    externalCss.add(href);
                    String fullTag = linkMatcher.group();
                    if (SRI_PATTERN.matcher(fullTag).find()) {
                        cssWithSri++;
                    }
                }
            }

            if (!externalCss.isEmpty() && cssWithSri == 0) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.LOW,
                        "No SRI on external stylesheets",
                        externalCss.size() + " external stylesheet(s) loaded without SRI attributes.",
                        targetUrl,
                        "CSS: " + String.join("\n", externalCss.subList(0, Math.min(5, externalCss.size()))),
                        "Add integrity attributes to external stylesheet link tags."
                ));
            }
        } catch (Exception e) {
            log.debug("SRI test failed: {}", e.getMessage());
        }

        return findings;
    }
}
