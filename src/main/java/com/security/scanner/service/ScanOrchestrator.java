package com.security.scanner.service;

import com.security.scanner.dto.ScanOption;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.model.ScanReport;
import com.security.scanner.service.scanner.SecurityScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Service
public class ScanOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ScanOrchestrator.class);

    private static final Pattern TECH_PATTERN = Pattern.compile(
            "(?:WordPress|Drupal|Joomla|jQuery|Angular|React|Vue\\.js|Bootstrap|"
            + "PHP/|Python/|Ruby/|Express|Laravel|Django/|Spring/|Next\\.js|Nuxt|"
            + "Gatsby|Svelte|Ember|Backbone|Meteor|Flask|FastAPI|Rails)");

    private final Map<String, ScanReport> reports = new ConcurrentHashMap<>();
    private final Map<String, List<SecurityScanner>> scannerRegistry;
    private final ApplicationContext applicationContext;
    private final HttpClientService httpClient;

    public ScanOrchestrator(List<SecurityScanner> scanners, ApplicationContext applicationContext,
                            HttpClientService httpClient) {
        this.applicationContext = applicationContext;
        this.httpClient = httpClient;
        this.scannerRegistry = scanners.stream()
                .collect(Collectors.groupingByConcurrent(
                        SecurityScanner::getCategoryKey,
                        ConcurrentHashMap::new,
                        Collectors.toList()));
        log.info("Registered {} scanners across {} categories",
                scanners.size(), scannerRegistry.size());
    }

    public ScanReport startScan(String targetUrl, ScanOption options) {
        ScanReport report = new ScanReport(targetUrl);
        reports.put(report.getScanId(), report);
        applicationContext.getBean(ScanOrchestrator.class).executeScanAsync(report, options);
        return report;
    }

    public ScanReport getReport(String scanId) {
        return reports.get(scanId);
    }

    public List<ScanReport> getAllReports() {
        return new ArrayList<>(reports.values());
    }

    @Async
    public void executeScanAsync(ScanReport report, ScanOption options) {
        report.markRunning();
        log.info("Starting scan for {} (ID: {})", report.getTargetUrl(), report.getScanId());

        try {
            httpClient.clearSessionCookies();
            ScanContext context = new ScanContext(report.getTargetUrl(), httpClient);
            initializeContext(context, options);

            List<SecurityScanner> scanners = selectScanners(options);

            for (SecurityScanner scanner : scanners) {
                log.info("Running scanner: {} (category: {})", scanner.getName(), scanner.getCategoryKey());
                try {
                    List<Finding> findings = scanner.scan(context);
                    findings.forEach(report::addFinding);
                    findings.forEach(f -> log.info("  Finding: [{}] {} - {}", f.getSeverity(), f.getTitle(), f.getUrl()));
                    log.info("Scanner {} found {} findings", scanner.getName(), findings.size());
                } catch (Exception e) {
                    log.error("Scanner {} failed: {}", scanner.getName(), e.getMessage());
                    report.addFinding(new Finding(
                            scanner.getName(), scanner.getCategoryKey(),
                            Severity.INFO,
                            "Scanner error: " + scanner.getName(),
                            "The scanner encountered an error: " + e.getMessage(),
                            report.getTargetUrl(), e.getMessage(),
                            "Check scanner configuration and target availability."
                    ));
                }
            }

            report.markCompleted();
            log.info("Scan completed for {} - {} findings across {} scanners",
                    report.getTargetUrl(), report.getSummary().getTotalFindings(), scanners.size());
            log.info("Findings by severity: Critical={}, High={}, Medium={}, Low={}, Info={}",
                    report.getSummary().getCriticalCount(), report.getSummary().getHighCount(),
                    report.getSummary().getMediumCount(), report.getSummary().getLowCount(),
                    report.getSummary().getInfoCount());
            report.getFindings().forEach(f ->
                    log.info("  [{}] {} | scanner={} | cat={}", 
                            f.getSeverity(), f.getTitle(), f.getScannerName(), f.getOwaspCategory()));
        } catch (Exception e) {
            log.error("Scan failed for {}: {}", report.getTargetUrl(), e.getMessage());
            report.markFailed();
        }
    }

    private void initializeContext(ScanContext context, ScanOption options) {
        log.info("Pre-scan: initializing context for {}", context.getTargetUrl());

        try {
            SimpleHttpResponse rootResponse = context.get(context.getTargetUrl());
            context.setRootResponse(rootResponse);
            log.info("Pre-scan: root response status {}", rootResponse.getStatusCode());
        } catch (Exception e) {
            log.warn("Pre-scan: failed to fetch root URL: {}", e.getMessage());
            try {
                SimpleHttpResponse rootResponse = context.getWithoutRedirect(context.getTargetUrl());
                context.setRootResponse(rootResponse);
            } catch (Exception ex) {
                log.error("Pre-scan: failed to fetch root URL even without redirect: {}", ex.getMessage());
            }
        }

        detectTechnologies(context);
        discoverEndpoints(context);
        handleAuthentication(context, options);

        log.info("Pre-scan: detected {} technologies, {} endpoints, {} session cookies",
                context.getTechnologyStack().size(),
                context.getDiscoveredEndpoints().size(),
                context.getSessionCookies().size());
    }

    private void detectTechnologies(ScanContext context) {
        SimpleHttpResponse rootResponse = context.getRootResponse();
        if (rootResponse == null) {
            return;
        }

        String body = rootResponse.getBody();
        String allHeaders = rootResponse.getAllHeadersAsString();
        String scanTarget = body + "\n" + allHeaders;

        Matcher matcher = TECH_PATTERN.matcher(scanTarget);
        while (matcher.find()) {
            context.addTechnology(matcher.group());
        }

        String serverHeader = rootResponse.getHeaderValue("server");
        if (serverHeader != null) {
            context.addTechnology("Server:" + serverHeader);
        }

        String poweredBy = rootResponse.getHeaderValue("x-powered-by");
        if (poweredBy != null) {
            context.addTechnology("X-Powered-By:" + poweredBy);
        }
    }

    private void discoverEndpoints(ScanContext context) {
        String body = context.getRootResponse() != null ? context.getRootResponse().getBody() : "";
        if (body.isEmpty()) {
            return;
        }

        Pattern linkPattern = Pattern.compile("(?:href|src|action)=[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE);
        Matcher matcher = linkPattern.matcher(body);

        while (matcher.find()) {
            String href = matcher.group(1);
            if (href.startsWith("http://") || href.startsWith("https://")) {
                if (href.startsWith(context.getBaseUrl()) || href.startsWith(context.getTargetUrl())) {
                    context.addDiscoveredEndpoint(href);
                }
            } else if (href.startsWith("/")) {
                context.addDiscoveredEndpoint(context.buildUrl(href));
            }
        }
    }

    private void handleAuthentication(ScanContext context, ScanOption options) {
        if (!options.hasAuthentication()) {
            log.debug("Pre-scan: no authentication configured");
            return;
        }

        log.info("Pre-scan: attempting login at {}", options.getLoginUrl());
        try {
            String loginUrl = options.getLoginUrl();
            String encodedUser = java.net.URLEncoder.encode(options.getUsername(), java.nio.charset.StandardCharsets.UTF_8);
            String encodedPass = java.net.URLEncoder.encode(options.getPassword(), java.nio.charset.StandardCharsets.UTF_8);

            String body = options.getUsernameField() + "=" + encodedUser
                    + "&" + options.getPasswordField() + "=" + encodedPass;

            org.apache.hc.client5.http.classic.methods.HttpPost post =
                    new org.apache.hc.client5.http.classic.methods.HttpPost(loginUrl);
            post.setHeader("Content-Type", "application/x-www-form-urlencoded");
            post.setHeader("User-Agent", "OWASP-Scanner/1.0");
            post.setHeader("Accept", "text/html,application/xhtml+xml,*/*");
            post.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(body,
                    org.apache.hc.core5.http.ContentType.APPLICATION_FORM_URLENCODED));

            org.apache.hc.client5.http.classic.HttpClient client =
                    org.apache.hc.client5.http.impl.classic.HttpClients.custom().disableRedirectHandling().build();

            client.execute(post, response -> {
                org.apache.hc.core5.http.Header[] setCookieHeaders = response.getHeaders("Set-Cookie");
                for (org.apache.hc.core5.http.Header header : setCookieHeaders) {
                    String value = header.getValue();
                    int semiIndex = value.indexOf(';');
                    String cookiePair = semiIndex > 0 ? value.substring(0, semiIndex) : value;
                    int eqIndex = cookiePair.indexOf('=');
                    if (eqIndex > 0) {
                        String name = cookiePair.substring(0, eqIndex).trim();
                        String val = cookiePair.substring(eqIndex + 1).trim();
                        context.setSessionCookie(name, val);
                    }
                }

                int status = response.getCode();
                log.info("Pre-scan: login response status {}, cookies: {}",
                        status, context.getSessionCookies().size());

                if (status >= 300 && status < 400) {
                    org.apache.hc.core5.http.Header locationHeader = response.getFirstHeader("Location");
                    if (locationHeader != null) {
                        log.info("Pre-scan: login redirect to {}", locationHeader.getValue());
                    }
                }

                org.apache.hc.core5.http.HttpEntity entity = response.getEntity();
                org.apache.hc.core5.http.io.entity.EntityUtils.consume(entity);
                return null;
            });

            if (!context.getSessionCookies().isEmpty()) {
                log.info("Pre-scan: authentication successful, obtained {} cookies",
                        context.getSessionCookies().size());
                context.getHttpClient().setSessionCookies(context.getSessionCookies());
                context.clearResponseCache();
                try {
                    SimpleHttpResponse newRoot = context.get(context.getTargetUrl());
                    context.setRootResponse(newRoot);
                } catch (Exception e) {
                    log.warn("Pre-scan: failed to re-fetch root after login: {}", e.getMessage());
                }
            } else {
                log.warn("Pre-scan: login completed but no cookies obtained");
            }
        } catch (Exception e) {
            log.error("Pre-scan: authentication failed: {}", e.getMessage());
        }
    }

    private List<SecurityScanner> selectScanners(ScanOption options) {
        List<SecurityScanner> selected = new ArrayList<>();
        for (String category : options.getEnabledCategories()) {
            List<SecurityScanner> catScanners = scannerRegistry.getOrDefault(category, List.of());
            log.info("Category '{}' -> {} scanners", category, catScanners.size());
            selected.addAll(catScanners);
        }
        log.info("Selected {} scanners total for categories: {}", 
                 selected.size(), options.getEnabledCategories());
        return selected;
    }
}
