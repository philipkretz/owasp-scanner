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
public class DefaultLoginPageScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(DefaultLoginPageScanner.class);

    private static final String[] LOGIN_PATHS = {
            "/login", "/admin/login", "/wp-login.php",
            "/wp-admin", "/administrator",
            "/phpmyadmin", "/phpMyAdmin", "/pma",
            "/manager/html", "/console/login",
            "/joomla/administrator", "/user/login",
            "/signin", "/auth/login", "/admin/signin",
            "/solr/admin", "/kibana", "/grafana/login"
    };

    private static final String[] DEFAULT_LOGIN_MARKERS = {
            "wp-login", "joomla", "drupal", "django administration",
            "phpmyadmin", "tomcat", "weblogic", "jboss",
            "solr", "kibana", "grafana", "nagios",
            "cpanel", "webmin", "plesk",
            "default password", "admin/admin", "admin/password",
            "welcome to", "sign in to your account"
    };

    private final HttpClientService httpClient;

    public DefaultLoginPageScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Default Login Pages"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(context.getTargetUrl());

        for (String path : LOGIN_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(testUrl);

                if (response.getStatusCode() == 200 && containsDefaultLogin(response.getBody())) {
                    findings.add(new Finding(
                            getName(), getCategoryKey(), Severity.MEDIUM,
                            "Default login page accessible: " + path,
                            "A default or administrative login page is publicly accessible.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 200),
                            "Restrict access to admin panels. Change default credentials. Use IP whitelisting."
                    ));
                }
            } catch (IOException e) {
                log.debug("Default login test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private boolean containsDefaultLogin(String body) {
        if (body == null || body.isEmpty()) return false;
        String lower = body.toLowerCase();
        for (String marker : DEFAULT_LOGIN_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
