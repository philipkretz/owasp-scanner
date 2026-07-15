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
public class ExposedBackupFileScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ExposedBackupFileScanner.class);

    private static final String[] BACKUP_PATHS = {
            "/backup.zip", "/backup.tar.gz", "/backup.sql", "/backup.sql.gz",
            "/db.sql", "/database.sql", "/dump.sql", "/dump.sql.gz",
            "/data.sql", "/data.sql.gz", "/export.sql",
            "/config.bak", "/config.old", "/config.php.bak",
            "/wp-config.php.bak", "/wp-config.php.old", "/wp-config.php~",
            "/.env.bak", "/.env.old", "/.env.local", "/.env.production",
            "/site.tar.gz", "/www.tar.gz", "/public.tar.gz",
            "/source.zip", "/src.zip", "/code.zip",
            "/web.config.bak", "/.htaccess.bak",
            "/composer.json", "/composer.lock", "/package.json",
            "/package-lock.json", "/yarn.lock",
            "/Gemfile", "/Gemfile.lock",
            "/requirements.txt", "/Pipfile", "/Pipfile.lock"
    };

    private final HttpClientService httpClient;

    public ExposedBackupFileScanner(HttpClientService httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() { return "Exposed Backup Files"; }

    @Override
    public String getCategoryKey() { return Category.VULNERABLE_COMPONENTS; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String baseUrl = com.security.scanner.service.ScannerUtils.normalizeBaseUrl(context.getTargetUrl());

        for (String path : BACKUP_PATHS) {
            try {
                String testUrl = baseUrl + path;
                SimpleHttpResponse response = (SimpleHttpResponse) context.get(testUrl);

                if (response.getStatusCode() == 200 && response.getBody() != null
                        && response.getBody().length() > 10) {
                    Severity severity = getSeverityForPath(path);
                    findings.add(new Finding(
                            getName(), getCategoryKey(), severity,
                            "Backup/config file exposed: " + path,
                            "A potentially sensitive backup or configuration file is publicly accessible.",
                            testUrl,
                            com.security.scanner.service.ScannerUtils.truncate(response.getBody(), 200),
                            "Remove backup files from the web root. Restrict access via server configuration."
                    ));
                }
            } catch (IOException e) {
                log.debug("Backup file test failed for {}: {}", path, e.getMessage());
            }
        }

        return findings;
    }

    private Severity getSeverityForPath(String path) {
        if (path.contains(".sql") || path.contains(".env") || path.contains("wp-config")) {
            return Severity.CRITICAL;
        }
        if (path.contains(".zip") || path.contains(".tar") || path.contains("dump")) {
            return Severity.HIGH;
        }
        if (path.contains("composer") || path.contains("package.json") || path.contains("requirements")) {
            return Severity.LOW;
        }
        return Severity.MEDIUM;
    }
}
