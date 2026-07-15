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

@Component
public class ServerInfoLeakScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(ServerInfoLeakScanner.class);

    private static final String[] SERVER_HEADER_MARKERS = {
            "Apache/", "nginx/", "Microsoft-IIS/", "lighttpd",
            "Jetty/", "WebLogic", "Tomcat/", "WildFly",
            "Express", "Cowboy", "openresty"
    };

    @Override
    public String getName() { return "Server Information Leak"; }

    @Override
    public String getCategoryKey() { return Category.MISCONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        try {
            SimpleHttpResponse response = context.getRootResponse();

            String serverHeader = response.getHeaderValue("Server");
            if (serverHeader != null) {
                for (String marker : SERVER_HEADER_MARKERS) {
                    if (serverHeader.contains(marker)) {
                        findings.add(new Finding(
                                getName(), getCategoryKey(), Severity.LOW,
                                "Server version disclosed: " + marker,
                                "The Server header reveals software version information.",
                                context.getTargetUrl(),
                                "Server: " + serverHeader,
                                "Remove or obfuscate the Server header to avoid version fingerprinting."
                        ));
                        break;
                    }
                }
            }

            String poweredBy = response.getHeaderValue("X-Powered-By");
            if (poweredBy != null) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.LOW,
                        "Technology disclosed via X-Powered-By",
                        "The X-Powered-By header reveals the technology stack.",
                        context.getTargetUrl(),
                        "X-Powered-By: " + poweredBy,
                        "Remove the X-Powered-By header in server configuration."
                ));
            }

            String aspHeader = response.getHeaderValue("X-AspNet-Version");
            if (aspHeader != null) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.LOW,
                        "ASP.NET version disclosed",
                        "The X-AspNet-Version header reveals the ASP.NET version.",
                        context.getTargetUrl(),
                        "X-AspNet-Version: " + aspHeader,
                        "Remove the X-AspNet-Version header in web.config."
                ));
            }
        } catch (Exception e) {
            log.debug("Server info leak test failed: {}", e.getMessage());
        }

        return findings;
    }
}
