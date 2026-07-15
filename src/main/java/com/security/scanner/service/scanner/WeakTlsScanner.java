package com.security.scanner.service.scanner;

import com.security.scanner.model.Category;
import com.security.scanner.model.Finding;
import com.security.scanner.model.Severity;
import com.security.scanner.service.ScanContext;
import com.security.scanner.service.SimpleHttpResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.URI;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

@Component
public class WeakTlsScanner implements SecurityScanner {

    private static final Logger log = LoggerFactory.getLogger(WeakTlsScanner.class);

    private static final String[] WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3"};

    @Override
    public String getName() { return "Weak TLS"; }

    @Override
    public String getCategoryKey() { return Category.CRYPTOGRAPHIC; }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = context.getTargetUrl();

        if (!targetUrl.startsWith("https://")) {
            findings.add(new Finding(
                    getName(), getCategoryKey(), Severity.HIGH,
                    "Site does not use HTTPS",
                    "The target URL does not use HTTPS. All traffic is transmitted in plaintext.",
                    targetUrl,
                    "URL scheme: " + targetUrl.substring(0, Math.min(targetUrl.indexOf("://") + 3, targetUrl.length())),
                    "Implement HTTPS with a valid TLS certificate. Redirect all HTTP traffic to HTTPS."
            ));
            return findings;
        }

        String host = extractHost(targetUrl);
        if (host == null) return findings;

        for (String protocol : WEAK_PROTOCOLS) {
            if (isProtocolSupported(host, 443, protocol)) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.HIGH,
                        "Weak TLS protocol supported: " + protocol,
                        "The server accepts connections using the deprecated " + protocol + " protocol.",
                        targetUrl,
                        "Server supports " + protocol,
                        "Disable " + protocol + ". Use TLS 1.2 or TLS 1.3 only."
                ));
            }
        }

        try {
            SimpleHttpResponse response = context.getRootResponse();
            String hstsHeader = response.getHeaderValue("Strict-Transport-Security");
            if (hstsHeader == null) {
                findings.add(new Finding(
                        getName(), getCategoryKey(), Severity.MEDIUM,
                        "Missing HSTS header",
                        "The site does not set the Strict-Transport-Security header.",
                        targetUrl,
                        "No Strict-Transport-Security header found",
                        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header."
                ));
            }
        } catch (Exception e) {
            log.debug("HSTS check failed: {}", e.getMessage());
        }

        return findings;
    }

    private boolean isProtocolSupported(String host, int port, String protocol) {
        try {
            TrustManager[] trustAll = new TrustManager[]{
                    new X509TrustManager() {
                        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                        public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                        public void checkServerTrusted(X509Certificate[] certs, String authType) {}
                    }
            };

            javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new java.security.SecureRandom());
            SSLSocketFactory factory = sc.getSocketFactory();

            SSLSocket socket = (SSLSocket) factory.createSocket(host, port);
            socket.setEnabledProtocols(new String[]{protocol});

            try {
                socket.startHandshake();
                SSLSession session = socket.getSession();
                boolean supported = session != null && protocol.equals(session.getProtocol());
                socket.close();
                return supported;
            } catch (IOException e) {
                socket.close();
                return false;
            }
        } catch (Exception e) {
            return false;
        }
    }

    private String extractHost(String targetUrl) {
        try {
            URI uri = URI.create(targetUrl);
            return uri.getHost();
        } catch (Exception e) {
            return null;
        }
    }
}
