package com.security.scanner.service;

import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class HttpClientService {

    private static final Logger log = LoggerFactory.getLogger(HttpClientService.class);

    private final HttpClient redirectClient;
    private final HttpClient noRedirectClient;
    private final ThreadLocal<Map<String, String>> sessionCookies =
            ThreadLocal.withInitial(ConcurrentHashMap::new);

    public HttpClientService(@Qualifier("redirectClient") HttpClient redirectClient,
                             @Qualifier("noRedirectClient") HttpClient noRedirectClient) {
        this.redirectClient = redirectClient;
        this.noRedirectClient = noRedirectClient;
    }

    public void setSessionCookies(Map<String, String> cookies) {
        sessionCookies.get().putAll(cookies);
    }

    public Map<String, String> getSessionCookies() {
        return sessionCookies.get();
    }

    public void clearSessionCookies() {
        sessionCookies.get().clear();
    }

    public SimpleHttpResponse get(String url) throws IOException {
        return execute(redirectClient, url);
    }

    public SimpleHttpResponse getWithoutRedirect(String url) throws IOException {
        return execute(noRedirectClient, url);
    }

    public String getResponseBody(String url) {
        try {
            return get(url).getBody();
        } catch (IOException e) {
            log.error("Failed to fetch URL: {}", url, e);
            return "";
        }
    }

    private SimpleHttpResponse execute(HttpClient client, String url) throws IOException {
        HttpGet request = new HttpGet(url);
        request.setHeader("User-Agent", "OWASP-Scanner/1.0");
        request.setHeader("Accept", "text/html,application/xhtml+xml,*/*");

        String cookieHeader = buildCookieHeader();
        if (cookieHeader != null) {
            request.setHeader("Cookie", cookieHeader);
        }

        return client.execute(request, response -> {
            HttpEntity entity = response.getEntity();
            String body = entity != null ? EntityUtils.toString(entity, StandardCharsets.UTF_8) : "";
            EntityUtils.consume(entity);
            return new SimpleHttpResponse(
                    response.getCode(),
                    response.getHeaders(),
                    body
            );
        });
    }

    public SimpleHttpResponse execute(ClassicHttpRequest request) throws IOException {
        String cookieHeader = buildCookieHeader();
        if (cookieHeader != null) {
            request.setHeader("Cookie", cookieHeader);
        }

        return redirectClient.execute(request, response -> {
            HttpEntity entity = response.getEntity();
            String body = entity != null ? EntityUtils.toString(entity, StandardCharsets.UTF_8) : "";
            EntityUtils.consume(entity);
            return new SimpleHttpResponse(
                    response.getCode(),
                    response.getHeaders(),
                    body
            );
        });
    }

    private String buildCookieHeader() {
        Map<String, String> cookies = sessionCookies.get();
        if (cookies.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : cookies.entrySet()) {
            if (!sb.isEmpty()) {
                sb.append("; ");
            }
            sb.append(entry.getKey()).append("=").append(entry.getValue());
        }
        return sb.toString();
    }
}
