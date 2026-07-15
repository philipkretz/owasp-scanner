package com.security.scanner.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class ScanContext {

    private static final Logger log = LoggerFactory.getLogger(ScanContext.class);

    private final String targetUrl;
    private final String baseUrl;
    private final HttpClientService httpClient;

    private final Map<String, SimpleHttpResponse> responseCache = new ConcurrentHashMap<>();
    private final Set<String> technologyStack = new LinkedHashSet<>();
    private final List<String> discoveredEndpoints = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, String> sessionCookies = new LinkedHashMap<>();
    private SimpleHttpResponse rootResponse;

    public ScanContext(String targetUrl, HttpClientService httpClient) {
        this.targetUrl = targetUrl;
        this.baseUrl = ScannerUtils.normalizeBaseUrl(targetUrl);
        this.httpClient = httpClient;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public HttpClientService getHttpClient() {
        return httpClient;
    }

    public SimpleHttpResponse getRootResponse() {
        return rootResponse;
    }

    public void setRootResponse(SimpleHttpResponse response) {
        this.rootResponse = response;
    }

    public Set<String> getTechnologyStack() {
        return Collections.unmodifiableSet(technologyStack);
    }

    public void addTechnology(String technology) {
        technologyStack.add(technology);
    }

    public void addTechnologies(Set<String> technologies) {
        technologyStack.addAll(technologies);
    }

    public List<String> getDiscoveredEndpoints() {
        return Collections.unmodifiableList(discoveredEndpoints);
    }

    public void addDiscoveredEndpoint(String endpoint) {
        if (!discoveredEndpoints.contains(endpoint)) {
            discoveredEndpoints.add(endpoint);
        }
    }

    public void addDiscoveredEndpoints(List<String> endpoints) {
        for (String endpoint : endpoints) {
            addDiscoveredEndpoint(endpoint);
        }
    }

    public Map<String, String> getSessionCookies() {
        return Collections.unmodifiableMap(sessionCookies);
    }

    public void setSessionCookie(String name, String value) {
        sessionCookies.put(name, value);
    }

    public void setSessionCookies(Map<String, String> cookies) {
        sessionCookies.putAll(cookies);
    }

    public String getCookieHeader() {
        if (sessionCookies.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : sessionCookies.entrySet()) {
            if (!sb.isEmpty()) {
                sb.append("; ");
            }
            sb.append(entry.getKey()).append("=").append(entry.getValue());
        }
        return sb.toString();
    }

    public SimpleHttpResponse get(String url) throws IOException {
        return responseCache.computeIfAbsent(url, key -> {
            try {
                return httpClient.get(key);
            } catch (IOException e) {
                log.error("Failed to fetch URL: {}", key, e);
                throw new RuntimeException(e);
            }
        });
    }

    public SimpleHttpResponse getWithoutRedirect(String url) throws IOException {
        String cacheKey = "noredirect:" + url;
        return responseCache.computeIfAbsent(cacheKey, key -> {
            try {
                return httpClient.getWithoutRedirect(url);
            } catch (IOException e) {
                log.error("Failed to fetch URL: {}", url, e);
                throw new RuntimeException(e);
            }
        });
    }

    public String getResponseBody(String url) {
        try {
            SimpleHttpResponse response = get(url);
            return response.getBody();
        } catch (Exception e) {
            log.error("Failed to get response body for: {}", url, e);
            return "";
        }
    }

    public SimpleHttpResponse getCachedResponse(String url) {
        return responseCache.get(url);
    }

    public SimpleHttpResponse getCachedResponseNoRedirect(String url) {
        return responseCache.get("noredirect:" + url);
    }

    public void clearResponseCache() {
        responseCache.clear();
    }

    public String buildUrl(String path) {
        return baseUrl + (path.startsWith("/") ? path : "/" + path);
    }

    public String buildUrlWithParam(String paramName, String paramValue) {
        String encodedValue = URLEncoder.encode(paramValue, StandardCharsets.UTF_8);
        return baseUrl + "?" + paramName + "=" + encodedValue;
    }

    public boolean hasTechnology(String technology) {
        for (String tech : technologyStack) {
            if (tech.toLowerCase().contains(technology.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
}
