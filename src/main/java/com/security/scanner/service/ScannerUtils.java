package com.security.scanner.service;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;

public final class ScannerUtils {

    private static final int MAX_REDIRECT_HOPS = 10;

    private ScannerUtils() {
    }

    public record RedirectHop(String url, int statusCode, String targetUrl) {}

    public static String truncate(String text, int maxLength) {
        if (text == null) return "";
        return text.length() <= maxLength ? text : text.substring(0, maxLength) + "...";
    }

    public static String normalizeBaseUrl(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    public static boolean containsMarker(String body, String[] markers) {
        if (body == null || body.isEmpty()) return false;
        for (String marker : markers) {
            if (body.contains(marker)) return true;
        }
        return false;
    }

    public static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    public static String resolveUrl(String base, String location) {
        if (location.startsWith("http://") || location.startsWith("https://")) {
            return location;
        }
        try {
            return URI.create(base).resolve(location).toString();
        } catch (Exception e) {
            return location;
        }
    }

    public static List<RedirectHop> followRedirectChain(HttpClientService httpClient, String startUrl) throws IOException {
        List<RedirectHop> chain = new ArrayList<>();
        String currentUrl = startUrl;

        for (int hop = 0; hop < MAX_REDIRECT_HOPS; hop++) {
            SimpleHttpResponse response = httpClient.getWithoutRedirect(currentUrl);
            int code = response.getStatusCode();

            if (!isRedirect(code)) {
                break;
            }

            String location = response.getHeaderValue("location");
            if (location == null || location.isBlank()) {
                break;
            }

            String nextUrl = resolveUrl(currentUrl, location);
            chain.add(new RedirectHop(currentUrl, code, nextUrl));
            currentUrl = nextUrl;
        }

        return chain;
    }

    public static SimpleHttpResponse followRedirectToFinal(HttpClientService httpClient, String startUrl) throws IOException {
        List<RedirectHop> chain = followRedirectChain(httpClient, startUrl);
        if (chain.isEmpty()) {
            return httpClient.getWithoutRedirect(startUrl);
        }
        String finalUrl = chain.get(chain.size() - 1).targetUrl();
        return httpClient.get(finalUrl);
    }
}
