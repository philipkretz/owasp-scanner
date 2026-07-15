package com.security.scanner.service;

import org.apache.hc.core5.http.Header;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class SimpleHttpResponse {

    private final int statusCode;
    private final Map<String, String> headerMap;
    private final Map<String, List<String>> allHeaders;
    private final String body;

    public SimpleHttpResponse(int statusCode, Header[] headerArray, String body) {
        this.statusCode = statusCode;
        this.headerMap = new LinkedHashMap<>();
        this.allHeaders = new LinkedHashMap<>();
        for (Header header : headerArray) {
            String name = header.getName().toLowerCase();
            headerMap.put(name, header.getValue());
            allHeaders.computeIfAbsent(name, k -> new ArrayList<>()).add(header.getValue());
        }
        this.body = body;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public String getBody() {
        return body;
    }

    public String getHeaderValue(String name) {
        return headerMap.get(name.toLowerCase());
    }

    public boolean hasHeader(String name) {
        return headerMap.containsKey(name.toLowerCase());
    }

    public List<String> getSetCookieHeaders() {
        return allHeaders.getOrDefault("set-cookie", List.of());
    }

    public String getAllHeadersAsString() {
        return allHeaders.entrySet().stream()
                .flatMap(e -> e.getValue().stream().map(v -> e.getKey() + ": " + v))
                .collect(Collectors.joining("\n"));
    }
}
