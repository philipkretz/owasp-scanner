package com.security.scanner.config;

import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.util.Timeout;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ScannerConfig {

    @Bean
    public RequestConfig defaultRequestConfig() {
        return RequestConfig.custom()
                .setConnectionRequestTimeout(Timeout.ofSeconds(10))
                .setResponseTimeout(Timeout.ofSeconds(15))
                .build();
    }

    @Bean("redirectClient")
    public HttpClient redirectClient() {
        return HttpClients.custom()
                .setDefaultRequestConfig(defaultRequestConfig())
                .build();
    }

    @Bean("noRedirectClient")
    public HttpClient noRedirectClient() {
        return HttpClients.custom()
                .setDefaultRequestConfig(defaultRequestConfig())
                .disableRedirectHandling()
                .build();
    }
}
