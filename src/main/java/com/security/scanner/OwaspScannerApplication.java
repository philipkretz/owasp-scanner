package com.security.scanner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
public class OwaspScannerApplication {

    public static void main(String[] args) {
        SpringApplication.run(OwaspScannerApplication.class, args);
    }
}
