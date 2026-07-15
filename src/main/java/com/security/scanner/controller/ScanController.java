package com.security.scanner.controller;

import com.security.scanner.dto.ScanOption;
import com.security.scanner.dto.ScanRequest;
import com.security.scanner.model.ScanReport;
import com.security.scanner.service.ScanOrchestrator;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/scan")
@CrossOrigin(origins = "*")
public class ScanController {

    private static final Logger log = LoggerFactory.getLogger(ScanController.class);

    private final ScanOrchestrator orchestrator;

    public ScanController(ScanOrchestrator orchestrator) {
        this.orchestrator = orchestrator;
    }

    @PostMapping
    public ResponseEntity<Map<String, String>> startScan(@Valid @RequestBody ScanRequest request) {
        log.info("Received scan request for {} with categories: {}", 
                 request.getTargetUrl(), request.getEnabledCategories());
        ScanOption options = new ScanOption(request.getEnabledCategories());
        options.setLoginUrl(request.getLoginUrl());
        options.setUsername(request.getUsername());
        options.setPassword(request.getPassword());
        options.setUsernameField(request.getUsernameField());
        options.setPasswordField(request.getPasswordField());
        ScanReport report = orchestrator.startScan(request.getTargetUrl(), options);

        return ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of(
                "scanId", report.getScanId(),
                "status", report.getStatus().name(),
                "targetUrl", report.getTargetUrl(),
                "message", "Scan started successfully"
        ));
    }

    @GetMapping("/{scanId}")
    public ResponseEntity<ScanReport> getScanReport(@PathVariable String scanId) {
        ScanReport report = orchestrator.getReport(scanId);
        if (report == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(report);
    }

    @GetMapping("/history")
    public ResponseEntity<List<ScanReport>> getScanHistory() {
        return ResponseEntity.ok(orchestrator.getAllReports());
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of(
                "status", "UP",
                "scanner", "OWASP Website Security Scanner",
                "version", "1.0.0"
        ));
    }
}
