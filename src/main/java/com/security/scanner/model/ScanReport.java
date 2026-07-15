package com.security.scanner.model;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class ScanReport {

    private String scanId;
    private String targetUrl;
    private ScanStatus status;
    private Instant startedAt;
    private Instant completedAt;
    private List<Finding> findings;
    private ScanSummary summary;

    public ScanReport(String targetUrl) {
        this.scanId = UUID.randomUUID().toString();
        this.targetUrl = targetUrl;
        this.status = ScanStatus.QUEUED;
        this.startedAt = Instant.now();
        this.findings = new ArrayList<>();
        this.summary = new ScanSummary();
    }

    public synchronized void addFinding(Finding finding) {
        for (Finding existing : this.findings) {
            if (existing.getScannerName().equals(finding.getScannerName())
                    && existing.getTitle().equals(finding.getTitle())
                    && existing.getUrl().equals(finding.getUrl())) {
                return;
            }
        }
        this.findings.add(finding);
        this.summary.updateFrom(finding);
    }

    public void markRunning() { this.status = ScanStatus.RUNNING; }
    public void markCompleted() {
        this.status = ScanStatus.COMPLETED;
        this.completedAt = Instant.now();
    }
    public void markFailed() { this.status = ScanStatus.FAILED; }

    public String getScanId() { return scanId; }
    public String getTargetUrl() { return targetUrl; }
    public ScanStatus getStatus() { return status; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public List<Finding> getFindings() { return findings; }
    public ScanSummary getSummary() { return summary; }
}
