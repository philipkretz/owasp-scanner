package com.security.scanner.model;

import java.time.Instant;
import java.util.UUID;

public class Finding {

    private String id;
    private String scannerName;
    private String owaspCategory;
    private Severity severity;
    private String title;
    private String description;
    private String url;
    private String evidence;
    private String remediation;
    private Instant discoveredAt;

    public Finding(String scannerName, String owaspCategory, Severity severity, String title,
                   String description, String url, String evidence, String remediation) {
        this.id = UUID.randomUUID().toString();
        this.scannerName = scannerName;
        this.owaspCategory = owaspCategory;
        this.severity = severity;
        this.title = title;
        this.description = description;
        this.url = url;
        this.evidence = evidence;
        this.remediation = remediation;
        this.discoveredAt = Instant.now();
    }

    public String getId() { return id; }
    public String getScannerName() { return scannerName; }
    public String getOwaspCategory() { return owaspCategory; }
    public Severity getSeverity() { return severity; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getUrl() { return url; }
    public String getEvidence() { return evidence; }
    public String getRemediation() { return remediation; }
    public Instant getDiscoveredAt() { return discoveredAt; }
}
