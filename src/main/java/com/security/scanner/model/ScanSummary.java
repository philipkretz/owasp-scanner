package com.security.scanner.model;

import java.util.LinkedHashMap;
import java.util.Map;

public class ScanSummary {

    private int totalFindings;
    private int criticalCount;
    private int highCount;
    private int mediumCount;
    private int lowCount;
    private int infoCount;
    private final Map<String, Integer> findingsByCategory;

    public ScanSummary() {
        this.findingsByCategory = new LinkedHashMap<>();
    }

    public void updateFrom(Finding finding) {
        this.totalFindings++;
        switch (finding.getSeverity()) {
            case CRITICAL -> this.criticalCount++;
            case HIGH -> this.highCount++;
            case MEDIUM -> this.mediumCount++;
            case LOW -> this.lowCount++;
            case INFO -> this.infoCount++;
        }
        findingsByCategory.merge(finding.getOwaspCategory(), 1, Integer::sum);
    }

    public int getTotalFindings() { return totalFindings; }
    public int getCriticalCount() { return criticalCount; }
    public int getHighCount() { return highCount; }
    public int getMediumCount() { return mediumCount; }
    public int getLowCount() { return lowCount; }
    public int getInfoCount() { return infoCount; }
    public Map<String, Integer> getFindingsByCategory() { return findingsByCategory; }
}
