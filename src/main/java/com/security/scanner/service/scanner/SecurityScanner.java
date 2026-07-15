package com.security.scanner.service.scanner;

import com.security.scanner.model.Finding;
import com.security.scanner.service.ScanContext;

import java.util.List;

public interface SecurityScanner {

    String getName();

    String getCategoryKey();

    List<Finding> scan(ScanContext context);
}
