package com.security.scanner.dto;

import com.security.scanner.model.Category;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import java.util.HashSet;
import java.util.Set;

public class ScanRequest {

    @NotBlank(message = "Target URL is required")
    @Pattern(regexp = "^https?://.*", message = "URL must start with http:// or https://")
    private String targetUrl;

    private Set<String> enabledCategories = new HashSet<>(Category.ALL);

    private String loginUrl;
    private String username;
    private String password;
    private String usernameField = "username";
    private String passwordField = "password";

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public Set<String> getEnabledCategories() {
        return enabledCategories;
    }

    public void setEnabledCategories(Set<String> enabledCategories) {
        this.enabledCategories = enabledCategories != null ? enabledCategories : new HashSet<>(Category.ALL);
    }

    public String getLoginUrl() {
        return loginUrl;
    }

    public void setLoginUrl(String loginUrl) {
        this.loginUrl = loginUrl;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getUsernameField() {
        return usernameField;
    }

    public void setUsernameField(String usernameField) {
        this.usernameField = usernameField;
    }

    public String getPasswordField() {
        return passwordField;
    }

    public void setPasswordField(String passwordField) {
        this.passwordField = passwordField;
    }
}
