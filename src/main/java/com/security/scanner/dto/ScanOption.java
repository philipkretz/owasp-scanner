package com.security.scanner.dto;

import com.security.scanner.model.Category;

import java.util.HashSet;
import java.util.Set;

public class ScanOption {

    private Set<String> enabledCategories;
    private String loginUrl;
    private String username;
    private String password;
    private String usernameField = "username";
    private String passwordField = "password";

    public ScanOption() {
        this.enabledCategories = new HashSet<>();
    }

    public ScanOption(Set<String> enabledCategories) {
        this.enabledCategories = enabledCategories != null ? new HashSet<>(enabledCategories) : new HashSet<>();
    }

    public static ScanOption allEnabled() {
        return new ScanOption(Category.ALL);
    }

    public boolean isCategoryEnabled(String category) {
        return enabledCategories.contains(category);
    }

    public Set<String> getEnabledCategories() {
        return enabledCategories;
    }

    public void setEnabledCategories(Set<String> enabledCategories) {
        this.enabledCategories = enabledCategories != null ? enabledCategories : new HashSet<>();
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

    public boolean hasAuthentication() {
        return loginUrl != null && !loginUrl.isBlank()
                && username != null && !username.isBlank()
                && password != null && !password.isBlank();
    }
}
