package com.acme.banking.security;

public final class LogSanitizer {
    private LogSanitizer() {}

    public static String cleanForLog(String value) {
        if (value == null) {
            return "";
        }
        return value.replaceAll("[\\r\\n\\t]", "_");
    }
}
