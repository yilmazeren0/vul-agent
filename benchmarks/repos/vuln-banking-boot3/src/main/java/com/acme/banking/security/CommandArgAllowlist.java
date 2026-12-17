package com.acme.banking.security;

import java.util.regex.Pattern;

public final class CommandArgAllowlist {
    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9_-]{1,32}$");

    private CommandArgAllowlist() {}

    public static String requireSafeReportId(String reportId) {
        if (reportId == null || !SAFE_ID.matcher(reportId).matches()) {
            throw new SecurityException("Invalid report ID");
        }
        return reportId;
    }
}
