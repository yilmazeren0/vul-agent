package com.acme.banking.security;

import java.util.regex.Pattern;

public final class SqlInputValidator {
    private static final Pattern ALPHANUM = Pattern.compile("^[A-Z0-9_]{1,20}$");

    private SqlInputValidator() {}

    public static String requireAlphanumericCode(String input) {
        if (input == null || !ALPHANUM.matcher(input).matches()) {
            throw new SecurityException("Invalid alphanumeric code");
        }
        return input;
    }
}
