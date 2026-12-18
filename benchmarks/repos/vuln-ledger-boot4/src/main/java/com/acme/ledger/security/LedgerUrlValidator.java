package com.acme.ledger.security;

import java.net.URI;
import java.util.Set;

public final class LedgerUrlValidator {
    private static final Set<String> APPROVED_HOSTS = Set.of("core-ledger.internal.acme", "audit.internal.acme");

    private LedgerUrlValidator() {}

    public static URI validateApprovedInternalHost(String rawUrl) {
        URI uri = URI.create(rawUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
            throw new SecurityException("Only approved HTTPS internal hosts permitted");
        }
        if (!APPROVED_HOSTS.contains(uri.getHost().toLowerCase())) {
            throw new SecurityException("Unapproved host: " + uri.getHost());
        }
        return uri;
    }
}
