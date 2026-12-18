package com.acme.treasury.security;

import java.net.URI;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class DeskValidator {
    private static final Set<String> APPROVED_DESKS = Set.of("FX", "RATES", "CREDIT");
    private static final Set<String> APPROVED_HOSTS = Set.of("quotes.internal.acme", "settlement.internal.acme");

    public String requireValidDesk(String desk) {
        if (desk == null || !APPROVED_DESKS.contains(desk)) {
            throw new IllegalArgumentException("Unapproved treasury desk: " + desk);
        }
        return desk;
    }

    public static URI validateApprovedInternalHost(String rawUrl) {
        URI uri = URI.create(rawUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
            throw new SecurityException("Only approved HTTPS endpoints allowed");
        }
        if (!APPROVED_HOSTS.contains(uri.getHost().toLowerCase())) {
            throw new SecurityException("Unapproved outbound host: " + uri.getHost());
        }
        return uri;
    }
}
