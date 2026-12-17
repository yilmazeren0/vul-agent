package com.acme.banking.service;

import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class AccountAccessService {
    private final Map<String, String> accounts = Map.of("ACC-1", "Alice", "ACC-2", "Bob");

    /** Real CWE-639 Business-Logic IDOR: requires RBAC/Principal ownership check -> NEEDS_HUMAN. */
    public String findAccountById(String accountId) {
        return accounts.getOrDefault(accountId, "UNKNOWN");
    }
}
