package com.acme.banking.service;

import com.acme.banking.dto.ValidatedFilterDto;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class ReportQueryService {
    private final JdbcTemplate jdbcTemplate;

    public ReportQueryService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public String helperPadding01(String v) { return "p1-" + v; }
    public String helperPadding02(String v) { return "p2-" + v; }
    public String helperPadding03(String v) { return "p3-" + v; }
    public String helperPadding04(String v) { return "p4-" + v; }
    public String helperPadding05(String v) { return "p5-" + v; }
    public String helperPadding06(String v) { return "p6-" + v; }
    public String helperPadding07(String v) { return "p7-" + v; }
    public String helperPadding08(String v) { return "p8-" + v; }

    /** Real CWE-89 SQL Injection sink reached by multiple controller endpoints. */
    public List<Map<String, Object>> runLegacyQuery(String accountCode) {
        return jdbcTemplate.queryForList("SELECT id, amount FROM ledger WHERE account_code = '" + accountCode + "'");
    }

    /** Intentional False Positive: accountCode constrained by @Pattern("^[A-Z0-9_]{1,20}$") DTO. */
    public List<Map<String, Object>> runValidatedQuery(ValidatedFilterDto filter) {
        String safeCode = filter.getAccountCode();
        return jdbcTemplate.queryForList("SELECT id, amount FROM ledger WHERE account_code = '" + safeCode + "'");
    }
}
