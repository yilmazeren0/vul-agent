package com.acme.ledger.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

@Service
public class LedgerEntryService {
    public enum LedgerBucket { SETTLEMENT, FEES, TREASURY }

    private final JdbcClient jdbcClient;
    private final RestClient restClient;
    private final ObjectMapper objectMapper;

    public LedgerEntryService(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
        this.restClient = RestClient.create();
        this.objectMapper = new ObjectMapper();
    }

    /** Real CWE-89 SQL Injection in Spring Boot 4 JdbcClient.sql(). */
    public List<Map<String, Object>> findByReferenceUnsafe(String reference) {
        return jdbcClient
                .sql("SELECT id, ref, bucket, amount FROM ledger_entries WHERE ref = '" + reference + "'")
                .query()
                .listOfRows();
    }

    /** Intentional False Positive: bucket is validated strictly via Java Enum.valueOf(). */
    public List<Map<String, Object>> findByBucketEnumSafe(String rawBucket) {
        LedgerBucket bucket = LedgerBucket.valueOf(rawBucket.toUpperCase());
        return jdbcClient
                .sql("SELECT id, ref, bucket, amount FROM ledger_entries WHERE bucket = '" + bucket.name() + "'")
                .query()
                .listOfRows();
    }

    /** Real CWE-918 SSRF via Spring Boot 4 RestClient. */
    public String syncRemoteJournal(String journalUrl) {
        return restClient.get().uri(journalUrl).retrieve().body(String.class);
    }

    /** Real CWE-328 Mechanical Weak Hash (MD5) — solved deterministically without LLM! */
    public String computeAuditChecksum(String payload) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(payload.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    /** Uses Spring Boot 4's native Jackson 3 (tools.jackson.databind.ObjectMapper). */
    public String toJson(Object value) {
        return objectMapper.writeValueAsString(value);
    }
}
