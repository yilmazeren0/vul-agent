package com.acme.banking.service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

@Service
public class ExternalRatesService {
    private static final Logger log = LoggerFactory.getLogger(ExternalRatesService.class);
    private final RestTemplate restTemplate;

    public ExternalRatesService(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    /** Real CWE-918 SSRF vulnerability. */
    public String fetchRateFeed(String targetUrl) {
        return restTemplate.getForObject(targetUrl, String.class);
    }

    /** Real CWE-78 OS Command Injection vulnerability. */
    public String renderBanner(String reportId) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "echo " + reportId);
        Process p = pb.start();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            return reader.readLine();
        }
    }

    /** Real CWE-117 Log Injection vulnerability. */
    public void auditLookup(String reference) {
        log.info("Rate lookup requested for reference={}", reference);
    }
}
