package com.acme.banking.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletResponse;
import com.acme.banking.web.SessionCookieController;

class BankingSecurityBaselineTest {
    @Test
    void parsesValidInvoiceXml() throws Exception {
        XmlImportService svc = new XmlImportService();
        assertNotNull(svc.parseInvoiceXml("<invoice><id>101</id></invoice>"));
        assertNotNull(svc.openStaxReader("<invoice/>"));
    }

    @Test
    void generatesSixDigitOtp() {
        OtpTokenService svc = new OtpTokenService();
        String otp = svc.generateSixDigitOtp();
        assertEquals(6, otp.length());
    }

    @Test
    void issuesSessionCookie() {
        SessionCookieController ctrl = new SessionCookieController();
        MockHttpServletResponse resp = new MockHttpServletResponse();
        assertEquals("ok", ctrl.issueSession("tok123", resp));
        assertEquals(1, resp.getCookies().length);
    }

    @Test
    void readsStatementFile(@TempDir Path tempDir) throws Exception {
        Files.writeString(tempDir.resolve("jan.txt"), "balance=100");
        StatementDownloadService svc = new StatementDownloadService(tempDir, new StatementPathHelper());
        assertEquals("balance=100", svc.loadRawStatement("jan.txt"));
        assertEquals("balance=100", svc.loadSafeStatement("jan.txt"));
    }

    @Test
    void rendersReportBannerAndAudits() throws Exception {
        ExternalRatesService svc = new ExternalRatesService(new org.springframework.web.client.RestTemplate());
        String out = svc.renderBanner("RPT_2026");
        assertTrue(out.contains("RPT_2026"));
        svc.auditLookup("REF-100");
    }
}
