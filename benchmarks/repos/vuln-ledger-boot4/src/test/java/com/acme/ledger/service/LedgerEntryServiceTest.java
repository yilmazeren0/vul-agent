package com.acme.ledger.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class LedgerEntryServiceTest {
    private LedgerEntryService service;

    @BeforeEach
    void setup() {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:ledger_boot4;DB_CLOSE_DELAY=-1", "sa", "");
        JdbcTemplate tpl = new JdbcTemplate(ds);
        tpl.execute("DROP TABLE IF EXISTS ledger_entries");
        tpl.execute("CREATE TABLE ledger_entries (id INT, ref VARCHAR(64), bucket VARCHAR(32), amount DECIMAL(12,2))");
        tpl.execute("INSERT INTO ledger_entries VALUES (1, 'LED-001', 'SETTLEMENT', 990.50)");
        service = new LedgerEntryService(JdbcClient.create(ds));
    }

    @Test
    void queriesAndSerializesWithBoot4AndJackson3() throws Exception {
        List<Map<String, Object>> r1 = service.findByReferenceUnsafe("LED-001");
        assertEquals(1, r1.size());
        List<Map<String, Object>> r2 = service.findByBucketEnumSafe("settlement");
        assertEquals(1, r2.size());

        String checksum = service.computeAuditChecksum("LED-001");
        assertTrue(checksum.length() >= 32);

        String json = service.toJson(Map.of("ref", "LED-001"));
        assertTrue(json.contains("LED-001"));
    }
}
