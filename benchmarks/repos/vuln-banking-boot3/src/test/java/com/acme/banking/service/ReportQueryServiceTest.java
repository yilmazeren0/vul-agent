package com.acme.banking.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.acme.banking.dto.ValidatedFilterDto;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class ReportQueryServiceTest {
    private ReportQueryService service;

    @BeforeEach
    void setup() {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:banking_test;DB_CLOSE_DELAY=-1", "sa", "");
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        jdbc.execute("DROP TABLE IF EXISTS ledger");
        jdbc.execute("CREATE TABLE ledger (id INT, account_code VARCHAR(64), amount DECIMAL(10,2))");
        jdbc.execute("INSERT INTO ledger VALUES (1, 'ACC_100', 250.00)");
        service = new ReportQueryService(jdbc);
    }

    @Test
    void runsLegacyAndValidatedQueries() {
        List<Map<String, Object>> r1 = service.runLegacyQuery("ACC_100");
        assertEquals(1, r1.size());
        List<Map<String, Object>> r2 = service.runValidatedQuery(new ValidatedFilterDto("ACC_100"));
        assertEquals(1, r2.size());
    }
}
