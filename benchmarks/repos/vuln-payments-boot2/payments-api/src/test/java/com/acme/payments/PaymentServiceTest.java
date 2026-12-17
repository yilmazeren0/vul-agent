package com.acme.payments;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.acme.payments.dto.PaymentRequest;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;

class PaymentServiceTest {
    @Test
    void formatsPaymentSummary() throws Exception {
        PaymentService svc = new PaymentService();
        String summary = svc.formatSummary(new PaymentRequest("order-100", new BigDecimal("42.50"), "TRY"));
        assertTrue(summary.startsWith("Order-100:"));
        assertTrue(summary.contains("42.50"));
    }
}
