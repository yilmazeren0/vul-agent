package com.acme.payments.dto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigDecimal;
import org.junit.jupiter.api.Test;

class PaymentRequestTest {
    @Test
    void constructsPaymentRequest() {
        PaymentRequest req = new PaymentRequest("REF-01", BigDecimal.TEN, "TRY");
        assertEquals("REF-01", req.getReferenceId());
        assertEquals(BigDecimal.TEN, req.getAmount());
        assertEquals("TRY", req.getCurrency());
    }
}
