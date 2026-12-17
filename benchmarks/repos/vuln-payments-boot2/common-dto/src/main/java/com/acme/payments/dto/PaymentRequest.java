package com.acme.payments.dto;

import java.math.BigDecimal;

public class PaymentRequest {
    private String referenceId;
    private BigDecimal amount;
    private String currency;

    public PaymentRequest() {}

    public PaymentRequest(String referenceId, BigDecimal amount, String currency) {
        this.referenceId = referenceId;
        this.amount = amount;
        this.currency = currency;
    }

    public String getReferenceId() { return referenceId; }
    public void setReferenceId(String referenceId) { this.referenceId = referenceId; }
    public BigDecimal getAmount() { return amount; }
    public void setAmount(BigDecimal amount) { this.amount = amount; }
    public String getCurrency() { return currency; }
    public void setCurrency(String currency) { this.currency = currency; }
}
