package com.acme.treasury.model;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;

@Entity
@Table(name = "treasury_orders")
public class TreasuryOrder {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String desk;
    private BigDecimal notional;

    public TreasuryOrder() {}

    public TreasuryOrder(String desk, BigDecimal notional) {
        this.desk = desk;
        this.notional = notional;
    }

    public Long getId() { return id; }
    public String getDesk() { return desk; }
    public BigDecimal getNotional() { return notional; }
}
