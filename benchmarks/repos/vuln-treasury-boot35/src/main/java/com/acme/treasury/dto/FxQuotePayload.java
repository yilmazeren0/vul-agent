package com.acme.treasury.dto;

public class FxQuotePayload implements TreasuryPayload {
    private String pair;
    private double rate;

    public FxQuotePayload() {}

    public FxQuotePayload(String pair, double rate) {
        this.pair = pair;
        this.rate = rate;
    }

    @Override
    public String kind() { return "FX"; }
    public String getPair() { return pair; }
    public void setPair(String pair) { this.pair = pair; }
    public double getRate() { return rate; }
    public void setRate(double rate) { this.rate = rate; }
}
