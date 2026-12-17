package com.acme.banking.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public class ValidatedFilterDto {
    @NotBlank
    @Pattern(regexp = "^[A-Z0-9_]{1,20}$")
    private String accountCode;

    public ValidatedFilterDto() {}

    public ValidatedFilterDto(String accountCode) {
        this.accountCode = accountCode;
    }

    public String getAccountCode() {
        return accountCode;
    }

    public void setAccountCode(String accountCode) {
        this.accountCode = accountCode;
    }
}
