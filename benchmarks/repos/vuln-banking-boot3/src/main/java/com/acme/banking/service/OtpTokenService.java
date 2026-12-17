package com.acme.banking.service;

import java.util.Random;
import org.springframework.stereotype.Service;

@Service
public class OtpTokenService {
    public String generateSixDigitOtp() {
        Random rng = new Random();
        int code = rng.nextInt(900000) + 100000;
        return Integer.toString(code);
    }
}
