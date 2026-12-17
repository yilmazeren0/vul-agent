package com.acme.payments;

import com.acme.payments.dto.PaymentRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.text.WordUtils;
import org.springframework.stereotype.Service;

@Service
public class PaymentService {
    private final ObjectMapper objectMapper = new ObjectMapper();

    public String formatSummary(PaymentRequest req) throws Exception {
        String label = WordUtils.capitalizeFully(req.getReferenceId().toLowerCase());
        return label + ":" + objectMapper.writeValueAsString(req);
    }
}
