package com.acme.treasury;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.acme.treasury.dto.FxQuotePayload;
import com.acme.treasury.dto.TreasuryPayload;
import com.acme.treasury.model.TreasuryOrder;
import com.acme.treasury.service.PricingEngineService;
import com.acme.treasury.service.TreasuryQueryService;
import com.acme.treasury.web.TreasuryPortalController;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
@Transactional
class TreasuryServiceTest {
    @Autowired
    private EntityManager entityManager;

    @Autowired
    private TreasuryQueryService queryService;

    @Autowired
    private PricingEngineService pricingEngineService;

    @Autowired
    private TreasuryPortalController portalController;

    @Test
    void queriesTreasuryOrdersByDesk() {
        entityManager.persist(new TreasuryOrder("FX", new BigDecimal("150000.00")));
        entityManager.flush();

        List<TreasuryOrder> unsafeRes = queryService.searchUnsafeByDesk("FX");
        assertEquals(1, unsafeRes.size());

        List<TreasuryOrder> safeRes = queryService.searchValidatedByDesk("FX");
        assertEquals(1, safeRes.size());
    }

    @Test
    void evaluatesSpelAndDeserializesFxPayload() throws Exception {
        Object val = pricingEngineService.evaluateRule("#root['amount'] * 2", Map.of("amount", 50));
        assertEquals(100, val);

        String json = "[\"com.acme.treasury.dto.FxQuotePayload\",{\"pair\":\"USD/TRY\",\"rate\":35.5}]";
        TreasuryPayload payload = pricingEngineService.deserializePayload(json);
        assertNotNull(payload);
        assertTrue(payload instanceof FxQuotePayload);
        assertEquals("FX", payload.kind());
    }

    @Test
    void redirectsToRelativeCallbackPath() {
        String view = portalController.handleCallback("/dashboard");
        assertEquals("redirect:/dashboard", view);
    }
}
