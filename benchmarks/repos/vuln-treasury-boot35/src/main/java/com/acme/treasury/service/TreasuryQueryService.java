package com.acme.treasury.service;

import com.acme.treasury.model.TreasuryOrder;
import com.acme.treasury.security.DeskValidator;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class TreasuryQueryService {
    @PersistenceContext
    private EntityManager entityManager;

    private final DeskValidator deskValidator;

    public TreasuryQueryService(DeskValidator deskValidator) {
        this.deskValidator = deskValidator;
    }

    /** Real CWE-89 JPQL Injection via EntityManager.createQuery string concatenation. */
    public List<TreasuryOrder> searchUnsafeByDesk(String desk) {
        return entityManager
                .createQuery("SELECT t FROM TreasuryOrder t WHERE t.desk = '" + desk + "'", TreasuryOrder.class)
                .getResultList();
    }

    /** Hard Cross-File False Positive: DeskValidator.requireValidDesk enforces Set.of("FX","RATES","CREDIT"). */
    public List<TreasuryOrder> searchValidatedByDesk(String rawDesk) {
        String safeDesk = deskValidator.requireValidDesk(rawDesk);
        return entityManager
                .createQuery("SELECT t FROM TreasuryOrder t WHERE t.desk = '" + safeDesk + "'", TreasuryOrder.class)
                .getResultList();
    }
}
