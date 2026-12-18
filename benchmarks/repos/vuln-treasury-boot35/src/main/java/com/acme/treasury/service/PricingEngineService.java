package com.acme.treasury.service;

import com.acme.treasury.dto.TreasuryPayload;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import java.util.Map;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

@Service
public class PricingEngineService {
    private final ExpressionParser parser = new SpelExpressionParser();
    private final RestClient restClient;

    public PricingEngineService() {
        this.restClient = RestClient.create();
    }

    /** Real CWE-917 SpEL Injection: StandardEvaluationContext allows arbitrary T(Runtime) RCE! */
    public Object evaluateRule(String userExpr, Map<String, Object> vars) {
        StandardEvaluationContext ctx = new StandardEvaluationContext(vars);
        return parser.parseExpression(userExpr).getValue(ctx);
    }

    /** Real CWE-502 Unsafe Jackson Polymorphic Deserialization via LaissezFaireSubTypeValidator. */
    public TreasuryPayload deserializePayload(String json) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper.readValue(json, TreasuryPayload.class);
    }

    /** Real CWE-918 Modern Spring Boot 3.5 RestClient SSRF. */
    public String fetchExternalQuote(String externalUrl) {
        return restClient.get().uri(externalUrl).retrieve().body(String.class);
    }
}
