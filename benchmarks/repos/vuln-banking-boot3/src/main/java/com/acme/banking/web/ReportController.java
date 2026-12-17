package com.acme.banking.web;

import com.acme.banking.dto.ValidatedFilterDto;
import com.acme.banking.service.ReportQueryService;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    private final ReportQueryService reportQueryService;

    public ReportController(ReportQueryService reportQueryService) {
        this.reportQueryService = reportQueryService;
    }

    @GetMapping("/legacy")
    public List<Map<String, Object>> legacySearch(@RequestParam String code) {
        return reportQueryService.runLegacyQuery(code);
    }

    @GetMapping("/export")
    public List<Map<String, Object>> exportCsv(@RequestParam String account) {
        return reportQueryService.runLegacyQuery(account);
    }

    @PostMapping("/validated")
    public List<Map<String, Object>> validatedSearch(@Valid @RequestBody ValidatedFilterDto filter) {
        return reportQueryService.runValidatedQuery(filter);
    }
}
