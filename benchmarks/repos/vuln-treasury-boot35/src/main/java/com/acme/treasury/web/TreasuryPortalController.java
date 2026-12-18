package com.acme.treasury.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequestMapping("/treasury")
public class TreasuryPortalController {
    /** Real CWE-601 Open Redirect vulnerability. */
    @GetMapping("/callback")
    public String handleCallback(@RequestParam String nextUrl) {
        return "redirect:" + nextUrl;
    }
}
