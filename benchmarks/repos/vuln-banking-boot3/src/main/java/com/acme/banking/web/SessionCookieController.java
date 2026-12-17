package com.acme.banking.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session")
public class SessionCookieController {
    @PostMapping("/issue")
    public String issueSession(@RequestParam String token, HttpServletResponse response) {
        Cookie sessionCookie = new Cookie("BANK_SESSION", token);
        sessionCookie.setPath("/");
        response.addCookie(sessionCookie);
        return "ok";
    }
}
