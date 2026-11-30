package com.keyjolt.controller;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * ABUSE-005: /api/validate used to be completely outside any rate limit, a
 * free unthrottleable validation oracle. It now has its own lighter per-IP
 * bucket (validate-per-hour / validate-burst-capacity) and a length guard on
 * the value parameter.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "app.temp-dir=target/test-keys",
    "app.rate-limit.validate-per-hour=3",
    "app.rate-limit.validate-burst-capacity=3"
})
class ValidateRateLimitTest {

    @Autowired
    private MockMvc mockMvc;

    private static org.springframework.test.web.servlet.request.RequestPostProcessor fromIp(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    @Test
    void validateIsThrottledPerIp() throws Exception {
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/validate?field=name&value=Test User").with(fromIp("203.0.113.10")))
                    .andExpect(status().isOk());
        }
        mockMvc.perform(post("/api/validate?field=name&value=Test User").with(fromIp("203.0.113.10")))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void validateRejectsOverlongValues() throws Exception {
        String tooLong = "a".repeat(300);
        mockMvc.perform(post("/api/validate?field=name&value=" + tooLong).with(fromIp("203.0.113.11")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.message").value("Value must not exceed 256 characters"));
    }
}
