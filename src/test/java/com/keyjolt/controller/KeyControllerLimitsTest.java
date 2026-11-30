package com.keyjolt.controller;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

import java.util.concurrent.Semaphore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Production-like limits (10 per hour, burst 5) with a single generation slot.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "app.temp-dir=target/test-keys",
    "app.rate-limit.requests-per-hour=10",
    "app.rate-limit.burst-capacity=5",
    "app.generation.max-concurrent=1",
    "app.generation.queue-wait-ms=50"
})
class KeyControllerLimitsTest {

    private static final String PGP_BODY =
        "{\"name\":\"Test User\",\"email\":\"test@example.com\",\"encryptionStrength\":2048,\"keyExpiry\":0}";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private KeyController controller;

    /**
     * ABUSE-003: eviction used to drop any bucket that was merely "full"
     * (>= burst tokens), so a partially-used bucket was recreated with a fresh
     * 10/hour quota, inflating the effective limit. Buckets must now survive
     * until they have been idle for a full hourly refill window.
     */
    @Test
    @SuppressWarnings("unchecked")
    void partiallyUsedBucketsKeepQuotaUntilTheHourlyWindowPasses() {
        controller.evictStaleBuckets();
        int base = controller.bucketCount();

        assertTrue(controller.getBucket("203.0.113.2").tryConsume(1)); // partially used
        java.util.Map<String, Long> lastUse =
                (java.util.Map<String, Long>) ReflectionTestUtils.getField(controller, "bucketLastUse");
        lastUse.put("gen:203.0.113.2", System.currentTimeMillis());

        controller.evictStaleBuckets(); // still inside the refill window

        assertEquals(base + 1, controller.bucketCount(), "recently used bucket is kept");
        assertEquals(4, controller.getBucket("203.0.113.2").getAvailableTokens(),
                "partially-used bucket keeps its quota");

        // Simulate the hourly window passing with no further use.
        lastUse.put("gen:203.0.113.2", System.currentTimeMillis() - 66 * 60_000L);
        controller.evictStaleBuckets();

        assertEquals(base, controller.bucketCount(), "idle bucket is evicted after the window");
    }

    /** KJ-06: when every generation slot is taken, heavy requests get 503 instead of piling up. */
    @Test
    void heavyRequestsGet503WhileAllSlotsAreBusyAndKeepTheirRateLimitToken() throws Exception {
        Semaphore slots = (Semaphore) ReflectionTestUtils.getField(controller, "generationSlots");
        assertEquals(1, slots.availablePermits());
        slots.acquire();
        try {
            long before = controller.getBucket("127.0.0.1").getAvailableTokens();

            mockMvc.perform(post("/api/generate").contentType(MediaType.APPLICATION_JSON).content(PGP_BODY))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(header().string("Retry-After", "10"))
                    .andExpect(jsonPath("$.success").value(false));
            mockMvc.perform(post("/api/generate/ssh").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyType\":\"rsa\"}"))
                    .andExpect(status().isServiceUnavailable());

            assertEquals(before, controller.getBucket("127.0.0.1").getAvailableTokens(),
                    "a 503 does not cost the client a rate-limit token");

            // Ed25519 is cheap and does not need a slot
            mockMvc.perform(post("/api/generate/ssh").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyType\":\"ed25519\"}"))
                    .andExpect(status().isOk());
        } finally {
            slots.release();
        }

        mockMvc.perform(post("/api/generate").contentType(MediaType.APPLICATION_JSON).content(PGP_BODY))
                .andExpect(status().isOk());
        assertEquals(1, slots.availablePermits(), "slot returned after a successful generation");
    }

    @Test
    void slotIsReturnedAfterAValidationError() throws Exception {
        Semaphore slots = (Semaphore) ReflectionTestUtils.getField(controller, "generationSlots");
        mockMvc.perform(post("/api/generate").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\",\"email\":\"x\"}"))
                .andExpect(status().isBadRequest());
        assertEquals(1, slots.availablePermits());
    }
}
