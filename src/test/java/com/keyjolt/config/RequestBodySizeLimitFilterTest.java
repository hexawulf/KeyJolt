package com.keyjolt.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * ABUSE-001: the JSON APIs enforce an application-level request-body cap;
 * oversized declared bodies are rejected with 413 before anything is read.
 */
@SpringBootTest
@AutoConfigureMockMvc
class RequestBodySizeLimitFilterTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void oversizedJsonBodyIsRejectedBeforeReading() throws Exception {
        byte[] bigBody = "x".repeat(70_000).getBytes(StandardCharsets.UTF_8);
        mockMvc.perform(post("/api/generate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(bigBody))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.error").value("Request body too large."));
    }

    @Test
    void oversizedValidateBodyIsRejectedToo() throws Exception {
        byte[] bigBody = "x".repeat(70_000).getBytes(StandardCharsets.UTF_8);
        mockMvc.perform(post("/api/validate?field=name&value=a")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(bigBody))
                .andExpect(status().isPayloadTooLarge());
    }

    @Test
    void normalSizedBodiesStillReachTheApi() throws Exception {
        // A malformed but small JSON body must reach the API and get its
        // normal 400, not the 413 of the size cap.
        mockMvc.perform(post("/api/generate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":"))
                .andExpect(status().isBadRequest());
    }
}
