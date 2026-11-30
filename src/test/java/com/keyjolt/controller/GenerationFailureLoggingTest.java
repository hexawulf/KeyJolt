package com.keyjolt.controller;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.keyjolt.service.PgpKeyService;
import com.keyjolt.service.SshKeyService;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * KEYLIFE-001: a generation failure used to log the full exception; an I/O
 * error message can carry the request directory path (which contains the
 * download token) or the user's email. The log must carry the exception class
 * name only — the rule FileUtils already follows.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "app.temp-dir=target/test-keys",
    "app.rate-limit.requests-per-hour=1000",
    "app.rate-limit.burst-capacity=1000"
})
class GenerationFailureLoggingTest {

    /** Poisoned message like the one a real ENOSPC/permission failure produces. */
    private static final String POISON =
            "/tmp/keyjolt/deadbeefdeadbeefdeadbeefdeadbeef/test@example.com_seckey.asc (No space left on device)";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private PgpKeyService pgpKeyService;

    @MockitoBean
    private SshKeyService sshKeyService;

    @Test
    void pgpGenerationFailureLogsExceptionClassOnly() throws Exception {
        doThrow(new IOException(POISON)).when(pgpKeyService).generateKeyPair(any(), any());

        Logger logger = (Logger) LoggerFactory.getLogger(KeyController.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            mockMvc.perform(post("/api/generate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"name\":\"Test User\",\"email\":\"test@example.com\","
                                    + "\"encryptionStrength\":2048,\"keyExpiry\":0}"))
                    .andExpect(status().isInternalServerError());

            List<String> lines = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(lines.stream().anyMatch(l -> l.equals("Failed to generate keys: IOException")),
                    "class-name log line present: " + lines);
            assertFalse(lines.stream().anyMatch(l -> l.contains("deadbeef") || l.contains("test@example.com")),
                    "no token or email in the log: " + lines);
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void sshGenerationFailureLogsExceptionClassOnly() throws Exception {
        doThrow(new IOException(POISON)).when(sshKeyService).generateKeyPair(any(com.keyjolt.model.SshKeyRequest.class), any());

        Logger logger = (Logger) LoggerFactory.getLogger(KeyController.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            mockMvc.perform(post("/api/generate/ssh")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"keyType\":\"ed25519\"}"))
                    .andExpect(status().isInternalServerError());

            List<String> lines = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(lines.stream().anyMatch(l -> l.equals("Failed to generate SSH keys: IOException")),
                    "class-name log line present: " + lines);
            assertFalse(lines.stream().anyMatch(l -> l.contains("deadbeef") || l.contains("test@example.com")),
                    "no token or email in the log: " + lines);
        } finally {
            logger.detachAppender(appender);
        }
    }
}
