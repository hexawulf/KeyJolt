package com.keyjolt.controller;

import com.keyjolt.model.KeyRequest;
import com.keyjolt.model.KeyResponse;
import com.keyjolt.model.SshKeyRequest;
import com.keyjolt.service.PgpKeyService;
import com.keyjolt.service.SshKeyService;
import com.keyjolt.util.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Valid;
import jakarta.validation.Validator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import org.springframework.scheduling.annotation.Scheduled;

/**
 * Main controller for handling key generation requests and file downloads
 */
@Controller
public class KeyController {

    private static final Logger logger = LoggerFactory.getLogger(KeyController.class);

    @Autowired
    private PgpKeyService pgpKeyService;

    @Autowired
    private SshKeyService sshKeyService;

    @Autowired
    private FileUtils fileUtils;

    @Autowired
    private Validator validator;

    @Value("${app.version:dev}")
    private String appVersion;

    @Value("${app.rate-limit.requests-per-hour:10}")
    private int requestsPerHour;

    @Value("${app.rate-limit.burst-capacity:5}")
    private int burstCapacity;

    /**
     * Separate, lighter limits for /api/validate (ABUSE-005): the UI calls it
     * on every field blur, so it needs more headroom than generation, but it
     * must not stay a free unthrottled validation oracle.
     */
    @Value("${app.rate-limit.validate-per-hour:120}")
    private int validateRequestsPerHour;

    @Value("${app.rate-limit.validate-burst-capacity:60}")
    private int validateBurstCapacity;

    /** Longest /api/validate value the bean rules could ever accept. */
    private static final int MAX_VALIDATE_VALUE_LENGTH = 256;

    @Value("${app.trusted-proxy:false}")
    private boolean trustedProxy;

    /**
     * How many RSA generations may run at once. One PGP request searches for up
     * to three RSA keys in parallel, so a handful of clients could otherwise pin
     * every core and push all requests past the proxy timeout.
     */
    @Value("${app.generation.max-concurrent:2}")
    private int maxConcurrentGenerations;

    /** How long a request waits for a free slot before it is answered with 503. */
    @Value("${app.generation.queue-wait-ms:5000}")
    private long generationQueueWaitMs;

    private Semaphore generationSlots;

    // Rate limiting buckets per IP
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final Map<String, Bucket> validateBuckets = new ConcurrentHashMap<>();

    /**
     * Last time each bucket was used, keyed "gen:"/"val:" + IP. Eviction only
     * removes buckets idle for a full hourly refill window, so a partially
     * used bucket keeps its quota (ABUSE-003).
     */
    private final Map<String, Long> bucketLastUse = new ConcurrentHashMap<>();

    @PostConstruct
    void initGenerationSlots() {
        generationSlots = new Semaphore(Math.max(1, maxConcurrentGenerations), true);
    }

    /**
     * Show the main key generation form
     */
    @GetMapping("/")
    public String index(Model model) {
        logger.debug("Serving index page");
        model.addAttribute("keyRequest", new KeyRequest());
        model.addAttribute("encryptionStrengths", new int[]{2048, 3072, 4096});
        // About modal: read from the build and the running JVM so it cannot go stale.
        model.addAttribute("appVersion", appVersion);
        model.addAttribute("springBootVersion", org.springframework.boot.SpringBootVersion.getVersion());
        model.addAttribute("javaVersion", Runtime.version().feature());
        return "index";
    }

    /**
     * Generate PGP and optionally SSH key pairs
     */
    @PostMapping("/api/generate")
    @ResponseBody
    public ResponseEntity<KeyResponse> generateKeys(
            @Valid @RequestBody KeyRequest request,
            BindingResult bindingResult,
            HttpServletRequest httpRequest) {

        String clientIp = getClientIpAddress(httpRequest);
        logger.info("Key generation request from {}", clientIp);

        Bucket bucket = getBucket(clientIp);
        if (!tryConsume(bucket, "gen:" + clientIp)) {
            return rateLimited();
        }

        if (bindingResult.hasErrors()) {
            return validationFailed(bindingResult);
        }

        if (!request.hasValidEncryptionStrength()) {
            return ResponseEntity.badRequest()
                .body(KeyResponse.error("Encryption strength must be 2048, 3072, or 4096."));
        }

        if (!request.hasValidPassword()) {
            return ResponseEntity.badRequest()
                .body(KeyResponse.error("Password must be at least 8 characters if provided."));
        }

        if (!acquireGenerationSlot()) {
            bucket.addTokens(1); // the client got nothing for this attempt
            return busy();
        }

        CompletableFuture<SshKeyService.SshKeyPair> sshFuture = null;
        try {
            String requestDir = fileUtils.newRequestDir();
            List<KeyResponse.FileInfo> files = new ArrayList<>();

            // The SSH RSA key is independent of the PGP keys: start it first so it
            // is generated on another core while the PGP keys are being built.
            if (request.isGenerateSshKey()) {
                sshFuture = CompletableFuture.supplyAsync(() -> {
                    try {
                        return sshKeyService.generateKeyPair(request, requestDir);
                    } catch (IOException | GeneralSecurityException e) {
                        throw new CompletionException(e);
                    }
                });
            }

            PgpKeyService.PgpKeyPair pgpKeys = pgpKeyService.generateKeyPair(request, requestDir);
            files.add(fileInfo(requestDir, pgpKeys.getPublicKeyFile(), "pgp_public"));
            files.add(fileInfo(requestDir, pgpKeys.getPrivateKeyFile(), "pgp_private"));

            if (sshFuture != null) {
                SshKeyService.SshKeyPair sshKeys = sshFuture.join();
                files.add(fileInfo(requestDir, sshKeys.getPublicKeyFile(), "ssh_public"));
                files.add(fileInfo(requestDir, sshKeys.getPrivateKeyFile(), "ssh_private"));
            }

            logger.info("Keys generated successfully (strength={})", request.getEncryptionStrength());

            KeyResponse response = KeyResponse.success(
                "Keys generated successfully! Download them below.",
                pgpKeys.getKeyId(),
                files
            );
            response.setFingerprint(pgpKeys.getFingerprint());
            return ResponseEntity.ok(response);

        } catch (Exception e) {
            // Exception class only: the message of an I/O error can carry the
            // request directory path (which contains the download token) or a
            // user email (KEYLIFE-001, same rule as FileUtils).
            logger.error("Failed to generate keys: {}", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(KeyResponse.error("Key generation failed. Please try again."));
        } finally {
            // If the PGP part failed, the SSH key is still being generated: the
            // slot is only free once that work has really stopped.
            if (sshFuture != null) {
                sshFuture.handle((result, error) -> null).join();
            }
            generationSlots.release();
        }
    }

    /**
     * Generate a standalone SSH key pair (no PGP)
     */
    @PostMapping("/api/generate/ssh")
    @ResponseBody
    public ResponseEntity<KeyResponse> generateSshKeys(
            @Valid @RequestBody SshKeyRequest request,
            BindingResult bindingResult,
            HttpServletRequest httpRequest) {

        String clientIp = getClientIpAddress(httpRequest);
        logger.info("SSH key generation request from {}", clientIp);

        Bucket bucket = getBucket(clientIp);
        if (!tryConsume(bucket, "gen:" + clientIp)) {
            return rateLimited();
        }

        if (bindingResult.hasErrors()) {
            return validationFailed(bindingResult);
        }

        if (!request.hasValidPassphrase()) {
            return ResponseEntity.badRequest()
                .body(KeyResponse.error("Passphrase must be at least 8 characters if provided."));
        }

        // Ed25519 takes milliseconds; only RSA-4096 needs a slot.
        boolean heavy = !request.isEd25519();
        if (heavy && !acquireGenerationSlot()) {
            bucket.addTokens(1);
            return busy();
        }

        try {
            String requestDir = fileUtils.newRequestDir();
            SshKeyService.SshKeyPair sshKeys = sshKeyService.generateKeyPair(request, requestDir);

            List<KeyResponse.FileInfo> files = List.of(
                fileInfo(requestDir, sshKeys.getPublicKeyFile(), "ssh_public"),
                fileInfo(requestDir, sshKeys.getPrivateKeyFile(), "ssh_private")
            );

            KeyResponse response = KeyResponse.success(
                "SSH key pair generated! Download it below.", null, files);
            response.setFingerprint(sshKeys.getFingerprint());
            response.setPublicKey(sshKeys.getPublicKeyContent());

            logger.info("SSH keys generated successfully (type={}, passphrase={})",
                request.getKeyType(), request.hasPassphrase());
            return ResponseEntity.ok(response);

        } catch (Exception e) {
            logger.error("Failed to generate SSH keys: {}", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(KeyResponse.error("Key generation failed. Please try again."));
        } finally {
            if (heavy) {
                generationSlots.release();
            }
        }
    }

    /**
     * Download generated key files. The request token is a random 128-bit
     * directory name, so URLs cannot be guessed from a name/email/key ID.
     */
    @GetMapping("/download/{token}/{filename}")
    public ResponseEntity<?> downloadFile(@PathVariable String token, @PathVariable String filename) {
        try {
            Path filePath = fileUtils.resolveDownloadPath(token, filename);
            if (filePath == null) {
                logger.warn("Rejected download request for invalid path");
                return jsonError(HttpStatus.BAD_REQUEST, "Invalid filename.");
            }

            if (!Files.exists(filePath)) {
                return jsonError(HttpStatus.NOT_FOUND, "File not found.");
            }

            Resource fileResource = new UrlResource(filePath.toUri());

            if (!fileResource.exists() || !fileResource.isReadable()) {
                return jsonError(HttpStatus.INTERNAL_SERVER_ERROR, "File is not readable.");
            }

            return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + filename + "\"")
                .body(fileResource);

        } catch (Exception e) {
            logger.error("Download failed: {}", e.getClass().getSimpleName());
            return jsonError(HttpStatus.INTERNAL_SERVER_ERROR, "Download failed.");
        }
    }

    /**
     * Validate individual form fields via AJAX, with the same bean-validation
     * rules /api/generate and /api/generate/ssh apply.
     */
    @PostMapping("/api/validate")
    @ResponseBody
    public ResponseEntity<Map<String, Object>> validateField(
            @RequestParam String field,
            @RequestParam String value,
            HttpServletRequest httpRequest) {

        String clientIp = getClientIpAddress(httpRequest);
        Bucket bucket = getValidateBucket(clientIp);
        if (!tryConsume(bucket, "val:" + clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .body(Map.of("valid", false,
                    "message", "Too many validation requests. Please try again later."));
        }

        if (value != null && value.length() > MAX_VALIDATE_VALUE_LENGTH) {
            return ResponseEntity.badRequest()
                .body(Map.of("valid", false,
                    "message", "Value must not exceed " + MAX_VALIDATE_VALUE_LENGTH + " characters"));
        }

        String message = switch (field) {
            case "name", "email" -> violations(KeyRequest.class, field, value);
            case "comment" -> violations(SshKeyRequest.class, field, value);
            case "keyExpiry" -> {
                try {
                    yield violations(KeyRequest.class, field, Integer.valueOf(value));
                } catch (NumberFormatException e) {
                    yield "Key expiry must be a valid number";
                }
            }
            case "password" -> value.isEmpty() || value.length() >= 8
                ? "" : "Password must be at least 8 characters";
            default -> "";
        };

        return ResponseEntity.ok(Map.of("valid", message.isEmpty(), "message", message));
    }

    private String violations(Class<?> type, String field, Object value) {
        return validator.validateValue(type, field, value).stream()
            .map(ConstraintViolation::getMessage)
            .sorted()
            .collect(Collectors.joining("; "));
    }

    private KeyResponse.FileInfo fileInfo(String requestDir, File file, String type) {
        return new KeyResponse.FileInfo(
            file.getName(),
            "/download/" + requestDir + "/" + file.getName(),
            type,
            fileUtils.getFileSize(file)
        );
    }

    private static ResponseEntity<KeyResponse> rateLimited() {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
            .body(KeyResponse.error("Rate limit exceeded. Please try again later."));
    }

    private static ResponseEntity<KeyResponse> busy() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
            .header(HttpHeaders.RETRY_AFTER, "10")
            .body(KeyResponse.error("The server is busy generating keys. Please try again in a few seconds."));
    }

    private boolean acquireGenerationSlot() {
        try {
            return generationSlots.tryAcquire(generationQueueWaitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static ResponseEntity<KeyResponse> validationFailed(BindingResult bindingResult) {
        String errors = bindingResult.getFieldErrors().stream()
            .map(error -> error.getDefaultMessage())
            .sorted()
            .collect(Collectors.joining("; "));
        return ResponseEntity.badRequest()
            .body(KeyResponse.error("Validation failed: " + errors));
    }

    private static ResponseEntity<Map<String, String>> jsonError(HttpStatus status, String message) {
        return ResponseEntity.status(status)
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("error", message));
    }

    /**
     * Get rate limiting bucket for IP address
     */
    Bucket getBucket(String ip) {
        return bucketFor(buckets, ip, requestsPerHour, burstCapacity);
    }

    Bucket getValidateBucket(String ip) {
        return bucketFor(validateBuckets, ip, validateRequestsPerHour, validateBurstCapacity);
    }

    private Bucket bucketFor(Map<String, Bucket> map, String ip, int perHour, int burst) {
        return map.computeIfAbsent(ip, k -> {
            Bandwidth limit = Bandwidth.builder()
                .capacity(perHour)
                .refillIntervally(perHour, Duration.ofHours(1))
                .build();
            Bandwidth burstBand = Bandwidth.builder()
                .capacity(burst)
                .refillGreedy(burst, Duration.ofMinutes(1))
                .build();
            return Bucket.builder()
                .addLimit(limit)
                .addLimit(burstBand)
                .build();
        });
    }

    /** Consumes one token and records the attempt time for eviction. */
    private boolean tryConsume(Bucket bucket, String lastUseKey) {
        bucketLastUse.put(lastUseKey, System.currentTimeMillis());
        return bucket.tryConsume(1);
    }

    int bucketCount() {
        return buckets.size();
    }

    int validateBucketCount() {
        return validateBuckets.size();
    }

    /**
     * Drop buckets whose owner has not made a request for longer than the
     * hourly refill window (60 minutes plus slack). Evicting a bucket resets
     * its quota, so a partially-used bucket that is merely "full" (the old
     * rule) could be recreated fresh and grant up to ~50% more than the
     * intended hourly allowance (ABUSE-003).
     */
    @Scheduled(fixedRate = 3600000)
    public void evictStaleBuckets() {
        long minIdleMs = 65 * 60_000L;
        long now = System.currentTimeMillis();
        evictIdleBuckets(buckets, "gen:", now, minIdleMs);
        evictIdleBuckets(validateBuckets, "val:", now, minIdleMs);
    }

    private void evictIdleBuckets(Map<String, Bucket> map, String prefix, long now, long minIdleMs) {
        int before = map.size();
        map.keySet().removeIf(ip -> {
            Long lastUse = bucketLastUse.get(prefix + ip);
            return lastUse != null && now - lastUse >= minIdleMs;
        });
        bucketLastUse.keySet().removeIf(
                key -> key.startsWith(prefix) && !map.containsKey(key.substring(prefix.length())));
        int removed = before - map.size();
        if (removed > 0) {
            logger.debug("Evicted {} stale rate-limit buckets", removed);
        }
    }

    /**
     * Get client IP address from request.
     * Only trusts proxy headers when app.trusted-proxy=true (i.e. behind a
     * known reverse proxy like nginx). Otherwise falls back to remoteAddr
     * so rate limiting cannot be trivially bypassed via spoofed headers.
     *
     * X-Real-IP is preferred because the proxy overwrites it. X-Forwarded-For is
     * appended to (nginx $proxy_add_x_forwarded_for), so its FIRST entry is
     * client-controlled; only the LAST entry, added by our proxy, is trusted.
     */
    String getClientIpAddress(HttpServletRequest request) {
        if (trustedProxy) {
            String xRealIp = request.getHeader("X-Real-IP");
            if (xRealIp != null && !xRealIp.isBlank()) {
                return xRealIp.trim();
            }

            String xForwardedFor = request.getHeader("X-Forwarded-For");
            if (xForwardedFor != null && !xForwardedFor.isBlank()) {
                String[] hops = xForwardedFor.split(",");
                return hops[hops.length - 1].trim();
            }
        }

        return request.getRemoteAddr();
    }
}
