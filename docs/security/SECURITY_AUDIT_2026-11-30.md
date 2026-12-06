# Security Audit — KeyJolt — 2026-11-30

## 1. Executive summary

- **Overall risk: low-to-medium.** No critical or high findings. The two medium findings are a weak PGP passphrase KDF default and a CDN-side rate-limit keying gap; the first is fixed in this PR, the second needs a reverse-proxy change and is deferred with a manual action.
- **30 confirmed findings** (from 36 raw swarm findings; 6 merged as duplicates, 0 rejected): 2 medium, 13 low, 15 info.
- **12 fixed in this PR** (every medium finding fixable from the repo, and 11 of 13 low): 1 medium + 11 low. **18 deferred** with reasons: 1 medium (needs a proxy-side change — see manual actions), 2 low (git-history items that cannot be repaired without rewriting public history), 15 info.
- **Top risks in plain language:** (1) passphrase-protected PGP keys used a library-default KDF that made offline cracking ~64x cheaper than GnuPG-grade; (2) the per-IP rate limit counts CDN edge addresses, so users behind one edge share a quota until the proxy restores real client IPs; (3) download file names embedded the user's email into proxy/CDN access logs.
- **Manual actions required (operator, outside this repo):**
  1. Configure CDN-aware real-IP restoration in the reverse proxy (`set_real_ip_from <CDN ranges>; real_ip_header <CDN client-IP header>`), so the app's X-Real-IP-based rate limit keys on clients again (ABUSE-002). **Update 2026-11-30:** the production proxy already had this configuration; verified live after the audit (see ABUSE-002). DEPLOYMENT.md now documents the step.
  2. Nothing else. No secret was ever committed; no rotation required.

## 2. Scope & method

- Commit audited: `80b04f7` (v1.3.2, default branch `main`). Work branch: `security/audit-2026-11-30`.
- Swarm run: 8 parallel layer agents (crypto, key lifecycle, download tokens, abuse/rate limiting, input validation, web/Spring Security, supply chain/CI, repository/secrets), followed by one independent verification agent that re-verified every finding against the code, merged 6 duplicates, downgraded 6 findings and rejected 0. Layer gaps it examined (pom plugin config, e2e harness, logback patterns, template/XSS surface, full git object history, uncovered routes, untracked working tree, docs) produced no new findings.
- Deployment context: public internet behind a TLS reverse proxy plus a CDN; the JVM binds loopback only and runs with the trusted-proxy flag; stateless, no DB, no accounts; downloads repeatable for 5 minutes by design.
- Tools: static code review with framework/library source and bytecode verification (`javap` against the exact dependency versions), local execution of the full build/test gate, a local Trivy JAR scan with the CI image and flags, and git history scans. No dynamic penetration testing; what a static audit cannot prove is covered by the regression tests added per fix.

## 3. Architecture & trust boundaries

```mermaid
flowchart LR
  C[Client browser] -->|HTTPS| CDN[CDN / TLS reverse proxy]
  CDN -->|X-Real-IP, loopback| APP[KeyJolt JVM, 127.0.0.1:5005]
  APP -->|0700 per-request dirs| TMP[(temp dir, 5-min TTL)]
  APP -->|token URLs| C
```

Untrusted input enters at `/api/generate`, `/api/generate/ssh`, `/api/validate` and `/download/{token}/{file}`. Privileged actions: key material written to disk per request; file serving restricted to per-request directories named by 128-bit server-generated tokens. No database, no sessions, no environment-derived secrets in the app.

## 4. Findings

30 findings, ordered by final severity (after independent verification), then by ID.

### [MEDIUM] ABUSE-002 — With a CDN in front, the per-IP rate limit keys on the CDN edge IP, collapsing all clients behind an edge into one shared 10/hour bucket

- Location: src/main/java/com/keyjolt/controller/KeyController.java:439-456; DEPLOYMENT.md:90-97; DEPLOYMENT.md:100-110
- CWE: CWE-770 | OWASP: A04:2021
- Verification: verified **confirmed**
- Description/evidence: String xRealIp = request.getHeader("X-Real-IP"); if (xRealIp != null && !xRealIp.isBlank()) { return xRealIp.trim(); } // DEPLOYMENT.md nginx vhost: proxy_set_header X-Real-IP $remote_addr; with no set_real_ip_from / real_ip_header directive
- Recommended fix: Document and require CDN-aware real-IP restoration in DEPLOYMENT.md: set_real_ip_from <CDN ranges>; real_ip_header CF-Connecting-IP (or the CDN's client-IP header), and keep proxy_set_header X-Real-IP $remote_addr. Optionally validate that the resulting X-Real-IP parses as an IP and is not in CDN/pr
- Status: **Deferred — needs decision / manual action** — **Update 2026-11-30 (post-audit): already handled in the production deployment.** The audit judged this from DEPLOYMENT.md alone. The production reverse proxy already loads CDN real-IP restoration at `http` level (CDN edge ranges in `set_real_ip_from`, `real_ip_header CF-Connecting-IP`). Two live checks confirmed it: a request through the CDN was logged with the client's own public IP, not the edge address, and a direct-to-origin request with forged `CF-Connecting-IP` and `X-Real-IP` headers was logged with its real source address. DEPLOYMENT.md now documents the configuration and both checks. The finding stays in the deferred count because no code change was made. Original text: The app keys its rate limit on the X-Real-IP header our reverse proxy sets, which behind a CDN is the CDN edge address, not the client. Restoring true client IPs requires a proxy-side change (real-IP restoration from the CDN, e.g. set_real_ip_from/real_ip_header). An app-side switch to a client-supplied CDN header would trust a header anyone reaching the proxy directly could spoof, so it is not safe to do from the repo. Manual action: configure CDN-aware real-IP restoration in the reverse proxy; the app needs no change.

### [MEDIUM] CRYPTO-001 — PGP secret-key passphrase KDF uses BouncyCastle's default S2K iteration count (65,536 octets hashed per guess)

- Location: src/main/java/com/keyjolt/service/PgpKeyService.java:96-102
- CWE: CWE-916 | OWASP: A02:2021
- Verification: verified **confirmed**
- Description/evidence: PBESecretKeyEncryptor secretKeyEncryptor = null;
if (request.getPassword() != null && !request.getPassword().isEmpty()) {
    BcPBESecretKeyEncryptorBuilder encryptorBuilder = new BcPBESecretKeyEncryptorBuilder(
        PGPEncryptedData.AES_256,
        new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256)
    );
    secretKeyEncryptor = encryptorBuilder.build(request.getPassword().toCharArray());
} -- the builder overload used is (int, PGPDigestCalculator); bytecode of bcpg-jdk18on 1.87 shows this constructor defaults s2kCount to 96 (bipush 96), i.e. RFC 4880 encoded count 0x60 ->
- Fix: see commit `4a579a0` — Set the S2K work factor explicitly instead of accepting the library default, e.g. new BcPBESecretKeyEncryptorBuilder(PGPEncryptedData.AES_256, sha256Calc, 0xC0) (encoded count 0xC0 -> 4,194,304 octets hashed, roughly GnuPG-class cost; the value is stored in the S2K field so existing keys remain decr
- Status: **Fixed in 4a579a0** (regression test included)

### [LOW] ABUSE-001 — No application-level size limit on JSON request bodies for /api/generate and /api/generate/ssh

- Location: src/main/java/com/keyjolt/controller/KeyController.java:123-127; src/main/resources/application.properties:1-46; src/main/java/com/keyjolt/model/KeyRequest.java:36-38; src/main/java/com/keyjolt/controller/KeyController.java:151-154; src/main/resources/templates/index.html:155-156
- CWE: CWE-400 | OWASP: A05:2021
- Verification: verified **downgraded**, final severity low
- Description/evidence: @PostMapping("/api/generate") ... @Valid @RequestBody KeyRequest request ... // application.properties only sets spring.servlet.multipart.max-file-size/max-request-size (multipart only). No server.tomcat.max-swallow-size, max-http-*-size, codec max-in-memory-size, or any JSON body cap is configured anywhere in the repo.
- Fix: see commit `0354e3b` — Add an explicit app-level cap for JSON APIs, e.g. server.tomcat.max-swallow-size=1MB plus a servlet filter or a Jackson HttpMessageConverter wrapper that rejects Content-Length over ~64 KB (the KeyRequest/SshKeyRequest payloads are a few hundred bytes), and document client_max_body_size 64k in the D
- Status: **Fixed in 0354e3b** (regression test included)

### [LOW] ABUSE-003 — Hourly bucket eviction resets the hourly quota of partially-used buckets, inflating the effective per-IP limit by ~50%

- Location: src/main/java/com/keyjolt/controller/KeyController.java:405-431; src/main/java/com/keyjolt/controller/KeyController.java:385-391
- CWE: CWE-307 | OWASP: A04:2021
- Verification: verified **confirmed**
- Description/evidence: @Scheduled(fixedRate = 3600000) public void evictStaleBuckets() { long full = Math.min(requestsPerHour, burstCapacity); // = 5 ... if (entry.getValue().getAvailableTokens() >= full) { it.remove(); } } // getBucket() then recreates a fresh 10/hour bucket via computeIfAbsent on the next request
- Fix: see commit `066236c` — Track last-use timestamps per bucket and only evict entries idle for >= the full refill window (e.g. 60+ minutes since the last consumed token), or evict based on the hourly bandwidth alone (getAvailableTokens() >= requestsPerHour) rather than min(hourly, burst).
- Status: **Fixed in 066236c** (regression test included)

### [LOW] ABUSE-005 — /api/validate, /download/** and /healthz are exempt from all rate limiting; /api/validate runs bean validation on attacker-controlled strings of proxy-limited size only

- Location: src/main/java/com/keyjolt/controller/KeyController.java:306-330; DEPLOYMENT.md:90-97; src/main/java/com/keyjolt/controller/KeyController.java:305-333; src/main/java/com/keyjolt/config/SecurityConfig.java:42-46
- CWE: CWE-770 | OWASP: A04:2021
- Verification: verified **confirmed**
- Description/evidence: @PostMapping("/api/validate") public ResponseEntity<Map<String, Object>> validateField(@RequestParam String field, @RequestParam String value) { String message = switch (field) { case "name", "email" -> violations(KeyRequest.class, field, value); ... // no getBucket/tryConsume anywhere in the method; the documented nginx vhost contains no limit_req either
- Fix: see commit `fb8491e` — Apply the same per-IP bucket (or a cheaper shared bucket with a higher cap) to /api/validate and to /download/**, and add a server-side length guard on the `value` parameter (e.g. reject values > 200 chars - all validated fields are <= 256). Document an nginx limit_req zone in DEPLOYMENT.md as outer
- Status: **Fixed in fb8491e** (regression test included)

### [LOW] CICD-001 — Trivy gate only blocks fixable CRITICAL findings; fixable HIGH and unfixed CRITICAL/HIGH never fail the build

- Location: .github/workflows/ci.yml:100-136
- CWE: CWE-693 | OWASP: A06:2021
- Verification: verified **confirmed**
- Description/evidence: trivy --severity CRITICAL,HIGH --ignore-unfixed --format json --output /out/fixable.json
...
if [ "$HIGH" -gt 0 ]; then
  echo "::warning::$HIGH fixable HIGH finding(s); see the job summary"
fi
if [ "$CRIT" -gt 0 ]; then
  echo "::error::$CRIT fixable CRITICAL finding(s); see the job summary"
  exit 1
fi
- Fix: see commit `78136ad` — Tighten the gate in ci.yml: fail the build when fixable HIGH > 0 as well as fixable CRITICAL (change the HIGH branch from ::warning: to exit 1), and add a second non-gating summary of unfixed CRITICAL/HIGH so they are at least visible in the job summary. Alternatively keep HIGH as a warning but requ
- Status: **Fixed in 78136ad** (regression test included)

### [LOW] CICD-002 — Trivy scanner binary pinned to a single image digest with no automated update path

- Location: .github/workflows/ci.yml:87-88
- CWE: CWE-1104 | OWASP: A06:2021
- Verification: verified **confirmed**
- Description/evidence: env:
  TRIVY_IMAGE: aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
- Fix: see commit `012e497` — Add a scheduled workflow (e.g. monthly) or a manual checklist step that verifies the current aquasec/trivy image digest, updates TRIVY_IMAGE, and records the change; or document the intended bump cadence next to the env var so the pin is visibly maintained.
- Status: **Fixed in 012e497** (regression test included)

### [LOW] CRYPTO-002 — Generated PGP keys advertise SHA-1 as second-preferred hash algorithm and deprecated CAST5/3DES as symmetric preferences

- Location: src/main/java/com/keyjolt/service/PgpKeyService.java:44-58
- CWE: CWE-327 | OWASP: A02:2021
- Verification: verified **confirmed**
- Description/evidence: private static final int[] PREFERRED_HASH_ALGORITHMS = {
    HashAlgorithmTags.SHA256,
    HashAlgorithmTags.SHA1,   // ranked second, above SHA384/SHA512
    HashAlgorithmTags.SHA384,
    HashAlgorithmTags.SHA512,
    HashAlgorithmTags.SHA224
};
private static final int[] PREFERRED_SYMMETRIC_ALGORITHMS = {
    SymmetricKeyAlgorithmTags.AES_256, ..., SymmetricKeyAlgorithmTags.CAST5,
    SymmetricKeyAlgorithmTags.TRIPLE_DES
};
- Fix: see commit `226672f` — Reduce PREFERRED_HASH_ALGORITHMS to {SHA256, SHA384, SHA512} and PREFERRED_SYMMETRIC_ALGORITHMS to {AES_256, AES_192, AES_128}. The AES-256-first ordering, SHA-256 self-signature and FEATURE_MODIFICATION_DETECTION stay as they are.
- Status: **Fixed in 226672f** (regression test included)

### [LOW] CRYPTO-003 — PGP generation never surfaces the v4 key fingerprint; users are left with only the 64-bit key ID for verification

- Location: src/main/java/com/keyjolt/service/PgpKeyService.java:131-132; src/main/java/com/keyjolt/controller/KeyController.java:186-190
- CWE: CWE-345 | OWASP: A07:2021
- Verification: verified **confirmed**
- Description/evidence: // PgpKeyService: only the 64-bit key ID is produced
String keyId = Long.toHexString(publicKeyRing.getPublicKey().getKeyID()).toUpperCase();
// KeyController: PGP response carries only the key ID...
return ResponseEntity.ok(KeyResponse.success("Keys generated successfully! ...", pgpKeys.getKeyId(), files));
// ...while KeyResponse.fingerprint is only set in the SSH-only path (response.setFingerprint(sshKeys.getFingerprint())). No v4 fingerprint is computed, returned or displayed for PGP keys anywhere in src/main.
- Fix: see commit `41b8bd4` — Compute and expose the full v4 fingerprint for PGP keys alongside the key ID: hex-encode publicKeyRing.getPublicKey().getFingerprint() (20 bytes SHA-1 fingerprint, or the SHA-256 fingerprint as modern GnuPG displays), add it to KeyResponse (a field already exists and is populated in SSH mode) and sh
- Status: **Fixed in 41b8bd4** (regression test included)

### [LOW] KEYLIFE-001 — Full exception (with stack trace) logged on generation failure can leak the download token and user email via java.nio path-bearing exception messages

- Location: src/main/java/com/keyjolt/controller/KeyController.java:192-195; src/main/java/com/keyjolt/controller/KeyController.java:258-261; src/main/java/com/keyjolt/util/FileUtils.java:176-179
- CWE: CWE-532 | OWASP: A09:2021
- Verification: verified **downgraded**, final severity low
- Description/evidence: KeyController.java:193  logger.error("Failed to generate keys", e);   // full exception incl. message
KeyController.java:259  logger.error("Failed to generate SSH keys", e);
FileUtils.java:177     // exception class only: its message contains the file path
                       logger.error("Failed to delete a key file: {}", e.getClass().getSimpleName());
- Fix: see commit `e0b3dbc` — In KeyController's two catch blocks, log the exception the way FileUtils does: logger.error("Failed to generate keys: {}", e.getClass().getSimpleName()) plus a stack trace only after confirming the message is path-free (or wrap and strip the message). Keep the 500 response generic as it already is.
- Status: **Fixed in e0b3dbc** (regression test included)

### [LOW] KEYLIFE-004 — Download URLs embed the user's email address in the file name, so PII is recorded in reverse-proxy/CDN access logs and browser history even though the app redacts its own logs

- Location: src/main/java/com/keyjolt/service/PgpKeyService.java:138-143; src/main/java/com/keyjolt/controller/KeyController.java:340-346; src/main/java/com/keyjolt/config/RequestLoggingFilter.java:30-33
- CWE: CWE-200 | OWASP: A02:2021
- Verification: verified **confirmed**
- Description/evidence: PgpKeyService.java:138-139  String baseFilename = String.format("%s_%s", request.getSanitizedEmail(), request.getSanitizedName());
PgpKeyService.java:143             String privateKeyFilename = String.format("%s_seckey_%s.asc", baseFilename, keyId);
KeyController.java:343  "/download/" + requestDir + "/" + file.getName(),   // e.g. /download/<token>/test_example.com_Test_User_seckey_ABC.asc
RequestLoggingFilter.java:31  return uri.startsWith("/download/") ? "/download/<redacted>" : uri;  // only the app's own log
- Fix: see commit `5ee9360` — Use opaque download file names (e.g. pgp_public.asc / pgp_private.asc / id_ed25519) keyed by the random token, and keep the descriptive email-based name only in the Content-Disposition header of the download response; or map an opaque per-file name to the descriptive name at download time.
- Status: **Fixed in 5ee9360** (regression test included)

### [LOW] REPO-001 — Commit message publicly discloses a live-credential leak in a private 'mailserver' repo and internal host details

- Location: .git:commit 30e475abc3726cf1208b1eb3e2fd00d8b34a8cd5 (message)
- CWE: CWE-200 | OWASP: A05:2021
- Verification: verified **downgraded**, final severity low
- Description/evidence: chore: track pm2 ecosystem config; ignore dated .bak snapshots\n\n... it existed solely in the working tree on the app host. ...\n... which is precisely how four files carrying a live credential stayed tracked in the mailserver repo for ten months. The existing .bak here is a pre-/healthz snapshot with no secrets in it; it is left on disk ...
- Recommended fix: Rewrite the commit message (git filter-repo --replace-message or a history rewrite plus force-push and tag re-signing) to remove the mailserver incident narrative and the host name; keep only the neutral 'ignore *.bak and *.bak.*' rationale. Document the lesson in a private runbook instead.
- Status: **Deferred** — The disclosure lives in a published commit message in git history. Removing it would require a history rewrite plus force-push of a public repo and re-signing of tags, which this audit forbids. The referenced credential belongs to a private sibling repository; the message discloses an incident narrative and internal names, not the credential itself. Residual risk accepted; nothing further can be done from the repo.

### [LOW] REPO-002 — Tracked pm2 config leaks internal username, home-directory layout and log paths

- Location: ecosystem.config.cjs:5-21; src/main/java/com/keyjolt/config/SecurityConfig.java:23; .git:author/committer identity of most commits (the operator's git identity, already public in the commit metadata); src/test/java/com/keyjolt/controller/KeyControllerTest.java:192, 205; src/test/java/com/keyjolt/service/SshKeyServiceTest.java:65, 79
- CWE: CWE-200 | OWASP: A05:2021
- Verification: verified **confirmed**
- Description/evidence: script: '/usr/lib/jvm/java-17-openjdk-arm64/bin/java',\n  args: '-jar ~/projects/KeyJolt/target/keyjolt-1.3.2.jar --app.trusted-proxy=true',\n  cwd: '~/projects/KeyJolt',\n  ...\n  out_file: '~/logs/keyjolt-out.log',\n  error_file: '~/logs/keyjolt-err.log',
- Fix: see commit `536cda5` — Make the pm2 config environment-relative: use process.env.HOME or a KEYJOLT_HOME variable for cwd/args/log files, and name log files 'keyjolt-out.log' relative to a pm2-relative dir. Keep an example with generic /opt/keyjolt paths in DEPLOYMENT.md (which already does this).
- Status: **Fixed in 536cda5** (regression test included)

### [LOW] REPO-004 — Three release tags (v1.1.2, v1.1.3, v1.1.4) are annotated but not signed

- Location: .git:refs/tags/v1.1.2, refs/tags/v1.1.3, refs/tags/v1.1.4
- CWE: CWE-345 | OWASP: A08:2021
- Verification: verified **confirmed**
- Description/evidence: git cat-file -p v1.1.2 -> object 1e1925d.../type commit/tag v1.1.2/tagger 0xWulf .../KeyJolt v1.1.2 - temp dir self-healing ... (no gpgsig block; grep -c 'BEGIN PGP SIGNATURE' returns 0 for v1.1.2, v1.1.3, v1.1.4, 1 for the other tags)
- Recommended fix: Delete and re-create the three tags locally against the same commits with 'git tag -s' using the existing signing key (e.g. the key whose short ID appears in commit d1ee2d9), and force-update the refs on GitHub; consumers of historical tags are unaffected by the re-sign.
- Status: **Deferred** — Re-signing the three historical tags would delete and re-create published tag objects (a tag move/rewrite of public history), which this audit forbids. All tags from v1.2.0 onward are signed; future releases continue to be signed.

### [LOW] WEB-002 — PGP password field lacks autocomplete="new-password" (inconsistent with the SSH passphrase field)

- Location: src/main/resources/templates/index.html:155-156; src/main/resources/templates/index.html:207-208
- CWE: CWE-524 | OWASP: A07:2021
- Verification: verified **confirmed**
- Description/evidence: <input type="password" id="password" name="password" class="form-input"
       placeholder="Enter a strong password (optional)" aria-describedby="passwordError">  <!-- no autocomplete -->
<!-- contrast: the SSH passphrase field -->
<input type="password" id="sshPassphrase" ... autocomplete="new-password" ...>
- Fix: see commit `8174699` — Add autocomplete="new-password" to the #password input at index.html line 155, matching the #sshPassphrase field. One-line change, no functional impact.
- Status: **Fixed in 8174699** (regression test included)

### [INFO] ABUSE-007 — No explicit slow-client and connection-limit hardening is pinned; the service relies on stock Tomcat defaults behind nginx buffering

- Location: src/main/resources/application.properties:1-9
- CWE: CWE-400 | OWASP: A05:2021
- Verification: verified **confirmed**
- Description/evidence: // application.properties sets only server.port and server.address; no server.tomcat.* (connection-timeout, max-connections, threads.max, accept-count, keep-alive) or server.shutdown config is present anywhere in the repo
- Recommended fix: Pin the Tomcat floor explicitly in application.properties, e.g. server.tomcat.connection-timeout=20s, server.tomcat.max-connections=1000, server.tomcat.threads.max=100, and keep nginx request buffering on; this makes the slow-client posture independent of upstream proxy tuning.
- Status: **Deferred** — No explicit slow-client/connection-limit hardening beyond stock Tomcat defaults (which already include header timeouts and connection caps). Documented posture; revisit if abuse is observed.

### [INFO] CICD-003 — No SBOM is produced or published (known gap, planned)

- Location: .github/workflows/ci.yml:47-53
- CWE: CWE-693 | OWASP: A06:2021
- Verification: verified **confirmed**
- Description/evidence: - name: Upload JAR
  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  with:
    name: keyjolt-jar
    path: target/keyjolt-*.jar
- Recommended fix: When the planned SBOM work lands: add cyclonedx-maven-plugin (or Trivy --format cyclonedx against the JAR) to the build or dependency-scan job and attach the SBOM to the build artifact / future release.
- Status: **Deferred — addressed by the companion release PR** — A CycloneDX SBOM is added to the build and the release assets in the v1.4.0 release PR; recorded here as info because it was a planned, not audit-discovered, gap.

### [INFO] CICD-004 — No release workflow: builds on main are release candidates but nothing tags, signs or publishes them (planned)

- Location: .github/workflows/ci.yml:11-14
- CWE: CWE-693 | OWASP: A06:2021
- Verification: verified **confirmed**
- Description/evidence: # PR runs replace each other; runs on main always finish (each is a release candidate).
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
- Recommended fix: When the planned release workflow lands: run it only on tags, generate the JAR once, attach it to a GitHub Release with a checksum, sign it (e.g. cosign) and export the SBOM; keep permissions: contents: write scoped to that workflow only.
- Status: **Deferred — addressed by the companion release PR** — A tag-driven release workflow (attested assets) is added in the v1.4.0 release PR; recorded here as info because it was a planned gap.

### [INFO] INPUT-003 — /api/validate reports valid=true for any unrecognized field name and does not cover passphrase, keyType or encryptionStrength

- Location: src/main/java/com/keyjolt/controller/KeyController.java:314-327
- CWE: CWE-20 | OWASP: A04:2021
- Verification: verified **confirmed**
- Description/evidence:     String message = switch (field) {
        case "name", "email" -> violations(KeyRequest.class, field, value);
        case "comment" -> violations(SshKeyRequest.class, field, value);
        case "keyExpiry" -> { ... }
        case "password" -> value.isEmpty() || value.length() >= 8 ? "" : "Password must be at least 8 characters";
        default -> "";   // -> returned as valid=true
    };
    return ResponseEntity.ok(Map.of("valid", message.isEmpty(), "message", message));
- Recommended fix: Return 400 for unknown field names instead of default -> "", and either add explicit cases for passphrase (min 8 / max 256) and keyType, or document the endpoint as covering only the five modelled fields.
- Status: **Deferred** — /api/validate answers valid=true for unknown field names and does not cover passphrase/keyType fields. Minor oracle imprecision; the fields it does cover enforce the real bean rules. Now rate-limited (ABUSE-005).

### [INFO] INPUT-004 — Unknown JSON properties on /api/generate* are silently ignored (Spring Boot/Jackson default), not rejected

- Location: src/main/java/com/keyjolt/model/KeyRequest.java:44-46; src/main/resources/application.properties:1-50
- CWE: CWE-20 | OWASP: A04:2021
- Verification: verified **confirmed**
- Description/evidence: KeyRequest.java:
    // Jackson 3 (Spring Boot 4) sees constructor parameter names and would bind
    // JSON through the all-args constructor, turning omitted fields into null
    // (400 for the boolean, lost defaults). Bind through setters instead.
    @JsonCreator
    public KeyRequest() {}

application.properties contains no spring.jackson.* / JsonMapper customization at all, so the Spring Boot auto-configured mapper (jackson-databind 3.1.7, spring-boot-jackson 4.1.2 in the built artifact) is used with its default of tolerating unknown properties. The @JsonCreator no-arg constructor plus 
- Recommended fix: Fail closed on the JSON contract: register a Jackson 3 JsonMapper customization (or @JsonIgnoreProperties(ignoreUnknown=false) on KeyRequest and SshKeyRequest) so unknown fields produce a 400. This is defence-in-depth; current validation already neutralises any value an attacker could smuggle in a k
- Status: **Deferred** — Unknown JSON properties are ignored (framework default). Strict fail-on-unknown would be a breaking API change for existing clients; deferred as a decision.

### [INFO] INPUT-005 — @Email accepts RFC 5322 quoted local parts containing angle brackets, spaces and quotes, which flow verbatim into PGP user IDs and SSH key comments

- Location: src/main/java/com/keyjolt/model/KeyRequest.java:13-16; src/main/java/com/keyjolt/service/PgpKeyService.java:82-82; src/main/java/com/keyjolt/service/SshKeyService.java:41-44
- CWE: CWE-74 | OWASP: A03:2021
- Verification: verified **confirmed**
- Description/evidence: KeyRequest.java: email is only @NotBlank/@Email/@Size(max=100).
PgpKeyService.java line 82:
    String userId = String.format("%s <%s>", request.getName(), request.getEmail());
SshKeyService.java lines 41-44 (combined mode, comment = raw email):
    return write(keyPair, request.getEmail(), ...);

Verified from the artifact's hibernate-validator-9.1.5.Final.jar (AbstractEmailValidator): the local-part pattern is (?:[a-z0-9!#$%&'*+/=?^_`{|}~-]+|"(?:[a-z0-9!#$%&'*.(),<>\[\]:; @+/=?^_`{|}~-]|\\\\|\\")+")..., i.e. a quoted local part may contain '<', '>', '()', '[]', ':', ';', spaces and further '
- Recommended fix: Add a defensive @Pattern on KeyRequest.email, e.g. ^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ (mirroring the client-side check in script.js isValidEmail), so quotes, angle brackets and spaces can never reach a PGP UID or an SSH comment. Update /api/validate accordingly (it already delegates to 
- Status: **Deferred** — The @Email rule accepts RFC 5322 quoted local parts; such addresses still pass through the same sanitized file-name and UID charset gates on the generation path. Cosmetic widening of the accepted set; no injection (verified).

### [INFO] KEYLIFE-002 — Armored PGP private key retained as an immutable Java String in PgpKeyPair after it has been written to disk (getter never used by the controller)

- Location: src/main/java/com/keyjolt/service/PgpKeyService.java:151; src/main/java/com/keyjolt/service/PgpKeyService.java:174-196
- CWE: CWE-316 | OWASP: A02:2021
- Verification: verified **downgraded**, final severity info
- Description/evidence: PgpKeyService.java:151  return new PgpKeyPair(keyId, publicKeyFile, privateKeyFile, publicKeyArmored, privateKeyArmored);
PgpKeyService.java:178  private final String privateKeyContent;
PgpKeyService.java:194  public String getPrivateKeyContent() { return privateKeyContent; }
// grep over src/main: getPrivateKeyContent() is never called; KeyController only uses getKeyId()/file getters.
// Contrast SshKeyService: 'Result of an SSH key generation. Holds no private key material in memory.' and Arrays.fill(privateBytes, (byte) 0);
- Recommended fix: Drop privateKeyContent from PgpKeyPair (and stop returning it from generateKeyPair), matching the SSH service's design; export the armored bytes via a ByteArrayOutputStream that the caller can zero, or write directly to the target file via a streaming ArmoredOutputStream so the key never exists as a
- Status: **Fixed in 1.4.1 (2026-12-06, #47)** — `PgpKeyPair` no longer holds the armored private key; key rings are exported as bytes and the private key bytes and export buffer are zeroed after the 0600 file is written. Original deferral reason: The armored PGP private key is briefly held in an immutable String after being written; exploitation requires a heap/core dump, i.e. already full host compromise. Code-hygiene follow-up for the SSH path parity.

### [INFO] KEYLIFE-003 — Log files are created with umask-default permissions (typically 0644) - no restrictive filePermissions on the logback appenders

- Location: src/main/resources/logback-spring.xml:4-17
- CWE: CWE-732 | OWASP: A05:2021
- Verification: verified **downgraded**, final severity info
- Description/evidence: <appender name="FILE" class="ch.qos.logback.core.rolling.RollingFileAppender">
    <file>${LOG_DIR}/keyjolt.log</file>
    <!-- no <filePermissions> / <dirPermissions> configuration -->
</appender>
- Recommended fix: Logback 1.5.13+ (shipped with Spring Boot 4.x) supports <filePermissions>rw-------</filePermissions> and <dirPermissions>rwx------</dirPermissions> on FileAppender/RollingFileAppender; set them in logback-spring.xml, and/or run the service with umask 0027 in the systemd unit.
- Status: **Deferred** — Log files use umask-default permissions (0644 on a default umask); the documented deployment is a single-operator host, so no other local user can read them. A restrictive logback permission setting is a follow-up.

### [INFO] KEYLIFE-005 — secureDelete is a single-pass in-place overwrite, which is only best-effort erasure on SSD/COW/journaling storage

- Location: src/main/java/com/keyjolt/util/FileUtils.java:203-240
- CWE: CWE-212 | OWASP: A02:2021
- Verification: verified **confirmed**
- Description/evidence: try (RandomAccessFile raf = new RandomAccessFile(file, "rws")) {
    byte[] data = new byte[1024];
    for (long pos = 0; pos < length; pos += data.length) {
        SECURE_RANDOM.nextBytes(data);
        raf.seek(pos); raf.write(data, 0, writeLength);
    }
    raf.getFD().sync();
}
if (!file.delete()) { throw new IOException("Failed to delete file"); }
- Recommended fix: Keep the overwrite but document it as best-effort, and consider configuring the key temp dir on a tmpfs (the app already supports app.temp-dir), making the overwrite redundant and the guarantee explicit.
- Status: **Deferred** — secureDelete is a single-pass in-place overwrite: best-effort on SSD/COW storage by nature of the media. Acceptable for a 5-minute temp-dir design; documented.

### [INFO] KEYLIFE-006 — On non-POSIX filesystems secret key files are created with umask-default permissions, and non-secret files always are

- Location: src/main/java/com/keyjolt/util/FileUtils.java:118-127; src/main/java/com/keyjolt/util/FileUtils.java:89-96
- CWE: CWE-732 | OWASP: A05:2021
- Verification: verified **confirmed**
- Description/evidence: if (secret && isPosix()) {
    Files.deleteIfExists(filePath);
    Files.createFile(filePath, PosixFilePermissions.asFileAttribute(OWNER_RW)); // 0600
}
Files.write(filePath, content);   // secret=false, or any non-POSIX fs: umask-default perms
// non-POSIX branch of newRequestDir(): Files.createDirectory(dir); // no restriction
- Recommended fix: Apply the 0600 attribute to every written file (public keys too) and fall back to java.io.File.setReadable/Writable/Executable(false, ...) for the non-POSIX path, so file modes never depend on the umask or the parent directory.
- Status: **Deferred** — On non-POSIX filesystems file modes fall back to umask defaults; the deployment target is Linux/POSIX where 0700/0600 are set and tested. Portability note only.

### [INFO] REPO-006 — Initial commits embed externally hosted Replit build-screenshot URLs in commit messages

- Location: .git:commit 3bd7ace (initial) and one other early commit message
- CWE: CWE-200 | OWASP: A05:2021
- Verification: verified **confirmed**
- Description/evidence: Replit-Commit-Screenshot-Url: https://storage.googleapis.com/screenshot-production-us-central1/819f4256-.../d533d41f-....jpg (two distinct URLs appear across early commit messages)
- Recommended fix: No code change needed. Optionally ask Replit/the bucket owner to remove those objects, or strip the Replit-Commit-* trailer lines via the same history rewrite used for REPO-001.
- Status: **Deferred** — Early commit messages embed third-party screenshot-hosting URLs. History rewrite forbidden; links are to a public third-party service and leak nothing about the deployment.

### [INFO] TOKEN-001 — Download path resolution follows symlinks while cleanup code deliberately does not

- Location: src/main/java/com/keyjolt/util/FileUtils.java:143-157; src/main/java/com/keyjolt/controller/KeyController.java:276-297
- CWE: CWE-59 | OWASP: A01:2021
- Verification: verified **confirmed**
- Description/evidence: FileUtils.resolveDownloadPath validates only lexically:
    Path dir = base.resolve(requestDir).normalize();
    Path file = dir.resolve(filename).normalize();
    if (!base.equals(dir.getParent()) || !dir.equals(file.getParent())) { return null; }

KeyController.downloadFile then serves the path with APIs that follow symlinks:
    if (!Files.exists(filePath)) { ... }            // follows symlinks
    Resource fileResource = new UrlResource(filePath.toUri());  // follows symlinks

The cleanup code shows the intended hardening standard is link-safe:
    if (Files.isRegularFile(entry, LinkOptio
- Recommended fix: In resolveDownloadPath, after the existing lexical checks, reject any non-regular final component: if (Files.exists(filePath, LinkOption.NOFOLLOW_LINKS) is false or Files.isSymbolicLink(filePath) is true, return null. Equivalently require Files.isRegularFile(filePath, LinkOption.NOFOLLOW_LINKS) in d
- Status: **Deferred** — Defence-in-depth only: download path resolution follows symlinks while cleanup deliberately does not. The 0700 app-owned temp dir means only the app user can place entries; a NOFOLLOW-hardened read is a small follow-up.

### [INFO] WEB-001 — CSP allows 'unsafe-inline' for styles although the app ships no inline styles

- Location: src/main/java/com/keyjolt/config/SecurityConfig.java:62-63; src/main/resources/static/js/script.js:301-302
- CWE: CWE-693 | OWASP: A05:2021
- Verification: verified **downgraded**, final severity info
- Description/evidence: .contentSecurityPolicy(csp -> csp
    .policyDirectives("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'"))
// script.js (only style usage in the app, CSSOM is not blocked by style-src):
tooltip.style.left = left + 'px';
tooltip.style.top = top + 'px';
- Recommended fix: Remove 'unsafe-inline' from style-src so the directive reads style-src 'self'. Re-run the UI (modals, tooltips, download cards) to confirm nothing regresses; the only dynamic styling is CSSOM (tooltip.style.left/top), which is unaffected. Add a test mirroring the existing cspDoesNotAllowInlineScript
- Status: **Deferred** — CSP style-src allows unsafe-inline although no inline styles exist today. Tightening is allowed only with green e2e; deferred as a designated hardening item for a focused pass.

### [INFO] WEB-003 — About modal publishes exact Spring Boot and Java runtime versions on the homepage

- Location: src/main/java/com/keyjolt/controller/KeyController.java:113-116; src/main/resources/templates/index.html:330-331
- CWE: CWE-200 | OWASP: A05:2021
- Verification: verified **confirmed**
- Description/evidence: model.addAttribute("springBootVersion", org.springframework.boot.SpringBootVersion.getVersion());
model.addAttribute("javaVersion", Runtime.version().feature());
<!-- index.html Tech Stack -->
<li><strong>Backend:</strong> Spring Boot <span th:text="${springBootVersion}">4.1.2</span>, Java <span th:text="${javaVersion}">17</span>, ...
- Recommended fix: Optional: round the displayed values (e.g. 'Spring Boot 4.x, Java 17+') or drop the runtime-major lookup from the page. Keep /healthz as-is (already minimal).
- Status: **Deferred** — Deliberate transparency: the About modal shows the runtime versions, which are public in the repository anyway. No exploit path.

### [INFO] WEB-004 — CSRF protection is disabled - assessed as acceptable for this stateless, cookieless, unauthenticated API (review note, no vulnerability)

- Location: src/main/java/com/keyjolt/config/SecurityConfig.java:28-32
- CWE: CWE-352 | OWASP: A01:2021
- Verification: verified **confirmed**
- Description/evidence: // CSRF disabled: the app is fully stateless (no cookies/sessions), uses
// JSON APIs with Content-Type checks, and authenticates via rate-limit only.
http
    .cors(Customizer.withDefaults())
    .csrf(csrf -> csrf.disable())
- Recommended fix: No change required. Keep the in-code comment explaining the rationale, and keep CORS restricted (allowed methods GET/POST, allowed headers Content-Type/Accept, allowCredentials=false) so the stateless stance stays true.
- Status: **Deferred** — Reviewed and assessed acceptable: the app is stateless, cookieless and unauthenticated; there is no session or cookie for a CSRF attack to ride on. Recorded as a review note.

## 5. Route / endpoint access matrix

| Method | Path | Auth required | Authorization check | Notes |
|--------|------|---------------|---------------------|-------|
| GET | `/` | none | n/a | Thymeleaf index, model attributes only |
| POST | `/api/generate` | none | per-IP rate limit (10/h, burst 5), 64 KB body cap, bean validation, generation semaphore | PGP (+optional SSH) |
| POST | `/api/generate/ssh` | none | same | SSH-only; RSA takes a generation slot |
| POST | `/api/validate` | none | lighter per-IP rate limit (120/h, burst 60), 256-char value cap | bean-validation oracle only |
| GET | `/download/{token}/{file}` | none | 128-bit token dir name, path containment, file-name charset gate | `Cache-Control: no-store`; 5-min TTL |
| GET | `/healthz` | none | n/a | fixed payload, no versions |
| GET | static assets, robots, sitemap | none | n/a | cacheable, versioned URLs |
| * | anything else | — | Spring Security deny-all → 403 | logged |

## 6. Dependency summary

No vulnerable package versions were confirmed. Trivy (CI image `aquasec/trivy:0.76.1`, same flags as CI) on the built 1.3.2 JAR: **0 fixable CRITICAL, 0 fixable HIGH**. The upgrade to Spring Boot 4.2.0 / bucket4j 8.23.0 and remaining Dependabot bumps are handled in the companion release PR, not here. No advisories against bcprov/bcpg 1.87, sshd-common 2.20.1 or bucket4j 8.22.0 were confirmed by verification.

## 7. Positive observations

- OS-backed `SecureRandom` for all randomness: key generation, RSA primes, download tokens (128-bit).
- Per-request `0700` directories and `0600` secret files, secure overwrite, 5-minute TTL, startup purge and `@PreDestroy` shutdown cleanup — all covered by tests.
- Download path resolution constrains both the token (32-hex pattern) and the file name (`[A-Za-z0-9@._+-]{1,200}`), blocking traversal and header injection; downloads are `no-store`.
- No key material, passphrase, token or user email in logs: `LogPrivacyTest` enforces it, and this PR closes the last two gaps (full-exception logging, PII in file names).
- Bean validation on every request DTO with a whole-string pattern that blocks newline/control-char injection into PGP UIDs and SSH comments (regression-tested).
- Frontend renders via `textContent` only; no `innerHTML`, no inline scripts, no third-party origins; CSP `script-src 'self'`.
- CI supply chain: all actions SHA-pinned, `persist-credentials: false`, least-privilege permissions, no `pull_request_target`, digest-pinned Trivy, Dependabot on all three ecosystems.

## 8. Recommendations beyond this PR

- Reverse proxy: restore real client IPs from the CDN (manual action, ABUSE-002; already in place in production, now documented in DEPLOYMENT.md) and consider an `nginx limit_req` zone as outer defence.
- Revisit CSP `style-src` (remove `unsafe-inline`) in a focused pass with e2e evidence (WEB-001).
- Consider strict unknown-JSON-property rejection once API consumers are known (INPUT-004).
- Consider a NOFOLLOW-hardened download read for full parity with the cleanup code (TOKEN-001).

## 9. Out-of-scope observations

- Git commit **author/committer identity** in history discloses the operator's handle; history is not rewritten (see REPO-001/REPO-004 for the policy).
- The `/download` endpoint intentionally serves a file repeatedly for 5 minutes per token; flagged by one agent and confirmed as documented design, not a finding.

## Appendix A — Rejected findings

None. The verification agent rejected 0 findings and downgraded 6 (recorded inline in §4: ABUSE-001, KEYLIFE-001 and REPO-001 to low; KEYLIFE-002, KEYLIFE-003 and WEB-001 to info).

## Appendix B — Raw tool output summary

- `mvn -B verify` at `80b04f7`: 109 tests, 0 failures; JaCoCo line gate met (89.5%); SpotBugs 0.
- Trivy JAR scan (CI image and flags): 0 fixable CRITICAL, 0 fixable HIGH.
- Full-history credential scan (all objects): no secrets, no key material; `.gitignore` covers env, key, log and build artifacts.
- Branch diff credential scan after fixes: clean.

---

**Severity table (reconciles with §4 headings, fix commits and the PR title):**

| | Found (raw) | Confirmed (deduped) | Fixed | Deferred | Rejected |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 2 | 1 | 1 | 0 |
| Low | 18 | 13 | 11 | 2 | 0 |
| Info | 13 | 15 | 0 | 15 | 0 |
| **Total** | **36** | **30** | **12** | **18** | **0** |
