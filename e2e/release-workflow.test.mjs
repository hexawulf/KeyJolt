// Release workflow contract test (node --test). Asserts the contract of
// .github/workflows/release.yml without running it; the A3 release dry run
// executes the same asset steps locally, and the tagged run publishes.
//
// Contract (v1.4.0 Tier S+):
//  - triggers only on v* tags, never on branches
//  - workflow-level contents: read; job-level contents/id-token/attestations: write
//  - every checkout pins persist-credentials: false
//  - every action is SHA-pinned (no floating @v tags)
//  - runs the full Maven verify gate on JDK 17 (same setup-java pin as CI)
//  - checks pom version == tag before publishing anything
//  - runs the same Trivy JAR gate as CI and fails on fixable CRITICAL or HIGH
//  - assets: keyjolt-<tag>.jar, keyjolt-<tag>-sbom.cdx.json, SHA256SUMS
//  - rejects .env*, *.bak* and git-untracked application-*.properties in the JAR
//  - notes come from the CHANGELOG section of the version and must be non-empty
//  - attests the assets, and publishes with gh release create --verify-tag
//    and the title "KeyJolt <version>" (never by hand)
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const wf = readFileSync(path.join(here, '..', '.github', 'workflows', 'release.yml'), 'utf8');

test('triggers only on v* tags', () => {
  assert.ok(/on:\s*\n\s*push:\s*\n\s*tags:\s*\["v\*"\]/.test(wf), 'push tags v* only');
  assert.ok(!/pull_request/.test(wf), 'no pull_request trigger');
});

test('least privilege: workflow read, job write + id-token + attestations', () => {
  const wfPerms = wf.split('jobs:')[0];
  assert.ok(/permissions:\s*\n\s*contents:\s*read/.test(wfPerms), 'workflow contents: read');
  const job = wf.split('jobs:')[1];
  assert.match(job, /contents:\s*write/);
  assert.match(job, /id-token:\s*write/);
  assert.match(job, /attestations:\s*write/);
});

test('checkouts do not keep credentials', () => {
  const uses = wf.split('actions/checkout')[1] ?? '';
  assert.ok(uses.includes('persist-credentials: false'), 'checkout persists no credentials');
  assert.ok(!/persist-credentials:\s*true/.test(wf), 'no persist-credentials: true');
});

test('every action is SHA-pinned', () => {
  const actions = [...wf.matchAll(/uses:\s*(\S+)@(\S+)/g)].map(m => m[2]);
  assert.ok(actions.length >= 3, `found ${actions.length} uses`);
  for (const ref of actions) {
    assert.match(ref, /^[0-9a-f]{40}( # .+)?$/, `SHA-pinned: ${ref}`);
  }
});

test('full Maven verify gate on JDK 17 with the CI setup-java pin', () => {
  assert.match(wf, /mvn -B verify/);
  assert.match(wf, /actions\/setup-java@d1374f8ac74474200d16ef8ecee22c7ae7a51880/);
  assert.match(wf, /java-version:\s*'17'/);
});

test('pom version must equal the tag', () => {
  assert.match(wf, /help:evaluate -Dexpression=project\.version -DforceStdout/);
  assert.match(wf, /pom version \$version != tag/);
});

test('Trivy gate fails on fixable CRITICAL and HIGH', () => {
  assert.match(wf, /aquasec\/trivy:0\.76\.1@sha256:[0-9a-f]{64}/, 'digest-pinned Trivy image');
  assert.match(wf, /--severity CRITICAL,HIGH --ignore-unfixed/);
  assert.match(wf, /"\$crit" -gt 0 \] \|\| \[ "\$high" -gt 0/, 'gate fails on CRITICAL or HIGH');
});

test('assets: jar, sbom and SHA256SUMS', () => {
  assert.match(wf, /cp "\$jar_file" "release\/keyjolt-\$\{RELEASE_TAG\}\.jar"/);
  assert.match(wf, /META-INF\/sbom\/application\.cdx\.json/);
  assert.match(wf, /keyjolt-\$\{RELEASE_TAG\}-sbom\.cdx\.json/);
  assert.match(wf, /sha256sum .* > SHA256SUMS/);
});

test('JAR must not carry env, bak or untracked profile files', () => {
  assert.ok(wf.includes("grep -E '(^|/)(\\.env|.*\\.bak)'"), 'env/bak rejection pattern present');
  assert.match(wf, /ERROR: \.env\* or \*\.bak\* file found/);
  assert.match(wf, /git ls-files 'src\/main\/resources\/application\*\.properties'/);
});

test('notes come from the CHANGELOG section and must be non-empty', () => {
  assert.match(wf, /index\(\$0, heading\) == 1 \{ found = 1; next \}/);
  assert.match(wf, /CHANGELOG\.md > release\/release-notes\.md/);
  assert.match(wf, /test -s release\/release-notes\.md/);
});

test('assets are attested and the release is created with --verify-tag', () => {
  assert.match(wf, /actions\/attest@[0-9a-f]{40}/);
  assert.match(wf, /subject-path: release\/keyjolt-\*/);
  assert.match(wf, /gh release create "\$RELEASE_TAG"/);
  assert.match(wf, /--verify-tag --title "KeyJolt \$\{version\}"/);
});
