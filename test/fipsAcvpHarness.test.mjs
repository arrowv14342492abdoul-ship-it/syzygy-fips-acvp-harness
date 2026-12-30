/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Comprehensive 26-Test Adversarial Verification Suite for `@syzygy-pqc/fips-acvp-harness@1.1.0`
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  KAT_VECTORS,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_SS_BYTES,
  NON_CERTIFICATION_DISCLAIMER,
  OFFICIAL_NIST_ACVP_VECTORS,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  SLH_DSA_SHAKE_256S_PK_BYTES,
  SLH_DSA_SHAKE_256S_SIG_BYTES,
  canonicalizeJson,
  computeAptCutoff,
  computeRctCutoff,
  dualFamilyDigest,
  formatCycloneDxCbom,
  formatSarif,
  getSp80090bCutoffTable,
  runAdaptiveProportionTest,
  runFullAcvpSuite,
  runHkdfSha512AcvpTest,
  runMlDsa87AcvpTest,
  runMlKem1024AcvpTest,
  runRepetitionCountTest,
  runSha3_512AcvpTest,
  runSha512AcvpTest,
  runSlhDsaShake256sAcvpTest,
  runSp80090bEntropySuite,
  verifyAcvpEvidenceBundle,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'fips-acvp-harness.mjs');

// Run full suite ONCE and reuse for verification/SARIF/CBOM/forgery tests (~11 s total)
const SHARED_BUNDLE = runFullAcvpSuite({
  moduleName: 'SYZYGY-TEST-PREASSESSMENT-MODULE',
  moduleVersion: '2.0.0-test',
});

test('01. Official NIST ACVP-Server provenance metadata is pinned to exact commit SHA', () => {
  assert.equal(OFFICIAL_NIST_ACVP_VECTORS.sourceRepo, 'https://github.com/usnistgov/ACVP-Server');
  assert.match(OFFICIAL_NIST_ACVP_VECTORS.commitSha, /^[0-9a-f]{40}$/);
  assert.equal(OFFICIAL_NIST_ACVP_VECTORS.mlKem1024KeyGen.tcId, 51);
  assert.equal(OFFICIAL_NIST_ACVP_VECTORS.mlDsa87SigGenPureExternal.tcId, 65);
  assert.equal(OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sSigGenPureExternal.tcId, 252);
});

test('02. FIPS 203 ML-KEM-1024 official NIST ACVP KeyGen + Encap KAT, §7.2 modulus check & implicit rejection J(z||c\')', () => {
  const res = runMlKem1024AcvpTest();
  assert.equal(res.passed, true);
  assert.equal(res.katPassed, true);
  assert.equal(res.pctPassed, true);
  assert.equal(res.evidence.keyGenKatMatched, true);
  assert.equal(res.evidence.encapKatMatched, true);
  assert.equal(res.evidence.modulusCheckRejected, true);
  assert.equal(res.evidence.independentShake256JVerified, true);
  assert.equal(res.keySizes.publicKeyBytes, ML_KEM_1024_PK_BYTES);
  assert.equal(res.keySizes.ciphertextBytes, ML_KEM_1024_CT_BYTES);
  assert.equal(res.keySizes.sharedSecretBytes, ML_KEM_1024_SS_BYTES);
});

test('03. FIPS 204 ML-DSA-87 official NIST ACVP KeyGen + 53-byte context SigGen KAT & tamper rejection', () => {
  const res = runMlDsa87AcvpTest();
  assert.equal(res.passed, true);
  assert.equal(res.katPassed, true);
  assert.equal(res.pctPassed, true);
  assert.equal(res.evidence.keyGenKatMatched, true);
  assert.equal(res.evidence.sigGenKatMatched, true);
  assert.equal(res.evidence.wrongCtxRejected, true);
  assert.equal(res.evidence.sigTamperRejected, true);
  assert.equal(res.evidence.msgTamperRejected, true);
  assert.equal(res.keySizes.publicKeyBytes, ML_DSA_87_PK_BYTES);
  assert.equal(res.keySizes.signatureBytes, ML_DSA_87_SIG_BYTES);
});

test('04. FIPS 205 SLH-DSA-SHAKE-256s official NIST ACVP KeyGen + 255-byte context SigGen KAT (katPassed === true!)', () => {
  const slh = SHARED_BUNDLE.evidencePayload.algorithms.find((a) => a.id === 'FIPS-205-SLH-DSA-SHAKE-256S');
  assert.ok(slh);
  assert.equal(slh.passed, true);
  assert.equal(slh.katPassed, true); // Previously null in v1.0.0!
  assert.equal(slh.pctPassed, true);
  assert.equal(slh.evidence.keyGenKatMatched, true);
  assert.equal(slh.evidence.sigGenKatMatched, true);
  assert.equal(slh.evidence.wrongCtxRejected, true);
  assert.equal(slh.keySizes.publicKeyBytes, SLH_DSA_SHAKE_256S_PK_BYTES);
  assert.equal(slh.keySizes.signatureBytes, SLH_DSA_SHAKE_256S_SIG_BYTES);
});

test('05. FIPS 180-4 SHA-512 official NIST "abc" & empty KAT + avalanche', () => {
  const sha512 = runSha512AcvpTest();
  assert.equal(sha512.passed, true);
  assert.equal(sha512.katPassed, true);
  assert.equal(sha512.evidence.computedHex, KAT_VECTORS.sha512.abcExpectedHex);
  assert.ok(sha512.evidence.avalancheHammingBits > 128);
});

test('06. FIPS 202 SHA3-512 official NIST "abc" & empty KAT + avalanche', () => {
  const sha3 = runSha3_512AcvpTest();
  assert.equal(sha3.passed, true);
  assert.equal(sha3.katPassed, true);
  assert.equal(sha3.evidence.computedHex, KAT_VECTORS.sha3_512.abcExpectedHex);
  assert.ok(sha3.evidence.avalancheHammingBits > 128);
});

test('07. RFC 5869 HKDF-SHA-512 derived TC1-inputs cross-check discloses provenance accurately', () => {
  const hkdf = runHkdfSha512AcvpTest();
  assert.equal(hkdf.passed, true);
  assert.equal(hkdf.evidence.independentManualMatch, true);
  assert.equal(hkdf.evidence.domainSeparationVerified, true);
  assert.match(hkdf.vectorProvenance.note, /RFC 5869 Appendix A/);
});

test('08. NIST SP 800-90B exact RCT & APT cutoffs match NIST Table 2 (W=512, alpha=2^-20)', () => {
  assert.equal(computeRctCutoff(1, 20), 21);
  assert.equal(computeRctCutoff(4, 20), 6);
  assert.equal(computeRctCutoff(6, 20), 5);
  assert.equal(computeRctCutoff(8, 20), 4);
  const expectedAptTable2 = { 1: 311, 2: 177, 3: 103, 4: 62, 5: 39, 6: 25, 7: 18, 8: 13 };
  const table = getSp80090bCutoffTable(512, 20);
  for (const row of table) {
    assert.equal(row.aptCutoff, expectedAptTable2[row.minEntropyBits]);
  }
});

test('09. NIST SP 800-90B RCT & APT pass on live OS CSPRNG, catch faults, and disclose conditioned CSPRNG caveat', () => {
  const suite = runSp80090bEntropySuite({ sampleBytes: 4096, minEntropyBits: 6, alphaExponent: 20 });
  assert.equal(suite.passed, true);
  assert.match(suite.scopeCaveat, /conditioned OS CSPRNG/i);
  assert.equal(suite.stuckAtZeroFault.faultDetectedCleanly, true);
  assert.equal(suite.lowEntropyBiasedFault.faultDetectedCleanly, true);
  assert.equal(suite.lowEntropyBiasedFault.rctEvadedAsExpected, true);
});

test('10. NIST SP 800-90B rejects invalid minEntropyBits / NaN / undersized sampleBytes', () => {
  assert.throws(() => computeRctCutoff(0, 20), RangeError);
  assert.throws(() => computeRctCutoff(9, 20), RangeError);
  assert.throws(() => computeRctCutoff(NaN, 20), RangeError);
  assert.throws(() => computeAptCutoff(32, 6, 20), RangeError);
  assert.throws(() => runSp80090bEntropySuite({ sampleBytes: NaN }), RangeError);
  assert.throws(() => runAdaptiveProportionTest(Buffer.alloc(100), { windowSize: 512 }), RangeError);
});

test('11. Full ACVP bundle includes nonCertificationDisclaimer & passes all 6 algorithms', () => {
  assert.equal(SHARED_BUNDLE.evidencePayload.summary.overallPassed, true);
  assert.equal(SHARED_BUNDLE.evidencePayload.summary.algorithmsTotal, 6);
  assert.equal(SHARED_BUNDLE.evidencePayload.summary.algorithmsPassed, 6);
  assert.equal(SHARED_BUNDLE.evidencePayload.nonCertificationDisclaimer, NON_CERTIFICATION_DISCLAIMER);
  assert.match(NON_CERTIFICATION_DISCLAIMER, /NOT A NIST CMVP/i);
});

test('12. FAIL-CLOSED: verifyAcvpEvidenceBundle(bundle) WITHOUT expectedPublicKeyHex rejects by default', () => {
  const unpinned = verifyAcvpEvidenceBundle(SHARED_BUNDLE);
  assert.equal(unpinned.valid, false);
  assert.equal(unpinned.publicKeyPinned, false);
  assert.match(unpinned.error, /expectedPublicKeyHex/);
});

test('13. Pinned verification succeeds with exact expectedPublicKeyHex', () => {
  const ok = verifyAcvpEvidenceBundle(SHARED_BUNDLE, {
    expectedPublicKeyHex: SHARED_BUNDLE.attestation.mlDsa87.publicKeyHex,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.publicKeyPinned, true);
  assert.equal(ok.mlDsa87Valid, true);
  assert.equal(ok.dualDigestValid, true);
});

test('14. ADVERSARIAL FORGERY BLOCKED: Attacker re-signing modified payload with own key fails pinned verify', () => {
  const forged = structuredClone(SHARED_BUNDLE);
  forged.evidencePayload.moduleUnderTest.name = 'ATTACKER-FORGED-MODULE';
  const d = dualFamilyDigest(canonicalizeJson(forged.evidencePayload), 'SYZ-ACVP-EVIDENCE-V1');
  const attackerKp = ml_dsa87.keygen();
  const sig = ml_dsa87.sign(Buffer.from(d.combinedHex, 'hex'), attackerKp.secretKey);
  forged.attestation.dualDigest = d;
  forged.attestation.mlDsa87.publicKeyHex = Buffer.from(attackerKp.publicKey).toString('hex');
  forged.attestation.mlDsa87.signatureHex = Buffer.from(sig).toString('hex');

  const resPinned = verifyAcvpEvidenceBundle(forged, {
    expectedPublicKeyHex: SHARED_BUNDLE.attestation.mlDsa87.publicKeyHex,
  });
  assert.equal(resPinned.valid, false);
  assert.equal(resPinned.publicKeyPinned, false);
  assert.equal(resPinned.mlDsa87Valid, false);
});

test('15. Payload mutation fails pinned verification', () => {
  const tampered = structuredClone(SHARED_BUNDLE);
  tampered.evidencePayload.moduleUnderTest.version = '9.9.9-tampered';
  const res = verifyAcvpEvidenceBundle(tampered, {
    expectedPublicKeyHex: SHARED_BUNDLE.attestation.mlDsa87.publicKeyHex,
  });
  assert.equal(res.valid, false);
  assert.equal(res.dualDigestValid, false);
});

test('16. 1-byte ML-DSA-87 signature flip fails pinned verification', () => {
  const tampered = structuredClone(SHARED_BUNDLE);
  const sigBuf = Buffer.from(tampered.attestation.mlDsa87.signatureHex, 'hex');
  sigBuf[0] ^= 0xff;
  tampered.attestation.mlDsa87.signatureHex = sigBuf.toString('hex');
  const res = verifyAcvpEvidenceBundle(tampered, {
    expectedPublicKeyHex: SHARED_BUNDLE.attestation.mlDsa87.publicKeyHex,
  });
  assert.equal(res.valid, false);
  assert.equal(res.mlDsa87Valid, false);
});

test('17. Malformed/null bundle fails safely without throwing', () => {
  for (const bad of [null, undefined, {}, { evidencePayload: {} }]) {
    const res = verifyAcvpEvidenceBundle(bad, { allowSelfSigned: true });
    assert.equal(res.valid, false);
  }
});

test('18. formatSarif emits valid OASIS SARIF 2.1.0 with 7 driver rules and 0 errors on passing bundle', () => {
  const sarif = formatSarif(SHARED_BUNDLE, 'acvp-report.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 7);
  assert.equal(sarif.runs[0].results.length, 0);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.match(sarif.runs[0].properties.nonCertificationDisclaimer, /NOT A NIST CMVP/i);
});

test('19. formatCycloneDxCbom emits strict CycloneDX 1.6 CBOM with exact NIST CSOR OIDs', () => {
  const cbom = formatCycloneDxCbom(SHARED_BUNDLE);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.components.length, 6);
  const oids = cbom.components.map((c) => c.cryptoProperties.oid);
  assert.ok(oids.includes('2.16.840.1.101.3.4.4.3'));  // ML-KEM-1024
  assert.ok(oids.includes('2.16.840.1.101.3.4.3.19')); // ML-DSA-87
  assert.ok(oids.includes('2.16.840.1.101.3.4.3.30')); // SLH-DSA-SHAKE-256s
  assert.ok(oids.includes('2.16.840.1.101.3.4.2.3'));  // SHA-512
  assert.ok(oids.includes('2.16.840.1.101.3.4.2.10')); // SHA3-512
});

test('20. CLI bugfix: `--quiet entropy-check` runs entropy-check (does NOT swallow subcommand!)', () => {
  const r = spawnSync(process.execPath, [CLI_PATH, '--quiet', 'entropy-check', '--json'], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.standard, 'NIST SP 800-90B §4.4 Continuous Health Tests');
  assert.equal(parsed.passed, true);
});

test('21. CLI validation: `--sample-bytes=abc` and `--min-entropy=0` return clean exit code 2 (no uncaught RangeError)', () => {
  const rNan = spawnSync(process.execPath, [CLI_PATH, 'entropy-check', '--sample-bytes=abc'], { encoding: 'utf8' });
  assert.equal(rNan.status, 2);
  assert.doesNotMatch(rNan.stderr, /RangeError/);
  assert.doesNotMatch(rNan.stderr, /Non-compliant findings detected/);

  const rH0 = spawnSync(process.execPath, [CLI_PATH, 'entropy-check', '--min-entropy=0'], { encoding: 'utf8' });
  assert.equal(rH0.status, 2);
  assert.doesNotMatch(rH0.stderr, /RangeError/);
});

test('22. CLI `verify` command fails closed without `--pubkey-hex` (exit 2) and verifies pinned bundle (exit 0 / exit 1 on mismatch)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-acvp-verify-'));
  try {
    const bundlePath = path.join(tmpDir, 'bundle.json');
    fs.writeFileSync(bundlePath, JSON.stringify(SHARED_BUNDLE), 'utf8');

    // Fail-closed without --pubkey-hex
    const rNoPin = spawnSync(process.execPath, [CLI_PATH, 'verify', bundlePath], { encoding: 'utf8' });
    assert.equal(rNoPin.status, 2);

    // Valid pinned verify
    const rOk = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', bundlePath, `--pubkey-hex=${SHARED_BUNDLE.attestation.mlDsa87.publicKeyHex}`, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(rOk.status, 0);
    assert.equal(JSON.parse(rOk.stdout).valid, true);

    // Wrong pinned pubkey -> exit 1
    const wrongPkHex = Buffer.from(ml_dsa87.keygen().publicKey).toString('hex');
    const rBadPin = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', bundlePath, `--pubkey-hex=${wrongPkHex}`, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(rBadPin.status, 1);
    assert.equal(JSON.parse(rBadPin.stdout).valid, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('23. CLI `--version` and `--help` include non-certification disclaimer and verify usage', () => {
  const rVer = spawnSync(process.execPath, [CLI_PATH, '--version', '--quiet'], { encoding: 'utf8' });
  assert.equal(rVer.status, 0);
  assert.equal(rVer.stdout.trim(), `${PACKAGE_NAME}@${PACKAGE_VERSION}`);

  const rHelp = spawnSync(process.execPath, [CLI_PATH, '--help', '--quiet'], { encoding: 'utf8' });
  assert.equal(rHelp.status, 0);
  assert.match(rHelp.stdout, /NOT A NIST CMVP/i);
  assert.match(rHelp.stdout, /verify <bundle\.json> --pubkey-hex=/);
});

test('24. CLI accepts `--license` and `--crl` flags cleanly without exit 2', () => {
  const r = spawnSync(
    process.execPath,
    [CLI_PATH, 'entropy-check', '--license', '/tmp/nonexistent-lic.json', '--crl', '/tmp/nonexistent-crl.json', '--quiet', '--json'],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0);
});

test('25. Standalone runSlhDsaShake256sAcvpTest matches official NIST ACVP-Server vector directly', () => {
  const slh = runSlhDsaShake256sAcvpTest();
  assert.equal(slh.passed, true);
  assert.equal(slh.katPassed, true);
  assert.equal(slh.evidence.signatureSha256, OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sSigGenPureExternal.expectedSignatureSha256);
});

test('26. Package supply-chain, action.yml, Dockerfile lockfile pin & non-certification posture verified', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.deepEqual(pkg.dependencies, { '@noble/post-quantum': '^0.8.0' });
  assert.equal(pkg.engines.node, '>=22.0.0');
  assert.equal(pkg.publishConfig.provenance, true);
  assert.ok(fs.existsSync(path.join(PKG_ROOT, 'action.yml')));
  const dockerfile = fs.readFileSync(path.join(PKG_ROOT, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /npm ci --omit=dev/);
  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.match(readme, /Non-Certification Disclaimer/i);
});
