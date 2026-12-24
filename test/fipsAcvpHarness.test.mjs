/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit & Cryptographic Verification Suite for `@syzygy-pqc/fips-acvp-harness@1.0.0`
 * Verifies:
 *   1. FIPS 203 ML-KEM-1024 deterministic KAT + CSPRNG PCT + 1-byte ciphertext implicit rejection J(z || c')
 *   2. FIPS 204 ML-DSA-87 deterministic KAT + CSPRNG PCT + 1-byte signature & message tamper rejection
 *   3. FIPS 180-4 SHA-512, FIPS 202 SHA3-512 & RFC 5869 HKDF-SHA-512 official exact hex KAT vectors
 *   4. NIST SP 800-90B exact RCT/APT cutoff tables (matching NIST Table 2 for W=512, alpha=2^-20)
 *   5. NIST SP 800-90B continuous entropy suite: PASS on live CSPRNG, FAIL caught cleanly on stuck-at-zero & biased buffers
 *   6. FIPS 205 SLH-DSA-SHAKE-256s PCT + tamper rejection, full `runFullAcvpSuite()`, and ML-DSA-87 bundle verification + tamper rejection
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  KAT_VECTORS,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_SS_BYTES,
  SLH_DSA_SHAKE_256S_PK_BYTES,
  SLH_DSA_SHAKE_256S_SIG_BYTES,
  computeAptCutoff,
  computeRctCutoff,
  getSp80090bCutoffTable,
  runAdaptiveProportionTest,
  runFullAcvpSuite,
  runHkdfSha512AcvpTest,
  runMlDsa87AcvpTest,
  runMlKem1024AcvpTest,
  runRepetitionCountTest,
  runSha3_512AcvpTest,
  runSha512AcvpTest,
  runSp80090bEntropySuite,
  verifyAcvpEvidenceBundle,
} from '../src/index.mjs';

test('1. FIPS 203 ML-KEM-1024 deterministic KAT, CSPRNG PCT & 1-byte implicit rejection J(z||c\')', () => {
  const res = runMlKem1024AcvpTest();
  assert.equal(res.passed, true);
  assert.equal(res.katPassed, true);
  assert.equal(res.pctPassed, true);
  assert.equal(res.tamperOrImplicitRejectPassed, true);
  assert.equal(res.keySizes.publicKeyBytes, ML_KEM_1024_PK_BYTES);
  assert.equal(res.keySizes.ciphertextBytes, ML_KEM_1024_CT_BYTES);
  assert.equal(res.keySizes.sharedSecretBytes, ML_KEM_1024_SS_BYTES);
  assert.equal(res.evidence.independentShake256JVerified, true);
  assert.equal(res.evidence.katSharedSecretHex, KAT_VECTORS.mlKem1024.expectedSharedSecretHex);
});

test('2. FIPS 204 ML-DSA-87 deterministic KAT, CSPRNG PCT & 1-byte signature/message tamper rejection', () => {
  const res = runMlDsa87AcvpTest();
  assert.equal(res.passed, true);
  assert.equal(res.katPassed, true);
  assert.equal(res.pctPassed, true);
  assert.equal(res.tamperOrImplicitRejectPassed, true);
  assert.equal(res.keySizes.publicKeyBytes, ML_DSA_87_PK_BYTES);
  assert.equal(res.keySizes.signatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(res.evidence.sigTamperRejected, true);
  assert.equal(res.evidence.msgTamperRejected, true);
});

test('3. FIPS 180-4 SHA-512, FIPS 202 SHA3-512 & RFC 5869 HKDF-SHA-512 exact official hex KATs', () => {
  const sha512 = runSha512AcvpTest();
  assert.equal(sha512.passed, true);
  assert.equal(sha512.evidence.computedHex, KAT_VECTORS.sha512.abcExpectedHex);
  assert.equal(
    sha512.evidence.computedHex,
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  );

  const sha3 = runSha3_512AcvpTest();
  assert.equal(sha3.passed, true);
  assert.equal(sha3.evidence.computedHex, KAT_VECTORS.sha3_512.abcExpectedHex);
  assert.equal(
    sha3.evidence.computedHex,
    'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
  );

  const hkdf = runHkdfSha512AcvpTest();
  assert.equal(hkdf.passed, true);
  assert.equal(hkdf.evidence.computedOkmHex, KAT_VECTORS.hkdfSha512.expectedOkmHex);
  assert.equal(hkdf.evidence.independentManualMatch, true);
  assert.equal(hkdf.evidence.domainSeparationVerified, true);
});

test('4. NIST SP 800-90B exact RCT & APT cutoffs match NIST Table 2 (W=512, alpha=2^-20)', () => {
  assert.equal(computeRctCutoff(1, 20), 21);
  assert.equal(computeRctCutoff(4, 20), 6);
  assert.equal(computeRctCutoff(6, 20), 5);
  assert.equal(computeRctCutoff(8, 20), 4);

  // Exact NIST SP 800-90B Table 2 values for W = 512, alpha = 2^-20
  const expectedAptTable2 = { 1: 311, 2: 177, 3: 103, 4: 62, 5: 39, 6: 25, 7: 18, 8: 13 };
  const table = getSp80090bCutoffTable(512, 20);
  assert.equal(table.length, 8);
  for (const row of table) {
    assert.equal(
      row.aptCutoff,
      expectedAptTable2[row.minEntropyBits],
      `APT cutoff mismatch for H=${row.minEntropyBits}`,
    );
    assert.equal(computeAptCutoff(512, row.minEntropyBits, 20), expectedAptTable2[row.minEntropyBits]);
  }
});

test('5. NIST SP 800-90B RCT & APT pass on live CSPRNG and cleanly catch stuck-at-zero & biased faults', () => {
  const suite = runSp80090bEntropySuite({ sampleBytes: 4096, minEntropyBits: 6, alphaExponent: 20 });
  assert.equal(suite.passed, true);
  assert.equal(suite.liveCsprng.passed, true);
  assert.equal(suite.liveCsprng.rct.passed, true);
  assert.equal(suite.liveCsprng.apt.passed, true);
  assert.ok(suite.liveCsprng.metrics.shannonEntropyBitsPerByte > 7.5);

  assert.equal(suite.stuckAtZeroFault.faultDetectedCleanly, true);
  assert.equal(suite.stuckAtZeroFault.rct.passed, false);
  assert.equal(suite.stuckAtZeroFault.rct.failedAtIndex, suite.config.rctCutoff - 1);
  assert.equal(suite.stuckAtZeroFault.apt.passed, false);

  assert.equal(suite.lowEntropyBiasedFault.faultDetectedCleanly, true);
  assert.equal(suite.lowEntropyBiasedFault.rctEvadedAsExpected, true);
  assert.equal(suite.lowEntropyBiasedFault.apt.passed, false);

  // Direct API check on custom stuck-at-0xFF sample
  const stuckFf = Buffer.alloc(1024, 0xff);
  assert.equal(runRepetitionCountTest(stuckFf, { minEntropyBits: 6 }).passed, false);
  assert.equal(runAdaptiveProportionTest(stuckFf, { minEntropyBits: 6, windowSize: 512 }).passed, false);
  assert.equal(runRepetitionCountTest(crypto.randomBytes(4096), { minEntropyBits: 6 }).passed, true);
});

test('6. Full ACVP Suite (including FIPS 205 SLH-DSA-SHAKE-256s PCT) & ML-DSA-87 signed report verification + tamper rejection', () => {
  const bundle = runFullAcvpSuite({
    moduleName: 'SYZYGY-TEST-CMVP-MODULE',
    moduleVersion: '2.0.0-test',
  });

  assert.equal(bundle.evidencePayload.summary.overallPassed, true);
  assert.equal(bundle.evidencePayload.summary.algorithmsTotal, 6);
  assert.equal(bundle.evidencePayload.summary.algorithmsPassed, 6);
  assert.equal(bundle.evidencePayload.summary.entropyHealthPassed, true);

  const slh = bundle.evidencePayload.algorithms.find((a) => a.id === 'FIPS-205-SLH-DSA-SHAKE-256S');
  assert.ok(slh, 'Expected FIPS-205-SLH-DSA-SHAKE-256S entry');
  assert.equal(slh.passed, true);
  assert.equal(slh.pctPassed, true);
  assert.equal(slh.tamperOrImplicitRejectPassed, true);
  assert.equal(slh.keySizes.publicKeyBytes, SLH_DSA_SHAKE_256S_PK_BYTES);
  assert.equal(slh.keySizes.signatureBytes, SLH_DSA_SHAKE_256S_SIG_BYTES);

  assert.equal(bundle.attestation.mlDsa87.publicKeyBytes, ML_DSA_87_PK_BYTES);
  assert.equal(bundle.attestation.mlDsa87.signatureBytes, ML_DSA_87_SIG_BYTES);

  const verified = verifyAcvpEvidenceBundle(bundle);
  assert.equal(verified.valid, true);
  assert.equal(verified.mlDsa87Valid, true);
  assert.equal(verified.dualDigestValid, true);

  // Tamper payload -> must fail verification
  const tamperedPayloadBundle = structuredClone(bundle);
  tamperedPayloadBundle.evidencePayload.moduleUnderTest.version = '9.9.9-tampered';
  const tamperedPayloadRes = verifyAcvpEvidenceBundle(tamperedPayloadBundle);
  assert.equal(tamperedPayloadRes.valid, false);
  assert.equal(tamperedPayloadRes.dualDigestValid, false);

  // Tamper ML-DSA-87 signature 1 byte -> must fail verification
  const tamperedSigBundle = structuredClone(bundle);
  const sigBuf = Buffer.from(tamperedSigBundle.attestation.mlDsa87.signatureHex, 'hex');
  sigBuf[0] ^= 0xff;
  tamperedSigBundle.attestation.mlDsa87.signatureHex = sigBuf.toString('hex');
  const tamperedSigRes = verifyAcvpEvidenceBundle(tamperedSigBundle);
  assert.equal(tamperedSigRes.valid, false);
  assert.equal(tamperedSigRes.mlDsa87Valid, false);
});
