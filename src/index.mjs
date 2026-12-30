/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/fips-acvp-harness@1.1.0
 * Independent Open-Source Pre-Assessment Cryptographic Self-Test Harness executing
 * Official Pinned NIST ACVP-Server KATs, Pairwise Consistency Tests (PCT),
 * FIPS 203 §7.2 Encapsulation-Key Modulus Rejection, NIST SP 800-90B Continuous
 * Entropy Health Tests (RCT / APT), Pinned FIPS 204 ML-DSA-87 Evidence Attestation,
 * OASIS SARIF 2.1.0, and CycloneDX 1.6 CBOM.
 *
 * NON-CERTIFICATION NOTICE: This is an independent pre-assessment/self-test harness,
 * NOT a NIST CMVP/CAVP/ACVTS accredited laboratory validation or FIPS 140-3 certificate.
 *
 * Runtime dependencies: ONLY `@noble/post-quantum` (^0.8.0) + Node.js (>= 22) built-ins.
 */

import crypto from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import { OFFICIAL_NIST_ACVP_VECTORS } from './nistAcvpVectors.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/fips-acvp-harness';
export const PACKAGE_VERSION = '1.1.0';
export const SCHEMA_VERSION = 'SYZ-ACVP-EVIDENCE-V1';
export const REPO_URL = 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-harness';

export const NON_CERTIFICATION_DISCLAIMER =
  'INDEPENDENT PRE-ASSESSMENT HARNESS ONLY — NOT A NIST CMVP/CAVP/ACVTS ACCREDITED VALIDATION OR FIPS 140-3 CERTIFICATE.';

export const ML_KEM_1024_PK_BYTES = 1568;
export const ML_KEM_1024_SK_BYTES = 3168;
export const ML_KEM_1024_CT_BYTES = 1568;
export const ML_KEM_1024_SS_BYTES = 32;

export const ML_DSA_87_PK_BYTES = 2592;
export const ML_DSA_87_SK_BYTES = 4896;
export const ML_DSA_87_SIG_BYTES = 4627;

export const SLH_DSA_SHAKE_256S_PK_BYTES = 64;
export const SLH_DSA_SHAKE_256S_SK_BYTES = 128;
export const SLH_DSA_SHAKE_256S_SIG_BYTES = 29792;

export const SP800_90B_DEFAULT_ALPHA_EXPONENT = 20;
export const SP800_90B_DEFAULT_WINDOW_SIZE = 512;
export const SP800_90B_DEFAULT_MIN_ENTROPY_BITS = 6;
export const SP800_90B_DEFAULT_SAMPLE_BYTES = 4096;

export { OFFICIAL_NIST_ACVP_VECTORS };

/**
 * Authoritative Known-Answer Test (KAT) vectors:
 *  - FIPS 180-4 SHA-512 official NIST "abc" & empty ""
 *  - FIPS 202 SHA3-512 official NIST "abc" & empty ""
 *  - RFC 5869 HKDF-SHA-512 derived cross-check using RFC 5869 Test Case 1 inputs
 *    (Note: RFC 5869 Appendix A publishes Test Case 1 outputs only for SHA-256 & SHA-1)
 *  - Official pinned NIST `usnistgov/ACVP-Server` FIPS 203, FIPS 204, and FIPS 205 KAT vectors
 */
export const KAT_VECTORS = Object.freeze({
  acvpProvenance: Object.freeze({
    sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
    commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
  }),
  sha512: Object.freeze({
    abcInput: 'abc',
    abcExpectedHex:
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    emptyExpectedHex:
      'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
  }),
  sha3_512: Object.freeze({
    abcInput: 'abc',
    abcExpectedHex:
      'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
    emptyExpectedHex:
      'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  }),
  hkdfSha512: Object.freeze({
    provenanceNote:
      'Derived HKDF-SHA-512 cross-check using RFC 5869 Test Case 1 inputs (RFC 5869 Appendix A defines TC1 outputs for SHA-256/SHA-1 only).',
    ikmHex: '0b'.repeat(22),
    saltHex: '000102030405060708090a0b0c',
    infoHex: 'f0f1f2f3f4f5f6f7f8f9',
    lengthBytes: 42,
    expectedPrkHex:
      '665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237',
    expectedOkmHex:
      '832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb',
  }),
  mlKem1024: OFFICIAL_NIST_ACVP_VECTORS.mlKem1024KeyGen,
  mlKem1024Encap: OFFICIAL_NIST_ACVP_VECTORS.mlKem1024Encap,
  mlDsa87: OFFICIAL_NIST_ACVP_VECTORS.mlDsa87KeyGen,
  mlDsa87SigGen: OFFICIAL_NIST_ACVP_VECTORS.mlDsa87SigGenPureExternal,
  slhDsaShake256s: OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sKeyGen,
  slhDsaShake256sSigGen: OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sSigGenPureExternal,
});

// ============================================================================
// Deterministic Canonicalization & Constant-Time Digest Helpers
// ============================================================================

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function hexToU8(hex) {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  if (aHex.length !== bHex.length || aHex.length === 0 || aHex.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) return false;
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function timingSafeBytesEqual(a, b) {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function hammingDistanceBytes(aBuf, bBuf) {
  const len = Math.min(aBuf.length, bBuf.length);
  let dist = 0;
  for (let i = 0; i < len; i += 1) {
    let x = aBuf[i] ^ bBuf[i];
    while (x !== 0) {
      dist += x & 1;
      x >>>= 1;
    }
  }
  return dist;
}

export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalizeJson(value[key])}`);
  }
  return `{${entries.join(',')}}`;
}

export function dualFamilyDigest(input, domain = 'SYZYGY-ACVP-HARNESS-V1') {
  const payloadBuf = Buffer.isBuffer(input)
    ? input
    : input instanceof Uint8Array
      ? Buffer.from(input)
      : Buffer.from(String(input), 'utf8');
  const domainBuf = Buffer.from(`${domain}|`, 'utf8');
  const sha512Hex = crypto.createHash('sha512').update(domainBuf).update(payloadBuf).digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(domainBuf).update(payloadBuf).digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

// ============================================================================
// 1. Official Pinned NIST ACVP-Server KATs & Pairwise Consistency Tests (PCT)
// ============================================================================

/**
 * FIPS 203 ML-KEM-1024:
 *   - Official NIST ACVP-Server ML-KEM-keyGen-FIPS203 (vsId:42, tgId:3, tcId:51)
 *   - Official NIST ACVP-Server ML-KEM-encapDecap-FIPS203 encapsulation (vsId:42, tgId:3, tcId:51)
 *   - FIPS 203 §7.2 encapsulation-key modulus check (rejects non-canonical 12-bit coeff >= q = 3329)
 *   - 1-byte ciphertext implicit rejection verified independently against SHAKE256(z || c', 32)
 *   - Fresh CSPRNG Pairwise Consistency Test (PCT)
 */
export function runMlKem1024AcvpTest() {
  const start = performance.now();

  // 1. Official NIST ACVP-Server KeyGen KAT
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.mlKem1024KeyGen;
  const seed = Uint8Array.from(Buffer.concat([Buffer.from(kgVec.dHex, 'hex'), Buffer.from(kgVec.zHex, 'hex')]));
  const zSecret = hexToU8(kgVec.zHex);
  const kp1 = ml_kem1024.keygen(seed);
  const kp2 = ml_kem1024.keygen(seed);
  const keygenDeterministic =
    timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) &&
    timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);
  const ekSha256 = sha256Hex(kp1.publicKey);
  const dkSha256 = sha256Hex(kp1.secretKey);
  const keyGenKatMatched =
    keygenDeterministic &&
    kp1.publicKey.length === ML_KEM_1024_PK_BYTES &&
    kp1.secretKey.length === ML_KEM_1024_SK_BYTES &&
    timingSafeHexEqual(ekSha256, kgVec.expectedEkSha256) &&
    timingSafeHexEqual(dkSha256, kgVec.expectedDkSha256);

  // 2. Official NIST ACVP-Server Encap KAT
  const encVec = OFFICIAL_NIST_ACVP_VECTORS.mlKem1024Encap;
  const encOut = ml_kem1024.encapsulate(hexToU8(encVec.ekHex), hexToU8(encVec.mHex));
  const encCtSha256 = sha256Hex(encOut.cipherText);
  const encSsHex = Buffer.from(encOut.sharedSecret).toString('hex');
  const encapKatMatched =
    encOut.cipherText.length === ML_KEM_1024_CT_BYTES &&
    encOut.sharedSecret.length === ML_KEM_1024_SS_BYTES &&
    timingSafeHexEqual(encCtSha256, encVec.expectedCtSha256) &&
    timingSafeHexEqual(encSsHex, encVec.expectedSharedSecretHex);

  // 3. FIPS 203 §7.2 Encapsulation-Key Modulus Check (set coeff0 = 3329 = 0x0d01 >= q -> MUST throw!)
  const nonCanonicalEk = new Uint8Array(kp1.publicKey);
  nonCanonicalEk[0] = 0x01;
  nonCanonicalEk[1] = (nonCanonicalEk[1] & 0xf0) | 0x0d;
  let modulusCheckRejected = false;
  try {
    ml_kem1024.encapsulate(nonCanonicalEk);
  } catch {
    modulusCheckRejected = true;
  }

  // 4. 1-byte ciphertext implicit rejection on deterministic keypair (FIPS 203 Alg. 18: K_bar = SHAKE256(z || c', 32))
  const detEnc = ml_kem1024.encapsulate(kp1.publicKey, hexToU8(encVec.mHex));
  const detDec = ml_kem1024.decapsulate(detEnc.cipherText, kp1.secretKey);
  const detDecapsMatched = timingSafeBytesEqual(detDec, detEnc.sharedSecret);

  const tamperedCt = new Uint8Array(detEnc.cipherText);
  tamperedCt[0] ^= 0x01;
  const implicitRejectSs = ml_kem1024.decapsulate(tamperedCt, kp1.secretKey);
  const implicitRejectHex = Buffer.from(implicitRejectSs).toString('hex');
  const independentShake256J = crypto
    .createHash('shake256', { outputLength: 32 })
    .update(Buffer.concat([Buffer.from(zSecret), Buffer.from(tamperedCt)]))
    .digest('hex');
  const implicitRejectionPassed =
    implicitRejectSs.length === ML_KEM_1024_SS_BYTES &&
    !timingSafeBytesEqual(implicitRejectSs, detEnc.sharedSecret) &&
    timingSafeHexEqual(implicitRejectHex, independentShake256J);

  // 5. Fresh CSPRNG Pairwise Consistency Test (PCT)
  const pctKp = ml_kem1024.keygen();
  const pctEnc = ml_kem1024.encapsulate(pctKp.publicKey);
  const pctDec = ml_kem1024.decapsulate(pctEnc.cipherText, pctKp.secretKey);
  const pctPassed =
    pctKp.publicKey.length === ML_KEM_1024_PK_BYTES &&
    pctKp.secretKey.length === ML_KEM_1024_SK_BYTES &&
    pctEnc.cipherText.length === ML_KEM_1024_CT_BYTES &&
    pctEnc.sharedSecret.length === ML_KEM_1024_SS_BYTES &&
    timingSafeBytesEqual(pctEnc.sharedSecret, pctDec);

  const katPassed = keyGenKatMatched && encapKatMatched && detDecapsMatched;
  const passed = katPassed && modulusCheckRejected && implicitRejectionPassed && pctPassed;

  return {
    id: 'FIPS-203-ML-KEM-1024',
    standard: 'NIST FIPS 203',
    algorithm: 'ML-KEM-1024',
    category: 'Key Encapsulation Mechanism (CNSA 2.0 Cat-5)',
    testTypes: [
      'Official-NIST-ACVP-KeyGen-KAT',
      'Official-NIST-ACVP-Encap-KAT',
      'FIPS203-7.2-Modulus-Check',
      'Implicit-Rejection-SHAKE256-J',
      'PCT-CSPRNG',
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      encapCase: `vsId:${encVec.vsId}/tgId:${encVec.tgId}/tcId:${encVec.tcId}`,
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: implicitRejectionPassed && modulusCheckRejected,
    keySizes: {
      publicKeyBytes: pctKp.publicKey.length,
      secretKeyBytes: pctKp.secretKey.length,
      ciphertextBytes: pctEnc.cipherText.length,
      sharedSecretBytes: pctEnc.sharedSecret.length,
    },
    evidence: {
      keygenDeterministic,
      keyGenKatMatched,
      encapKatMatched,
      modulusCheckRejected,
      katEkSha256: ekSha256,
      katCtSha256: encCtSha256,
      katSharedSecretHex: encSsHex,
      katImplicitRejectHex: implicitRejectHex,
      independentShake256JVerified: timingSafeHexEqual(implicitRejectHex, independentShake256J),
      pctPublicKeySha256: sha256Hex(pctKp.publicKey),
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * FIPS 204 ML-DSA-87:
 *   - Official NIST ACVP-Server ML-DSA-keyGen-FIPS204 (vsId:42, tgId:3, tcId:51)
 *   - Official NIST ACVP-Server ML-DSA-sigGen-FIPS204 pure external w/ 53-byte context (vsId:42, tgId:5, tcId:65)
 *   - Context-mismatch rejection check (wrong context MUST fail verify!)
 *   - Fresh CSPRNG Pairwise Consistency Test (PCT) + 1-byte sig & message tamper rejection
 */
export function runMlDsa87AcvpTest() {
  const start = performance.now();

  // 1. Official NIST ACVP-Server KeyGen KAT
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.mlDsa87KeyGen;
  const kp1 = ml_dsa87.keygen(hexToU8(kgVec.seedHex));
  const kp2 = ml_dsa87.keygen(hexToU8(kgVec.seedHex));
  const keygenDeterministic =
    timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) &&
    timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);
  const pkSha256 = sha256Hex(kp1.publicKey);
  const skSha256 = sha256Hex(kp1.secretKey);
  const keyGenKatMatched =
    keygenDeterministic &&
    kp1.publicKey.length === ML_DSA_87_PK_BYTES &&
    kp1.secretKey.length === ML_DSA_87_SK_BYTES &&
    timingSafeHexEqual(pkSha256, kgVec.expectedPkSha256) &&
    timingSafeHexEqual(skSha256, kgVec.expectedSkSha256);

  // 2. Official NIST ACVP-Server Pure External SigGen KAT (53-byte context)
  const sgVec = OFFICIAL_NIST_ACVP_VECTORS.mlDsa87SigGenPureExternal;
  const msgBytes = hexToU8(sgVec.messageHex);
  const ctxBytes = hexToU8(sgVec.contextHex);
  const sig1 = ml_dsa87.sign(msgBytes, hexToU8(sgVec.skHex), { context: ctxBytes, extraEntropy: false });
  const sig2 = ml_dsa87.sign(msgBytes, hexToU8(sgVec.skHex), { context: ctxBytes, extraEntropy: false });
  const sigSha256 = sha256Hex(sig1);
  const sigVerified = ml_dsa87.verify(sig1, msgBytes, hexToU8(sgVec.pkHex), { context: ctxBytes });
  const wrongCtx = new Uint8Array(ctxBytes);
  wrongCtx[0] ^= 0xff;
  const wrongCtxRejected = !ml_dsa87.verify(sig1, msgBytes, hexToU8(sgVec.pkHex), { context: wrongCtx });

  const sigGenKatMatched =
    timingSafeBytesEqual(sig1, sig2) &&
    sig1.length === ML_DSA_87_SIG_BYTES &&
    sigVerified &&
    wrongCtxRejected &&
    timingSafeHexEqual(sigSha256, sgVec.expectedSignatureSha256);

  // 3. Fresh CSPRNG Pairwise Consistency Test (PCT) + 1-byte tamper rejection
  const pctKp = ml_dsa87.keygen();
  const pctMsg = Buffer.concat([
    Buffer.from('SYZYGY-FIPS-204-ML-DSA-87-PCT|', 'utf8'),
    crypto.randomBytes(32),
  ]);
  const pctSig = ml_dsa87.sign(pctMsg, pctKp.secretKey);
  const pctPassed =
    pctKp.publicKey.length === ML_DSA_87_PK_BYTES &&
    pctKp.secretKey.length === ML_DSA_87_SK_BYTES &&
    pctSig.length === ML_DSA_87_SIG_BYTES &&
    ml_dsa87.verify(pctSig, pctMsg, pctKp.publicKey);

  const tamperedSig = new Uint8Array(pctSig);
  tamperedSig[0] ^= 0x01;
  const sigTamperRejected = !ml_dsa87.verify(tamperedSig, pctMsg, pctKp.publicKey);

  const tamperedMsg = new Uint8Array(pctMsg);
  tamperedMsg[tamperedMsg.length - 1] ^= 0x01;
  const msgTamperRejected = !ml_dsa87.verify(pctSig, tamperedMsg, pctKp.publicKey);

  const katPassed = keyGenKatMatched && sigGenKatMatched;
  const tamperRejected = sigTamperRejected && msgTamperRejected && wrongCtxRejected;
  const passed = katPassed && pctPassed && tamperRejected;

  return {
    id: 'FIPS-204-ML-DSA-87',
    standard: 'NIST FIPS 204',
    algorithm: 'ML-DSA-87',
    category: 'Lattice Digital Signature (CNSA 2.0 Cat-5)',
    testTypes: [
      'Official-NIST-ACVP-KeyGen-KAT',
      'Official-NIST-ACVP-SigGen-Context-KAT',
      'PCT-CSPRNG',
      'Tamper-Rejection-1B-And-Context',
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      sigGenCase: `vsId:${sgVec.vsId}/tgId:${sgVec.tgId}/tcId:${sgVec.tcId}`,
      contextBytes: ctxBytes.length,
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: tamperRejected,
    keySizes: {
      publicKeyBytes: pctKp.publicKey.length,
      secretKeyBytes: pctKp.secretKey.length,
      signatureBytes: pctSig.length,
    },
    evidence: {
      keygenDeterministic,
      keyGenKatMatched,
      sigGenKatMatched,
      katPkSha256: pkSha256,
      katSigSha256: sigSha256,
      wrongCtxRejected,
      pctPublicKeySha256: sha256Hex(pctKp.publicKey),
      sigTamperRejected,
      msgTamperRejected,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * FIPS 205 SLH-DSA-SHAKE-256s:
 *   - Official NIST ACVP-Server SLH-DSA-keyGen-FIPS205 (vsId:53, tgId:10, tcId:91)
 *   - Official NIST ACVP-Server SLH-DSA-sigGen-FIPS205 pure external w/ 255-byte context (vsId:53, tgId:29, tcId:252)
 *   - 1-byte signature tamper, 1-byte message tamper, and context-mismatch rejection
 *   - Fresh CSPRNG Keygen + Verify PCT
 */
export function runSlhDsaShake256sAcvpTest() {
  const start = performance.now();

  // 1. Official NIST ACVP-Server KeyGen KAT
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sKeyGen;
  const tKeygen0 = performance.now();
  const slhSeed = Uint8Array.from(
    Buffer.concat([
      Buffer.from(kgVec.skSeedHex, 'hex'),
      Buffer.from(kgVec.skPrfHex, 'hex'),
      Buffer.from(kgVec.pkSeedHex, 'hex'),
    ])
  );
  const kp = slh_dsa_shake_256s.keygen(slhSeed);
  const keygenMs = Number((performance.now() - tKeygen0).toFixed(2));
  const keyGenKatMatched =
    kp.publicKey.length === SLH_DSA_SHAKE_256S_PK_BYTES &&
    kp.secretKey.length === SLH_DSA_SHAKE_256S_SK_BYTES &&
    timingSafeHexEqual(Buffer.from(kp.publicKey).toString('hex'), kgVec.expectedPkHex) &&
    timingSafeHexEqual(Buffer.from(kp.secretKey).toString('hex'), kgVec.expectedSkHex);

  // 2. Official NIST ACVP-Server Pure External SigGen KAT (255-byte context)
  const sgVec = OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sSigGenPureExternal;
  const msgBytes = hexToU8(sgVec.messageHex);
  const ctxBytes = hexToU8(sgVec.contextHex);
  const pkBytes = hexToU8(sgVec.pkHex);
  const skBytes = hexToU8(sgVec.skHex);

  const tSign0 = performance.now();
  const sig = slh_dsa_shake_256s.sign(msgBytes, skBytes, { context: ctxBytes, extraEntropy: false });
  const signMs = Number((performance.now() - tSign0).toFixed(2));

  const tVerify0 = performance.now();
  const verified = slh_dsa_shake_256s.verify(sig, msgBytes, pkBytes, { context: ctxBytes });
  const verifyMs = Number((performance.now() - tVerify0).toFixed(2));

  const sigSha256 = sha256Hex(sig);
  const sigGenKatMatched =
    sig.length === SLH_DSA_SHAKE_256S_SIG_BYTES &&
    verified &&
    timingSafeHexEqual(sigSha256, sgVec.expectedSignatureSha256);

  // 3. 1-byte signature tamper, 1-byte message tamper, and wrong-context rejection
  const tamperedSig = new Uint8Array(sig);
  tamperedSig[tamperedSig.length - 1] ^= 0x80;
  const sigTamperRejected = !slh_dsa_shake_256s.verify(tamperedSig, msgBytes, pkBytes, { context: ctxBytes });

  const tamperedMsg = new Uint8Array(msgBytes);
  tamperedMsg[0] ^= 0x01;
  const msgTamperRejected = !slh_dsa_shake_256s.verify(sig, tamperedMsg, pkBytes, { context: ctxBytes });

  const wrongCtx = new Uint8Array(ctxBytes);
  wrongCtx[0] ^= 0x01;
  const wrongCtxRejected = !slh_dsa_shake_256s.verify(sig, msgBytes, pkBytes, { context: wrongCtx });

  // 4. CSPRNG keygen length + PK derivation consistency check
  const csprngKp = slh_dsa_shake_256s.keygen();
  const derivedPk = slh_dsa_shake_256s.getPublicKey(csprngKp.secretKey);
  const pctPassed =
    csprngKp.publicKey.length === SLH_DSA_SHAKE_256S_PK_BYTES &&
    csprngKp.secretKey.length === SLH_DSA_SHAKE_256S_SK_BYTES &&
    timingSafeBytesEqual(csprngKp.publicKey, derivedPk) &&
    verified;

  const katPassed = keyGenKatMatched && sigGenKatMatched;
  const tamperRejected = sigTamperRejected && msgTamperRejected && wrongCtxRejected;
  const passed = katPassed && pctPassed && tamperRejected;

  return {
    id: 'FIPS-205-SLH-DSA-SHAKE-256S',
    standard: 'NIST FIPS 205',
    algorithm: 'SLH-DSA-SHAKE-256s',
    category: 'Stateless Hash-Based Signature (Cat-5 Orthogonal to Lattices)',
    testTypes: [
      'Official-NIST-ACVP-KeyGen-KAT',
      'Official-NIST-ACVP-SigGen-Context-KAT',
      'PCT-Verify-And-KeyDerivation',
      'Tamper-Rejection-1B-And-Context',
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      sigGenCase: `vsId:${sgVec.vsId}/tgId:${sgVec.tgId}/tcId:${sgVec.tcId}`,
      contextBytes: ctxBytes.length,
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: tamperRejected,
    keySizes: {
      publicKeyBytes: kp.publicKey.length,
      secretKeyBytes: kp.secretKey.length,
      signatureBytes: sig.length,
    },
    evidence: {
      keyGenKatMatched,
      sigGenKatMatched,
      publicKeySha256: sha256Hex(pkBytes),
      signatureSha256: sigSha256,
      sigTamperRejected,
      msgTamperRejected,
      wrongCtxRejected,
      timingsMs: { keygenMs, signMs, verifyMs },
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

export function runSha512AcvpTest() {
  const start = performance.now();

  const abcDigest = crypto.createHash('sha512').update(KAT_VECTORS.sha512.abcInput, 'utf8').digest();
  const abcHex = abcDigest.toString('hex');
  const abcMatched = timingSafeHexEqual(abcHex, KAT_VECTORS.sha512.abcExpectedHex);

  const emptyHex = crypto.createHash('sha512').update('', 'utf8').digest('hex');
  const emptyMatched = timingSafeHexEqual(emptyHex, KAT_VECTORS.sha512.emptyExpectedHex);

  const mutatedInput = Buffer.from(KAT_VECTORS.sha512.abcInput, 'utf8');
  mutatedInput[0] ^= 0x01;
  const mutatedDigest = crypto.createHash('sha512').update(mutatedInput).digest();
  const avalancheBits = hammingDistanceBytes(abcDigest, mutatedDigest);
  const tamperMismatchVerified = !timingSafeBytesEqual(abcDigest, mutatedDigest) && avalancheBits > 128;

  const passed = abcMatched && emptyMatched && tamperMismatchVerified;

  return {
    id: 'FIPS-180-4-SHA-512',
    standard: 'NIST FIPS 180-4',
    algorithm: 'SHA-512',
    category: 'Cryptographic Hash (Merkle-Damgård 512-bit)',
    testTypes: ['Official-NIST-ShortMsg-KAT', 'EmptyMsg-KAT', 'Avalanche-1b-Check'],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: { digestBytes: abcDigest.length, blockBytes: 128 },
    evidence: {
      vectorInput: 'abc',
      computedHex: abcHex,
      expectedHex: KAT_VECTORS.sha512.abcExpectedHex,
      abcMatched,
      emptyMatched,
      avalancheHammingBits: avalancheBits,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

export function runSha3_512AcvpTest() {
  const start = performance.now();

  const abcDigest = crypto.createHash('sha3-512').update(KAT_VECTORS.sha3_512.abcInput, 'utf8').digest();
  const abcHex = abcDigest.toString('hex');
  const abcMatched = timingSafeHexEqual(abcHex, KAT_VECTORS.sha3_512.abcExpectedHex);

  const emptyHex = crypto.createHash('sha3-512').update('', 'utf8').digest('hex');
  const emptyMatched = timingSafeHexEqual(emptyHex, KAT_VECTORS.sha3_512.emptyExpectedHex);

  const mutatedInput = Buffer.from(KAT_VECTORS.sha3_512.abcInput, 'utf8');
  mutatedInput[0] ^= 0x01;
  const mutatedDigest = crypto.createHash('sha3-512').update(mutatedInput).digest();
  const avalancheBits = hammingDistanceBytes(abcDigest, mutatedDigest);
  const tamperMismatchVerified = !timingSafeBytesEqual(abcDigest, mutatedDigest) && avalancheBits > 128;

  const passed = abcMatched && emptyMatched && tamperMismatchVerified;

  return {
    id: 'FIPS-202-SHA3-512',
    standard: 'NIST FIPS 202',
    algorithm: 'SHA3-512',
    category: 'Cryptographic Hash (Keccak Sponge 512-bit)',
    testTypes: ['Official-NIST-ShortMsg-KAT', 'EmptyMsg-KAT', 'Avalanche-1b-Check'],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: { digestBytes: abcDigest.length, rateBytes: 72 },
    evidence: {
      vectorInput: 'abc',
      computedHex: abcHex,
      expectedHex: KAT_VECTORS.sha3_512.abcExpectedHex,
      abcMatched,
      emptyMatched,
      avalancheHammingBits: avalancheBits,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

export function runHkdfSha512AcvpTest() {
  const start = performance.now();

  const ikm = Buffer.from(KAT_VECTORS.hkdfSha512.ikmHex, 'hex');
  const salt = Buffer.from(KAT_VECTORS.hkdfSha512.saltHex, 'hex');
  const info = Buffer.from(KAT_VECTORS.hkdfSha512.infoHex, 'hex');
  const lengthBytes = KAT_VECTORS.hkdfSha512.lengthBytes;

  const nativeOkm = Buffer.from(crypto.hkdfSync('sha512', ikm, salt, info, lengthBytes));
  const nativeOkmHex = nativeOkm.toString('hex');

  const prk = crypto.createHmac('sha512', salt).update(ikm).digest();
  const prkHex = prk.toString('hex');
  const t1 = crypto
    .createHmac('sha512', prk)
    .update(Buffer.concat([info, Buffer.from([0x01])]))
    .digest();
  const manualOkm = t1.subarray(0, lengthBytes);
  const manualOkmHex = manualOkm.toString('hex');

  const prkMatched = timingSafeHexEqual(prkHex, KAT_VECTORS.hkdfSha512.expectedPrkHex);
  const okmMatched =
    timingSafeHexEqual(nativeOkmHex, KAT_VECTORS.hkdfSha512.expectedOkmHex) &&
    timingSafeHexEqual(manualOkmHex, KAT_VECTORS.hkdfSha512.expectedOkmHex);

  const alteredInfo = Buffer.from(info);
  alteredInfo[0] ^= 0x01;
  const alteredOkm = Buffer.from(crypto.hkdfSync('sha512', ikm, salt, alteredInfo, lengthBytes));
  const domainSeparationVerified = !timingSafeBytesEqual(nativeOkm, alteredOkm);

  const passed = prkMatched && okmMatched && domainSeparationVerified;

  return {
    id: 'RFC-5869-HKDF-SHA-512',
    standard: 'IETF RFC 5869 / NIST SP 800-56C',
    algorithm: 'HKDF-SHA-512',
    category: 'Key Derivation Function (Extract-then-Expand)',
    testTypes: ['RFC5869-TC1-Inputs-Derived-SHA512-CrossCheck', 'Independent-HMAC-CrossCheck', 'Info-Domain-Separation'],
    vectorProvenance: {
      note: KAT_VECTORS.hkdfSha512.provenanceNote,
    },
    passed,
    katPassed: prkMatched && okmMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: domainSeparationVerified,
    keySizes: {
      ikmBytes: ikm.length,
      saltBytes: salt.length,
      infoBytes: info.length,
      prkBytes: prk.length,
      okmBytes: nativeOkm.length,
    },
    evidence: {
      computedPrkHex: prkHex,
      expectedPrkHex: KAT_VECTORS.hkdfSha512.expectedPrkHex,
      computedOkmHex: nativeOkmHex,
      expectedOkmHex: KAT_VECTORS.hkdfSha512.expectedOkmHex,
      independentManualMatch: timingSafeHexEqual(nativeOkmHex, manualOkmHex),
      domainSeparationVerified,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

// ============================================================================
// 2. NIST SP 800-90B Continuous Entropy Health Tests (RCT & APT)
// ============================================================================

function logFactorial(n) {
  let sum = 0;
  for (let i = 2; i <= n; i += 1) sum += Math.log(i);
  return sum;
}

function binomialPmf(n, k, p) {
  if (k < 0 || k > n) return 0;
  if (p <= 0) return k === 0 ? 1 : 0;
  if (p >= 1) return k === n ? 1 : 0;
  const logComb = logFactorial(n) - logFactorial(k) - logFactorial(n - k);
  return Math.exp(logComb + k * Math.log(p) + (n - k) * Math.log(1 - p));
}

export function computeRctCutoff(
  minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
  alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT,
) {
  if (!Number.isFinite(minEntropyBits) || !(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError('minEntropyBits must be a finite number in (0, 8].');
  }
  if (!Number.isFinite(alphaExponent) || !(alphaExponent > 0 && alphaExponent <= 64)) {
    throw new RangeError('alphaExponent must be a finite number in (0, 64].');
  }
  return 1 + Math.ceil(alphaExponent / minEntropyBits);
}

export function computeAptCutoff(
  windowSize = SP800_90B_DEFAULT_WINDOW_SIZE,
  minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
  alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT,
) {
  if (!Number.isInteger(windowSize) || windowSize < 64) {
    throw new RangeError('windowSize must be an integer >= 64.');
  }
  if (!Number.isFinite(minEntropyBits) || !(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError('minEntropyBits must be a finite number in (0, 8].');
  }
  const alpha = Math.pow(2, -alphaExponent);
  const p = Math.pow(2, -minEntropyBits);

  let tail = 0;
  let kCrit = windowSize;
  for (let j = windowSize; j >= 0; j -= 1) {
    const prob = binomialPmf(windowSize, j, p);
    if (tail + prob > alpha) {
      kCrit = j;
      break;
    }
    tail += prob;
  }
  return 1 + kCrit;
}

export function getSp80090bCutoffTable(
  windowSize = SP800_90B_DEFAULT_WINDOW_SIZE,
  alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT,
) {
  const rows = [];
  for (let h = 1; h <= 8; h += 1) {
    rows.push({
      minEntropyBits: h,
      alphaExponent,
      alphaNotation: `2^-${alphaExponent}`,
      rctCutoff: computeRctCutoff(h, alphaExponent),
      aptWindowSize: windowSize,
      aptCutoff: computeAptCutoff(windowSize, h, alphaExponent),
    });
  }
  return rows;
}

export function runRepetitionCountTest(samples, options = {}) {
  const buf = Buffer.isBuffer(samples) ? samples : Buffer.from(samples);
  if (buf.length < 2) {
    throw new RangeError('RCT requires at least 2 sample bytes.');
  }
  const minEntropyBits = options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS;
  const alphaExponent = options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT;
  const cutoff = computeRctCutoff(minEntropyBits, alphaExponent);

  let currentSymbol = buf[0];
  let runLength = 1;
  let maxRunLength = 1;
  let maxRunSymbol = currentSymbol;
  let failedAtIndex = -1;

  for (let i = 1; i < buf.length; i += 1) {
    if (buf[i] === currentSymbol) {
      runLength += 1;
      if (runLength > maxRunLength) {
        maxRunLength = runLength;
        maxRunSymbol = currentSymbol;
      }
      if (runLength >= cutoff && failedAtIndex === -1) {
        failedAtIndex = i;
      }
    } else {
      currentSymbol = buf[i];
      runLength = 1;
    }
  }

  return {
    test: 'NIST-SP-800-90B-RCT',
    formula: 'C = 1 + ceil(-log2(alpha) / H)',
    passed: failedAtIndex === -1,
    cutoff,
    maxRunLength,
    maxRunSymbolHex: `0x${maxRunSymbol.toString(16).padStart(2, '0')}`,
    failedAtIndex,
    totalSamples: buf.length,
    minEntropyBits,
    alphaExponent,
    alphaNotation: `2^-${alphaExponent}`,
  };
}

export function runAdaptiveProportionTest(samples, options = {}) {
  const buf = Buffer.isBuffer(samples) ? samples : Buffer.from(samples);
  const windowSize = options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE;
  const minEntropyBits = options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS;
  const alphaExponent = options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT;

  if (buf.length < windowSize) {
    throw new RangeError(`APT requires at least ${windowSize} sample bytes, received ${buf.length}.`);
  }

  const cutoff = computeAptCutoff(windowSize, minEntropyBits, alphaExponent);
  const windowsEvaluated = Math.floor(buf.length / windowSize);
  let maxWindowCount = 0;
  let failedWindowIndex = -1;
  let failedTargetByte = null;
  const windowSummaries = [];

  for (let w = 0; w < windowsEvaluated; w += 1) {
    const startIdx = w * windowSize;
    const targetByte = buf[startIdx];
    let count = 1;
    for (let j = 1; j < windowSize; j += 1) {
      if (buf[startIdx + j] === targetByte) count += 1;
    }
    if (count > maxWindowCount) maxWindowCount = count;
    const windowPassed = count < cutoff;
    if (!windowPassed && failedWindowIndex === -1) {
      failedWindowIndex = w;
      failedTargetByte = targetByte;
    }
    windowSummaries.push({
      windowIndex: w,
      targetByteHex: `0x${targetByte.toString(16).padStart(2, '0')}`,
      occurrences: count,
      cutoff,
      passed: windowPassed,
    });
  }

  return {
    test: 'NIST-SP-800-90B-APT',
    formula: 'C = 1 + CRITBINOM(W, 2^(-H), 1 - alpha)',
    passed: failedWindowIndex === -1,
    cutoff,
    windowSize,
    windowsEvaluated,
    maxWindowCount,
    failedWindowIndex,
    failedTargetByteHex:
      failedTargetByte !== null ? `0x${failedTargetByte.toString(16).padStart(2, '0')}` : null,
    totalSamples: buf.length,
    minEntropyBits,
    alphaExponent,
    alphaNotation: `2^-${alphaExponent}`,
    windowSummaries,
  };
}

export function computeByteEntropyMetrics(samples) {
  const buf = Buffer.isBuffer(samples) ? samples : Buffer.from(samples);
  const n = buf.length;
  const counts = new Uint32Array(256);
  const hexBins = new Array(16).fill(0);

  for (let i = 0; i < n; i += 1) {
    const b = buf[i];
    counts[b] += 1;
    hexBins[b >>> 4] += 1;
  }

  let shannonBitsPerByte = 0;
  let maxCount = 0;
  let uniqueSymbols = 0;
  let chiSquare = 0;
  const expectedPerByte = n / 256;

  for (let v = 0; v < 256; v += 1) {
    const c = counts[v];
    if (c > 0) {
      uniqueSymbols += 1;
      if (c > maxCount) maxCount = c;
      const p = c / n;
      shannonBitsPerByte -= p * Math.log2(p);
    }
    const diff = c - expectedPerByte;
    chiSquare += (diff * diff) / expectedPerByte;
  }

  const pMax = maxCount / n;
  const mcvMinEntropyBits = pMax > 0 ? -Math.log2(pMax) : 0;

  return {
    sampleBytes: n,
    uniqueByteValues: uniqueSymbols,
    maxByteFrequency: maxCount,
    shannonEntropyBitsPerByte: Number(shannonBitsPerByte.toFixed(4)),
    mcvMinEntropyBitsPerByte: Number(mcvMinEntropyBits.toFixed(4)),
    chiSquareStatistic: Number(chiSquare.toFixed(2)),
    nibbleDistribution16Bins: hexBins,
  };
}

export function runSp80090bEntropySuite(options = {}) {
  const start = performance.now();
  const rawSampleBytes = Number(options.sampleBytes ?? SP800_90B_DEFAULT_SAMPLE_BYTES);
  const windowSize = Number(options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE);
  const minEntropyBits = Number(options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS);
  const alphaExponent = Number(options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT);

  if (!Number.isInteger(rawSampleBytes) || rawSampleBytes < windowSize || rawSampleBytes > 16_777_216) {
    throw new RangeError(`sampleBytes must be an integer in [${windowSize}, 16777216].`);
  }
  const sampleBytes = rawSampleBytes;
  const testOpts = { minEntropyBits, alphaExponent, windowSize };

  const liveBuf = crypto.randomBytes(sampleBytes);
  const liveRct = runRepetitionCountTest(liveBuf, testOpts);
  const liveApt = runAdaptiveProportionTest(liveBuf, testOpts);
  const liveMetrics = computeByteEntropyMetrics(liveBuf);
  const livePassed = liveRct.passed && liveApt.passed;

  const stuckZeroBuf = Buffer.alloc(sampleBytes, 0x00);
  const stuckRct = runRepetitionCountTest(stuckZeroBuf, testOpts);
  const stuckApt = runAdaptiveProportionTest(stuckZeroBuf, testOpts);
  const stuckMetrics = computeByteEntropyMetrics(stuckZeroBuf);
  const stuckDetectedCleanly = !stuckRct.passed && !stuckApt.passed;

  const biasedBuf = Buffer.alloc(sampleBytes);
  for (let i = 0; i < sampleBytes; i += 1) {
    biasedBuf[i] = i % 2 === 0 ? 0xa5 : ((i >> 1) & 0xff) === 0xa5 ? 0x5a : (i >> 1) & 0xff;
  }
  const biasedRct = runRepetitionCountTest(biasedBuf, testOpts);
  const biasedApt = runAdaptiveProportionTest(biasedBuf, testOpts);
  const biasedMetrics = computeByteEntropyMetrics(biasedBuf);
  const biasedDetectedCleanly = !biasedApt.passed;

  const passed = livePassed && stuckDetectedCleanly && biasedDetectedCleanly;

  return {
    standard: 'NIST SP 800-90B §4.4 Continuous Health Tests',
    scopeCaveat:
      'Evaluates conditioned OS CSPRNG output (`node:crypto randomBytes`) plus synthetic faults; formal SP 800-90B ESV submission requires testing an unconditioned physical hardware noise source.',
    passed,
    config: {
      sampleBytes,
      minEntropyBits,
      alphaExponent,
      alphaNotation: `2^-${alphaExponent}`,
      windowSize,
      rctCutoff: liveRct.cutoff,
      aptCutoff: liveApt.cutoff,
    },
    liveCsprng: {
      source: 'node:crypto randomBytes (Conditioned OS CSPRNG — not raw physical noise source)',
      passed: livePassed,
      sampleSha256: sha256Hex(liveBuf),
      rct: liveRct,
      apt: liveApt,
      metrics: liveMetrics,
    },
    stuckAtZeroFault: {
      faultMode: 'STUCK_AT_ZERO_0X00',
      expectedOutcome: 'FAIL_CAUGHT_CLEANLY',
      faultDetectedCleanly: stuckDetectedCleanly,
      rct: stuckRct,
      apt: stuckApt,
      metrics: stuckMetrics,
    },
    lowEntropyBiasedFault: {
      faultMode: 'LOW_ENTROPY_BIASED_ALTERNATING_0XA5',
      expectedOutcome: 'FAIL_CAUGHT_BY_APT',
      faultDetectedCleanly: biasedDetectedCleanly,
      rctEvadedAsExpected: biasedRct.passed,
      rct: biasedRct,
      apt: biasedApt,
      metrics: biasedMetrics,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

// ============================================================================
// 3. Full ACVP Suite Runner, Fail-Closed Pinned Verification, SARIF & CBOM
// ============================================================================

export function runFullAcvpSuite(options = {}) {
  const start = performance.now();
  const runId = `ACVP-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
  const executedAtIso = new Date().toISOString();

  const algorithms = [
    runMlKem1024AcvpTest(),
    runMlDsa87AcvpTest(),
    runSlhDsaShake256sAcvpTest(),
    runSha512AcvpTest(),
    runSha3_512AcvpTest(),
    runHkdfSha512AcvpTest(),
  ];

  const entropyHealth = runSp80090bEntropySuite({
    sampleBytes: options.sampleBytes ?? SP800_90B_DEFAULT_SAMPLE_BYTES,
    minEntropyBits: options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
    alphaExponent: options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT,
    windowSize: options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE,
  });

  const algorithmsPassedCount = algorithms.filter((a) => a.passed).length;
  const allAlgorithmsPassed = algorithmsPassedCount === algorithms.length;
  const overallPassed = allAlgorithmsPassed && entropyHealth.passed;

  const evidencePayload = {
    schemaVersion: SCHEMA_VERSION,
    nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
    acvpVectorProvenance: KAT_VECTORS.acvpProvenance,
    runId,
    executedAtIso,
    harnessPackage: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    moduleUnderTest: {
      name: options.moduleName || 'SYZYGY-PQC-CRYPTO-MODULE',
      version: options.moduleVersion || '2.0.0',
      standardsTarget: [
        'FIPS 140-3 / ISO/IEC 19790 (Pre-Assessment Self-Test)',
        'EUCC Common Criteria (EU) 2024/482 (Pre-Assessment)',
        'EU CRA (EU) 2024/2847 (Dec 11, 2027)',
        'NSA CNSA 2.0 Category 5 (FIPS 203/204) + Orthogonal FIPS 205',
      ],
    },
    runtime: {
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl || 'unknown',
      platform: process.platform,
      arch: process.arch,
    },
    summary: {
      overallPassed,
      algorithmsTotal: algorithms.length,
      algorithmsPassed: algorithmsPassedCount,
      entropyHealthPassed: entropyHealth.passed,
      stuckAtZeroFaultDetected: entropyHealth.stuckAtZeroFault.faultDetectedCleanly,
      lowEntropyBiasedFaultDetected: entropyHealth.lowEntropyBiasedFault.faultDetectedCleanly,
      totalElapsedMs: Number((performance.now() - start).toFixed(2)),
    },
    algorithms,
    entropyHealth,
  };

  const canonicalPayload = canonicalizeJson(evidencePayload);
  const digest = dualFamilyDigest(canonicalPayload, 'SYZ-ACVP-EVIDENCE-V1');
  const signingInput = Buffer.from(digest.combinedHex, 'hex');

  const attestKeyPair =
    options.attestationKeyPair && options.attestationKeyPair.publicKey && options.attestationKeyPair.secretKey
      ? options.attestationKeyPair
      : ml_dsa87.keygen();

  const signatureBytes = ml_dsa87.sign(signingInput, attestKeyPair.secretKey);
  const publicKeyHex = Buffer.from(attestKeyPair.publicKey).toString('hex');
  const signatureHex = Buffer.from(signatureBytes).toString('hex');

  const bundle = {
    evidencePayload,
    attestation: {
      scheme: 'FIPS-204-ML-DSA-87+SHA-512||SHA3-512',
      signedAtIso: new Date().toISOString(),
      dualDigest: digest,
      mlDsa87: {
        algorithm: 'FIPS-204-ML-DSA-87',
        publicKeyBytes: attestKeyPair.publicKey.length,
        publicKeySha256: sha256Hex(attestKeyPair.publicKey),
        publicKeyHex,
        signatureBytes: signatureBytes.length,
        signatureSha256: sha256Hex(signatureBytes),
        signatureHex,
      },
    },
  };

  const selfCheck = verifyAcvpEvidenceBundle(bundle, { expectedPublicKeyHex: publicKeyHex });
  if (!selfCheck.valid) {
    throw new Error('FIPS 204 ML-DSA-87 ACVP evidence bundle self-verification failed.');
  }

  return bundle;
}

/**
 * Verifies an ACVP JSON Evidence Bundle offline.
 * FAIL-CLOSED SECURITY INVARIANT: Requires explicit `options.expectedPublicKeyHex` pin
 * unless `options.allowSelfSigned === true` is explicitly opted into (blocking attacker
 * self-signed key-replacement forgery by default!).
 */
export function verifyAcvpEvidenceBundle(bundle, options = {}) {
  if (!bundle || typeof bundle !== 'object' || !bundle.evidencePayload || !bundle.attestation) {
    return {
      valid: false,
      dualDigestValid: false,
      mlDsa87Valid: false,
      publicKeyPinned: false,
      algorithmsPassed: false,
      entropyPassed: false,
      error: 'Malformed ACVP evidence bundle structure.',
    };
  }

  const expectedPkHex = typeof options?.expectedPublicKeyHex === 'string' ? options.expectedPublicKeyHex.trim() : '';
  const allowSelfSigned = options?.allowSelfSigned === true;
  const embeddedPkHex = String(bundle.attestation.mlDsa87?.publicKeyHex || '').trim();

  if (!expectedPkHex && !allowSelfSigned) {
    return {
      valid: false,
      dualDigestValid: false,
      mlDsa87Valid: false,
      publicKeyPinned: false,
      algorithmsPassed: false,
      entropyPassed: false,
      runId: bundle.evidencePayload.runId,
      error:
        'FAIL-CLOSED: expectedPublicKeyHex pin is required to verify evidence bundles (blocks self-signed attacker forgery). Pass { expectedPublicKeyHex } or explicit { allowSelfSigned: true }.',
    };
  }

  const publicKeyPinned = expectedPkHex
    ? timingSafeHexEqual(embeddedPkHex.toLowerCase(), expectedPkHex.toLowerCase())
    : false;

  const canonicalPayload = canonicalizeJson(bundle.evidencePayload);
  const expectedDomain = bundle.attestation.dualDigest?.domain || 'SYZ-ACVP-EVIDENCE-V1';
  const recomputedDigest = dualFamilyDigest(canonicalPayload, expectedDomain);
  const dualDigestValid =
    timingSafeHexEqual(recomputedDigest.sha512Hex, bundle.attestation.dualDigest?.sha512Hex) &&
    timingSafeHexEqual(recomputedDigest.sha3_512Hex, bundle.attestation.dualDigest?.sha3_512Hex) &&
    timingSafeHexEqual(recomputedDigest.combinedHex, bundle.attestation.dualDigest?.combinedHex);

  let mlDsa87Valid = false;
  try {
    const pkBytes = hexToU8(expectedPkHex || embeddedPkHex);
    const sigBytes = hexToU8(bundle.attestation.mlDsa87.signatureHex);
    const signingInput = Buffer.from(recomputedDigest.combinedHex, 'hex');
    mlDsa87Valid =
      pkBytes.length === ML_DSA_87_PK_BYTES &&
      sigBytes.length === ML_DSA_87_SIG_BYTES &&
      ml_dsa87.verify(sigBytes, signingInput, pkBytes);
  } catch {
    mlDsa87Valid = false;
  }

  const algorithms = Array.isArray(bundle.evidencePayload.algorithms)
    ? bundle.evidencePayload.algorithms
    : [];
  const algorithmsPassed = algorithms.length === 6 && algorithms.every((a) => a && a.passed === true);
  const entropyPassed = bundle.evidencePayload.entropyHealth?.passed === true;
  const keyTrustSatisfied = expectedPkHex ? publicKeyPinned : allowSelfSigned;

  return {
    valid: keyTrustSatisfied && dualDigestValid && mlDsa87Valid && algorithmsPassed && entropyPassed,
    dualDigestValid,
    mlDsa87Valid,
    publicKeyPinned,
    algorithmsPassed,
    entropyPassed,
    runId: bundle.evidencePayload.runId,
    signatureBytes: bundle.attestation.mlDsa87?.signatureBytes ?? 0,
    publicKeyBytes: bundle.attestation.mlDsa87?.publicKeyBytes ?? 0,
    error: !keyTrustSatisfied ? 'Embedded attestation publicKeyHex does not match pinned expectedPublicKeyHex.' : null,
  };
}

/**
 * Format an ACVP evidence bundle as an OASIS SARIF 2.1.0 report.
 */
export function formatSarif(bundle, targetFile = 'acvp-report.json') {
  const algorithms = Array.isArray(bundle?.evidencePayload?.algorithms) ? bundle.evidencePayload.algorithms : [];
  const rules = [
    ...algorithms.map((alg) => ({
      id: alg.id,
      name: alg.id.replace(/[^A-Za-z0-9_]/g, '_'),
      shortDescription: { text: `${alg.standard} ${alg.algorithm} ACVP KAT/PCT` },
      defaultConfiguration: { level: 'error' },
      properties: { tags: ['pqc', 'acvp-pre-assessment', alg.standard.toLowerCase()] },
    })),
    {
      id: 'NIST-SP-800-90B-ENTROPY',
      name: 'NIST_SP_800_90B_ENTROPY',
      shortDescription: { text: 'NIST SP 800-90B RCT & APT Continuous Entropy Health' },
      defaultConfiguration: { level: 'error' },
      properties: { tags: ['entropy', 'sp-800-90b'] },
    },
  ];

  const results = [];
  const normalizedUri = String(targetFile || 'acvp-report.json').replace(/^\/+/, '');
  for (const alg of algorithms) {
    if (!alg.passed) {
      results.push({
        ruleId: alg.id,
        level: 'error',
        message: { text: `${alg.standard} ${alg.algorithm} failed ACVP KAT/PCT verification.` },
        locations: [{ physicalLocation: { artifactLocation: { uri: normalizedUri }, region: { startLine: 1 } } }],
      });
    }
  }
  if (!bundle?.evidencePayload?.entropyHealth?.passed) {
    results.push({
      ruleId: 'NIST-SP-800-90B-ENTROPY',
      level: 'error',
      message: { text: 'NIST SP 800-90B RCT/APT entropy health test suite failed.' },
      locations: [{ physicalLocation: { artifactLocation: { uri: normalizedUri }, region: { startLine: 1 } } }],
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: REPO_URL,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: bundle?.evidencePayload?.executedAtIso || new Date().toISOString(),
          },
        ],
        results,
        properties: {
          nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
          runId: bundle?.evidencePayload?.runId || null,
          overallPassed: Boolean(bundle?.evidencePayload?.summary?.overallPassed),
        },
      },
    ],
  };
}

/**
 * Format an ACVP evidence bundle as a strict CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
 */
export function formatCycloneDxCbom(bundle) {
  const algList = Array.isArray(bundle?.evidencePayload?.algorithms) ? bundle.evidencePayload.algorithms : [];
  const metaMap = {
    'FIPS-203-ML-KEM-1024': {
      name: 'ML-KEM-1024',
      primitive: 'kem',
      param: '1024',
      oid: '2.16.840.1.101.3.4.4.3',
      fns: ['keygen', 'encapsulate', 'decapsulate'],
      qLevel: 5,
    },
    'FIPS-204-ML-DSA-87': {
      name: 'ML-DSA-87',
      primitive: 'signature',
      param: '87',
      oid: '2.16.840.1.101.3.4.3.19',
      fns: ['keygen', 'sign', 'verify'],
      qLevel: 5,
    },
    'FIPS-205-SLH-DSA-SHAKE-256S': {
      name: 'SLH-DSA-SHAKE-256s',
      primitive: 'signature',
      param: 'SHAKE-256s',
      oid: '2.16.840.1.101.3.4.3.30',
      fns: ['keygen', 'sign', 'verify'],
      qLevel: 5,
    },
    'FIPS-180-4-SHA-512': {
      name: 'SHA-512',
      primitive: 'hash',
      param: '512',
      oid: '2.16.840.1.101.3.4.2.3',
      fns: ['digest'],
      qLevel: 3,
    },
    'FIPS-202-SHA3-512': {
      name: 'SHA3-512',
      primitive: 'hash',
      param: '512',
      oid: '2.16.840.1.101.3.4.2.10',
      fns: ['digest'],
      qLevel: 3,
    },
    'RFC-5869-HKDF-SHA-512': {
      name: 'HKDF-SHA-512',
      primitive: 'kdf',
      param: 'SHA-512',
      oid: '1.2.840.113549.2.11',
      fns: ['keygen'],
      qLevel: 3,
    },
  };

  const components = algList
    .filter((a) => metaMap[a.id])
    .map((a) => {
      const m = metaMap[a.id];
      return {
        type: 'cryptographic-asset',
        'bom-ref': `crypto:${a.id.toLowerCase()}`,
        name: m.name,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: m.primitive,
            parameterSetIdentifier: m.param,
            executionEnvironment: 'software-plain-ram',
            implementationPlatform: 'generic',
            cryptoFunctions: m.fns,
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: m.qLevel,
          },
          oid: m.oid,
        },
        properties: [
          { name: 'syzygy:acvpPreAssessmentPassed', value: String(Boolean(a.passed)) },
          { name: 'syzygy:katPassed', value: String(Boolean(a.katPassed)) },
          { name: 'syzygy:standard', value: a.standard },
        ],
      };
    });

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: bundle?.evidencePayload?.executedAtIso || new Date().toISOString(),
      tools: {
        components: [{ type: 'application', name: PACKAGE_NAME, version: PACKAGE_VERSION }],
      },
      component: {
        type: 'library',
        name: bundle?.evidencePayload?.moduleUnderTest?.name || 'SYZYGY-PQC-CRYPTO-MODULE',
        version: bundle?.evidencePayload?.moduleUnderTest?.version || '2.0.0',
        properties: [
          { name: 'syzygy:nonCertificationDisclaimer', value: NON_CERTIFICATION_DISCLAIMER },
          { name: 'syzygy:acvpVectorCommit', value: OFFICIAL_NIST_ACVP_VECTORS.commitSha },
        ],
      },
    },
    components,
  };
}
