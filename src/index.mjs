/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/fips-acvp-harness@1.0.0
 * Real Live NIST FIPS 140-3 CMVP ACVP Known-Answer Tests (KAT), Pairwise Consistency Tests (PCT),
 * and NIST SP 800-90B Continuous Entropy Health Tests (RCT / APT) with FIPS 204 ML-DSA-87 Attestation.
 *
 * Runtime dependencies: ONLY `@noble/post-quantum` (^0.8.0) + Node.js 22 built-ins (`node:crypto`).
 */

import crypto from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_NAME = '@syzygy-pqc/fips-acvp-harness';
export const PACKAGE_VERSION = '1.0.0';
export const SCHEMA_VERSION = 'SYZ-ACVP-EVIDENCE-V1';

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

/**
 * Authoritative Known-Answer Test (KAT) vectors:
 *  - FIPS 180-4 SHA-512 NIST CAVP short-message "abc" & empty ""
 *  - FIPS 202 SHA3-512 NIST "abc" & empty ""
 *  - RFC 5869 HKDF-SHA-512 Test Case 1 inputs (PRK + 42-byte OKM)
 *  - Deterministic seeded FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87 ACVP KAT digests
 */
export const KAT_VECTORS = Object.freeze({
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
    ikmHex: '0b'.repeat(22),
    saltHex: '000102030405060708090a0b0c',
    infoHex: 'f0f1f2f3f4f5f6f7f8f9',
    lengthBytes: 42,
    expectedPrkHex:
      '665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237',
    expectedOkmHex:
      '832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb',
  }),
  mlKem1024: Object.freeze({
    seedHex: Buffer.from(Uint8Array.from({ length: 64 }, (_, i) => i)).toString('hex'),
    encapMsgHex: Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i)).toString('hex'),
    expectedEkSha256: 'c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530',
    expectedDkSha256: '3a2a676c5a242ee683cb6097c8f3e64fbef4d90267f9250ec2beab8f99621fad',
    expectedCtSha256: 'ed94c4d368750d7afcae38a6e5a5d351840a8c66c6da49907f6ebfbdd402c2d3',
    expectedSharedSecretHex: '7d9404fdb9a12fafe778c3cec2c017de229fdb1c8564964830db5541970e8079',
    expectedImplicitRejectHex: 'd35f7dfb8f0945bf574a3b2ae51630bb7766e769b68cb6983bab3e337f4b97dc',
  }),
  mlDsa87: Object.freeze({
    seedHex: Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => i)).toString('hex'),
    messageUtf8: 'abc',
    expectedPkSha256: '91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd',
    expectedSkSha256: '764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435',
    expectedSigSha256: '91e6609815657b405b6868f9d7ef71ee7882e62a3f5609657156007cdd9a2137',
  }),
});

// ============================================================================
// Deterministic Canonicalization & Constant-Time Digest Helpers
// ============================================================================

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  if (aHex.length !== bHex.length || aHex.length % 2 !== 0) return false;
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

/**
 * Deterministic sorted-key JSON serialization for domain-separated signatures.
 */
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

/**
 * Length-extension-safe Dual-Family Digest (`SHA-512 || SHA3-512`) with explicit domain separation.
 */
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
// 1. NIST ACVP Known-Answer Tests (KAT) & Pairwise Consistency Tests (PCT)
// ============================================================================

/**
 * FIPS 203 ML-KEM-1024:
 *   - Deterministic seeded keygen / encapsulate / decapsulate KAT
 *   - Fresh CSPRNG Pairwise Consistency Test (PCT)
 *   - 1-byte ciphertext implicit-rejection check (verified independently against SHAKE256(z || c', 32))
 */
export function runMlKem1024AcvpTest() {
  const start = performance.now();

  // 1. Deterministic KAT
  const seed = Uint8Array.from(Buffer.from(KAT_VECTORS.mlKem1024.seedHex, 'hex'));
  const encapMsg = Uint8Array.from(Buffer.from(KAT_VECTORS.mlKem1024.encapMsgHex, 'hex'));
  const zSecret = seed.slice(32, 64);

  const kp1 = ml_kem1024.keygen(seed);
  const kp2 = ml_kem1024.keygen(seed);
  const keygenDeterministic =
    timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) &&
    timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);

  const ekSha256 = sha256Hex(kp1.publicKey);
  const dkSha256 = sha256Hex(kp1.secretKey);

  const enc1 = ml_kem1024.encapsulate(kp1.publicKey, encapMsg);
  const enc2 = ml_kem1024.encapsulate(kp2.publicKey, encapMsg);
  const encapsDeterministic =
    timingSafeBytesEqual(enc1.cipherText, enc2.cipherText) &&
    timingSafeBytesEqual(enc1.sharedSecret, enc2.sharedSecret);

  const ctSha256 = sha256Hex(enc1.cipherText);
  const ssHex = Buffer.from(enc1.sharedSecret).toString('hex');
  const decKat = ml_kem1024.decapsulate(enc1.cipherText, kp1.secretKey);
  const katDecapsMatch = timingSafeBytesEqual(decKat, enc1.sharedSecret);

  const katVectorMatched =
    keygenDeterministic &&
    encapsDeterministic &&
    katDecapsMatch &&
    timingSafeHexEqual(ekSha256, KAT_VECTORS.mlKem1024.expectedEkSha256) &&
    timingSafeHexEqual(dkSha256, KAT_VECTORS.mlKem1024.expectedDkSha256) &&
    timingSafeHexEqual(ctSha256, KAT_VECTORS.mlKem1024.expectedCtSha256) &&
    timingSafeHexEqual(ssHex, KAT_VECTORS.mlKem1024.expectedSharedSecretHex);

  // 2. 1-byte ciphertext implicit-rejection check on KAT (FIPS 203 Alg. 18: K_bar = J(z || c') = SHAKE256(z || c', 32))
  const tamperedKatCt = new Uint8Array(enc1.cipherText);
  tamperedKatCt[0] ^= 0x01;
  const implicitRejectKatSs = ml_kem1024.decapsulate(tamperedKatCt, kp1.secretKey);
  const implicitRejectKatHex = Buffer.from(implicitRejectKatSs).toString('hex');
  const independentShake256J = crypto
    .createHash('shake256', { outputLength: 32 })
    .update(Buffer.concat([Buffer.from(zSecret), Buffer.from(tamperedKatCt)]))
    .digest('hex');

  const katImplicitRejectionPassed =
    implicitRejectKatSs.length === ML_KEM_1024_SS_BYTES &&
    !timingSafeBytesEqual(implicitRejectKatSs, enc1.sharedSecret) &&
    timingSafeHexEqual(implicitRejectKatHex, independentShake256J) &&
    timingSafeHexEqual(implicitRejectKatHex, KAT_VECTORS.mlKem1024.expectedImplicitRejectHex);

  // 3. Fresh CSPRNG Pairwise Consistency Test (PCT) + 1-byte ciphertext implicit rejection
  const pctKp = ml_kem1024.keygen();
  const pctEnc = ml_kem1024.encapsulate(pctKp.publicKey);
  const pctDec = ml_kem1024.decapsulate(pctEnc.cipherText, pctKp.secretKey);
  const pctLengthsValid =
    pctKp.publicKey.length === ML_KEM_1024_PK_BYTES &&
    pctKp.secretKey.length === ML_KEM_1024_SK_BYTES &&
    pctEnc.cipherText.length === ML_KEM_1024_CT_BYTES &&
    pctEnc.sharedSecret.length === ML_KEM_1024_SS_BYTES;
  const pctPassed = pctLengthsValid && timingSafeBytesEqual(pctEnc.sharedSecret, pctDec);

  const tamperedPctCt = new Uint8Array(pctEnc.cipherText);
  tamperedPctCt[Math.floor(tamperedPctCt.length / 2)] ^= 0x80;
  const pctImplicitRejectSs = ml_kem1024.decapsulate(tamperedPctCt, pctKp.secretKey);
  const pctImplicitRejectionPassed =
    pctImplicitRejectSs.length === ML_KEM_1024_SS_BYTES &&
    !timingSafeBytesEqual(pctImplicitRejectSs, pctEnc.sharedSecret);

  const passed =
    katVectorMatched &&
    katImplicitRejectionPassed &&
    pctPassed &&
    pctImplicitRejectionPassed;

  return {
    id: 'FIPS-203-ML-KEM-1024',
    standard: 'NIST FIPS 203',
    algorithm: 'ML-KEM-1024',
    category: 'Key Encapsulation Mechanism (CNSA 2.0 Cat-5)',
    testTypes: ['ACVP-KAT-Deterministic', 'PCT-CSPRNG', 'Implicit-Rejection-1B-Tamper'],
    passed,
    katPassed: katVectorMatched,
    pctPassed,
    tamperOrImplicitRejectPassed: katImplicitRejectionPassed && pctImplicitRejectionPassed,
    keySizes: {
      publicKeyBytes: pctKp.publicKey.length,
      secretKeyBytes: pctKp.secretKey.length,
      ciphertextBytes: pctEnc.cipherText.length,
      sharedSecretBytes: pctEnc.sharedSecret.length,
    },
    evidence: {
      keygenDeterministic,
      encapsDeterministic,
      katEkSha256: ekSha256,
      katCtSha256: ctSha256,
      katSharedSecretHex: ssHex,
      katImplicitRejectHex: implicitRejectKatHex,
      independentShake256JVerified: timingSafeHexEqual(implicitRejectKatHex, independentShake256J),
      pctPublicKeySha256: sha256Hex(pctKp.publicKey),
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * FIPS 204 ML-DSA-87:
 *   - Deterministic seeded keygen / sign / verify KAT
 *   - Fresh CSPRNG Pairwise Consistency Test (PCT)
 *   - 1-byte signature tamper rejection + 1-byte message tamper rejection
 */
export function runMlDsa87AcvpTest() {
  const start = performance.now();

  // 1. Deterministic KAT
  const seed = Uint8Array.from(Buffer.from(KAT_VECTORS.mlDsa87.seedHex, 'hex'));
  const katMsg = new TextEncoder().encode(KAT_VECTORS.mlDsa87.messageUtf8);

  const kp1 = ml_dsa87.keygen(seed);
  const kp2 = ml_dsa87.keygen(seed);
  const keygenDeterministic =
    timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) &&
    timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);

  const sig1 = ml_dsa87.sign(katMsg, kp1.secretKey, { extraEntropy: false });
  const sig2 = ml_dsa87.sign(katMsg, kp2.secretKey, { extraEntropy: false });
  const signDeterministic = timingSafeBytesEqual(sig1, sig2);
  const katVerified = ml_dsa87.verify(sig1, katMsg, kp1.publicKey);

  const pkSha256 = sha256Hex(kp1.publicKey);
  const skSha256 = sha256Hex(kp1.secretKey);
  const sigSha256 = sha256Hex(sig1);

  const katPassed =
    keygenDeterministic &&
    signDeterministic &&
    katVerified &&
    sig1.length === ML_DSA_87_SIG_BYTES &&
    timingSafeHexEqual(pkSha256, KAT_VECTORS.mlDsa87.expectedPkSha256) &&
    timingSafeHexEqual(skSha256, KAT_VECTORS.mlDsa87.expectedSkSha256) &&
    timingSafeHexEqual(sigSha256, KAT_VECTORS.mlDsa87.expectedSigSha256);

  // 2. Fresh CSPRNG Pairwise Consistency Test (PCT)
  const pctKp = ml_dsa87.keygen();
  const pctMsg = Buffer.concat([
    Buffer.from('SYZYGY-FIPS-204-ML-DSA-87-PCT|', 'utf8'),
    crypto.randomBytes(32),
  ]);
  const pctSig = ml_dsa87.sign(pctMsg, pctKp.secretKey);
  const pctLengthsValid =
    pctKp.publicKey.length === ML_DSA_87_PK_BYTES &&
    pctKp.secretKey.length === ML_DSA_87_SK_BYTES &&
    pctSig.length === ML_DSA_87_SIG_BYTES;
  const pctPassed = pctLengthsValid && ml_dsa87.verify(pctSig, pctMsg, pctKp.publicKey);

  // 3. 1-byte tamper rejection (both signature & message)
  const tamperedSig = new Uint8Array(pctSig);
  tamperedSig[0] ^= 0x01;
  const sigTamperRejected = !ml_dsa87.verify(tamperedSig, pctMsg, pctKp.publicKey);

  const tamperedMsg = new Uint8Array(pctMsg);
  tamperedMsg[tamperedMsg.length - 1] ^= 0x01;
  const msgTamperRejected = !ml_dsa87.verify(pctSig, tamperedMsg, pctKp.publicKey);

  const tamperRejected = sigTamperRejected && msgTamperRejected;
  const passed = katPassed && pctPassed && tamperRejected;

  return {
    id: 'FIPS-204-ML-DSA-87',
    standard: 'NIST FIPS 204',
    algorithm: 'ML-DSA-87',
    category: 'Lattice Digital Signature (CNSA 2.0 Cat-5)',
    testTypes: ['ACVP-KAT-Deterministic', 'PCT-CSPRNG', 'Tamper-Rejection-1B'],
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
      signDeterministic,
      katPkSha256: pkSha256,
      katSigSha256: sigSha256,
      pctPublicKeySha256: sha256Hex(pctKp.publicKey),
      sigTamperRejected,
      msgTamperRejected,
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * FIPS 205 SLH-DSA-SHAKE-256s:
 *   - Real Stateless Hash-Based Pairwise Consistency Test (PCT)
 *   - 1-byte signature tamper rejection + 1-byte message tamper rejection
 */
export function runSlhDsaShake256sAcvpTest() {
  const start = performance.now();

  const tKeygen0 = performance.now();
  const kp = slh_dsa_shake_256s.keygen();
  const keygenMs = Number((performance.now() - tKeygen0).toFixed(2));

  const pctMsg = Buffer.concat([
    Buffer.from('SYZYGY-FIPS-205-SLH-DSA-SHAKE-256S-PCT|', 'utf8'),
    crypto.randomBytes(24),
  ]);

  const tSign0 = performance.now();
  const sig = slh_dsa_shake_256s.sign(pctMsg, kp.secretKey, { extraEntropy: false });
  const signMs = Number((performance.now() - tSign0).toFixed(2));

  const tVerify0 = performance.now();
  const verified = slh_dsa_shake_256s.verify(sig, pctMsg, kp.publicKey);
  const verifyMs = Number((performance.now() - tVerify0).toFixed(2));

  const lengthsValid =
    kp.publicKey.length === SLH_DSA_SHAKE_256S_PK_BYTES &&
    kp.secretKey.length === SLH_DSA_SHAKE_256S_SK_BYTES &&
    sig.length === SLH_DSA_SHAKE_256S_SIG_BYTES;
  const pctPassed = lengthsValid && verified;

  const tamperedSig = new Uint8Array(sig);
  tamperedSig[tamperedSig.length - 1] ^= 0x80;
  const sigTamperRejected = !slh_dsa_shake_256s.verify(tamperedSig, pctMsg, kp.publicKey);

  const tamperedMsg = new Uint8Array(pctMsg);
  tamperedMsg[0] ^= 0x01;
  const msgTamperRejected = !slh_dsa_shake_256s.verify(sig, tamperedMsg, kp.publicKey);

  const tamperRejected = sigTamperRejected && msgTamperRejected;
  const passed = pctPassed && tamperRejected;

  return {
    id: 'FIPS-205-SLH-DSA-SHAKE-256S',
    standard: 'NIST FIPS 205',
    algorithm: 'SLH-DSA-SHAKE-256s',
    category: 'Stateless Hash-Based Signature (Cat-5 Lattice-Independent)',
    testTypes: ['PCT-CSPRNG', 'Tamper-Rejection-1B'],
    passed,
    katPassed: null,
    pctPassed,
    tamperOrImplicitRejectPassed: tamperRejected,
    keySizes: {
      publicKeyBytes: kp.publicKey.length,
      secretKeyBytes: kp.secretKey.length,
      signatureBytes: sig.length,
    },
    evidence: {
      publicKeySha256: sha256Hex(kp.publicKey),
      signatureSha256: sha256Hex(sig),
      sigTamperRejected,
      msgTamperRejected,
      timingsMs: { keygenMs, signMs, verifyMs },
    },
    elapsedMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * FIPS 180-4 SHA-512:
 *   - Official NIST CAVP short-message "abc" exact hex KAT
 *   - Official empty-message "" KAT + 1-bit avalanche check
 */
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
    testTypes: ['ACVP-CAVP-ShortMsg-KAT', 'EmptyMsg-KAT', 'Avalanche-1b-Check'],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: {
      digestBytes: abcDigest.length,
      blockBytes: 128,
    },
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

/**
 * FIPS 202 SHA3-512:
 *   - Official NIST FIPS 202 "abc" exact hex KAT
 *   - Official empty-message "" KAT + 1-bit avalanche check
 */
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
    testTypes: ['ACVP-ShortMsg-KAT', 'EmptyMsg-KAT', 'Avalanche-1b-Check'],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: {
      digestBytes: abcDigest.length,
      rateBytes: 72,
    },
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

/**
 * RFC 5869 HKDF-SHA-512:
 *   - Exact RFC 5869 Test Case 1 parameters (IKM=0x0b*22, salt, info, L=42) under SHA-512
 *   - Verifies both Node `crypto.hkdfSync('sha512', ...)` and independent RFC 5869 HMAC-SHA-512 Extract+Expand
 *   - Verifies 1-bit `info` domain separation
 */
export function runHkdfSha512AcvpTest() {
  const start = performance.now();

  const ikm = Buffer.from(KAT_VECTORS.hkdfSha512.ikmHex, 'hex');
  const salt = Buffer.from(KAT_VECTORS.hkdfSha512.saltHex, 'hex');
  const info = Buffer.from(KAT_VECTORS.hkdfSha512.infoHex, 'hex');
  const lengthBytes = KAT_VECTORS.hkdfSha512.lengthBytes;

  // Node native HKDF-SHA-512
  const nativeOkm = Buffer.from(crypto.hkdfSync('sha512', ikm, salt, info, lengthBytes));
  const nativeOkmHex = nativeOkm.toString('hex');

  // Independent explicit RFC 5869 §2.2 Extract + §2.3 Expand cross-check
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
    testTypes: ['RFC5869-KAT-Extract-Expand', 'Independent-HMAC-CrossCheck', 'Info-Domain-Separation'],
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
  for (let i = 2; i <= n; i += 1) {
    sum += Math.log(i);
  }
  return sum;
}

function binomialPmf(n, k, p) {
  if (k < 0 || k > n) return 0;
  if (p <= 0) return k === 0 ? 1 : 0;
  if (p >= 1) return k === n ? 1 : 0;
  const logComb = logFactorial(n) - logFactorial(k) - logFactorial(n - k);
  return Math.exp(logComb + k * Math.log(p) + (n - k) * Math.log(1 - p));
}

/**
 * NIST SP 800-90B §4.4.1 Repetition Count Test (RCT) cutoff:
 *   C = 1 + ceil(-log2(alpha) / H)
 * For default alpha = 2^-20 (-log2(alpha) = 20):
 *   H=8 -> 4, H=6 -> 5, H=4 -> 6, H=2 -> 11, H=1 -> 21
 */
export function computeRctCutoff(
  minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
  alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT,
) {
  if (!(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError('minEntropyBits must be in (0, 8].');
  }
  if (!(alphaExponent > 0 && alphaExponent <= 64)) {
    throw new RangeError('alphaExponent must be in (0, 64].');
  }
  return 1 + Math.ceil(alphaExponent / minEntropyBits);
}

/**
 * NIST SP 800-90B §4.4.2 Adaptive Proportion Test (APT) exact binomial cutoff:
 *   C = 1 + CRITBINOM(W, 2^(-H), 1 - alpha)
 * Computed directly from the upper tail sum for full IEEE-754 precision near 1.0,
 * matching NIST SP 800-90B Table 2 exactly for W = 512, alpha = 2^-20:
 *   H=1 -> 311, H=2 -> 177, H=3 -> 103, H=4 -> 62, H=5 -> 39, H=6 -> 25, H=7 -> 18, H=8 -> 13.
 */
export function computeAptCutoff(
  windowSize = SP800_90B_DEFAULT_WINDOW_SIZE,
  minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
  alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT,
) {
  if (!Number.isInteger(windowSize) || windowSize < 64) {
    throw new RangeError('windowSize must be an integer >= 64.');
  }
  if (!(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError('minEntropyBits must be in (0, 8].');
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

/**
 * Reference NIST SP 800-90B cutoff table across H = 1..8 bits/sample.
 */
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

/**
 * NIST SP 800-90B §4.4.1 Repetition Count Test (RCT) over byte samples.
 */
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

/**
 * NIST SP 800-90B §4.4.2 Adaptive Proportion Test (APT) over non-overlapping windows of W = 512 bytes.
 */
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
      if (buf[startIdx + j] === targetByte) {
        count += 1;
      }
    }
    if (count > maxWindowCount) {
      maxWindowCount = count;
    }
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

/**
 * Computes empirical Shannon entropy, Most Common Value (MCV) min-entropy estimate,
 * unique byte coverage, and a 16-bin nibble distribution histogram.
 */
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

/**
 * Full NIST SP 800-90B Continuous Entropy Health Suite:
 *   1. Live OS CSPRNG (`crypto.randomBytes(4096)`) -> MUST PASS both RCT & APT.
 *   2. Synthetic Fault #1 (`stuck_at_zero`, 0x00 repeated) -> MUST FAIL RCT & APT (caught cleanly).
 *   3. Synthetic Fault #2 (`low_entropy_biased`, alternating 0xA5 + counter) -> evades RCT, MUST FAIL APT (caught cleanly).
 */
export function runSp80090bEntropySuite(options = {}) {
  const start = performance.now();
  const sampleBytes = Math.max(
    SP800_90B_DEFAULT_WINDOW_SIZE,
    Number(options.sampleBytes ?? SP800_90B_DEFAULT_SAMPLE_BYTES),
  );
  const minEntropyBits = Number(options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS);
  const alphaExponent = Number(options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT);
  const windowSize = Number(options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE);

  const testOpts = { minEntropyBits, alphaExponent, windowSize };

  // 1. Live OS CSPRNG buffer
  const liveBuf = crypto.randomBytes(sampleBytes);
  const liveRct = runRepetitionCountTest(liveBuf, testOpts);
  const liveApt = runAdaptiveProportionTest(liveBuf, testOpts);
  const liveMetrics = computeByteEntropyMetrics(liveBuf);
  const livePassed = liveRct.passed && liveApt.passed;

  // 2. Synthetic Fault #1: Stuck-at-zero (simulates dead TRNG / frozen hardware noise rail)
  const stuckZeroBuf = Buffer.alloc(sampleBytes, 0x00);
  const stuckRct = runRepetitionCountTest(stuckZeroBuf, testOpts);
  const stuckApt = runAdaptiveProportionTest(stuckZeroBuf, testOpts);
  const stuckMetrics = computeByteEntropyMetrics(stuckZeroBuf);
  const stuckDetectedCleanly = !stuckRct.passed && !stuckApt.passed;

  // 3. Synthetic Fault #2: Low-entropy alternating bias (0xA5 on even bytes, counter on odd bytes)
  // Designed to show why SP 800-90B mandates BOTH RCT and APT: short runs evade RCT, while APT catches bias!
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
      source: 'node:crypto randomBytes (OS CSPRNG)',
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
// 3. Full ACVP Suite Runner & FIPS 204 ML-DSA-87 Evidence Attestation
// ============================================================================

/**
 * Executes all 6 real NIST ACVP KAT/PCT algorithm suites + NIST SP 800-90B RCT/APT
 * continuous entropy checks, seals the canonical JSON evidence bundle with
 * SHA-512||SHA3-512 + FIPS 204 ML-DSA-87 (4,627 B signature), and self-verifies.
 */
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
    runId,
    executedAtIso,
    harnessPackage: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    moduleUnderTest: {
      name: options.moduleName || 'SYZYGY-PQC-CRYPTO-MODULE',
      version: options.moduleVersion || '2.0.0',
      standardsTarget: [
        'FIPS 140-3 / ISO/IEC 19790:2012',
        'EUCC Common Criteria (EU) 2024/482',
        'EU CRA (EU) 2024/2847 (Dec 11, 2027)',
        'NSA CNSA 2.0 Category 5',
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

  const selfCheck = verifyAcvpEvidenceBundle(bundle);
  if (!selfCheck.valid) {
    throw new Error('FIPS 204 ML-DSA-87 ACVP evidence bundle self-verification failed.');
  }

  return bundle;
}

/**
 * Verifies an ACVP JSON Evidence Bundle offline using only its canonical payload,
 * dual-family digest (`SHA-512||SHA3-512`), and embedded FIPS 204 `ML-DSA-87` public key & signature.
 */
export function verifyAcvpEvidenceBundle(bundle) {
  if (!bundle || typeof bundle !== 'object' || !bundle.evidencePayload || !bundle.attestation) {
    return {
      valid: false,
      dualDigestValid: false,
      mlDsa87Valid: false,
      algorithmsPassed: false,
      entropyPassed: false,
      error: 'Malformed ACVP evidence bundle structure.',
    };
  }

  const canonicalPayload = canonicalizeJson(bundle.evidencePayload);
  const expectedDomain = bundle.attestation.dualDigest?.domain || 'SYZ-ACVP-EVIDENCE-V1';
  const recomputedDigest = dualFamilyDigest(canonicalPayload, expectedDomain);
  const dualDigestValid =
    timingSafeHexEqual(recomputedDigest.sha512Hex, bundle.attestation.dualDigest?.sha512Hex) &&
    timingSafeHexEqual(recomputedDigest.sha3_512Hex, bundle.attestation.dualDigest?.sha3_512Hex) &&
    timingSafeHexEqual(recomputedDigest.combinedHex, bundle.attestation.dualDigest?.combinedHex);

  let mlDsa87Valid = false;
  try {
    const pkBytes = Uint8Array.from(Buffer.from(bundle.attestation.mlDsa87.publicKeyHex, 'hex'));
    const sigBytes = Uint8Array.from(Buffer.from(bundle.attestation.mlDsa87.signatureHex, 'hex'));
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

  return {
    valid: dualDigestValid && mlDsa87Valid && algorithmsPassed && entropyPassed,
    dualDigestValid,
    mlDsa87Valid,
    algorithmsPassed,
    entropyPassed,
    runId: bundle.evidencePayload.runId,
    signatureBytes: bundle.attestation.mlDsa87?.signatureBytes ?? 0,
    publicKeyBytes: bundle.attestation.mlDsa87?.publicKeyBytes ?? 0,
  };
}
