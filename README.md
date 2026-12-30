# `@syzygy-pqc/fips-acvp-harness`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Ffips-acvp-harness?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/fips-acvp-harness)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 NIST FIPS 140-3 CMVP ACVP Known-Answer Test (KAT), Pairwise Consistency Test (PCT), and NIST SP 800-90B Continuous Entropy Health (`RCT` / `APT`) Harness & CLI.**

Designed for automated FIPS 140-3 (ISO/IEC 19790), EUCC Common Criteria (Commission Implementing Regulation (EU) 2024/482), and EU Cyber Resilience Act (EU CRA — Dec 11, 2027) cryptographic assurance pipelines.

## Cryptographic Coverage (Live Execution — Zero Mocks)

| Standard | Algorithm | Test Suite Coverage |
| :--- | :--- | :--- |
| **NIST FIPS 203** | `ML-KEM-1024` | Deterministic seeded KAT (`d\|\|z`, `m`), CSPRNG PCT (`1,568 B` pk / `1,568 B` ct / `32 B` ss), and 1-byte ciphertext implicit-rejection check verified independently against `SHAKE256(z \|\| c', 32)` |
| **NIST FIPS 204** | `ML-DSA-87` | Deterministic seeded KAT (`xi`, `"abc"`), CSPRNG PCT (`2,592 B` pk / `4,627 B` sig), and 1-byte signature & message tamper rejection |
| **NIST FIPS 205** | `SLH-DSA-SHAKE-256s` | Stateless hash-based PCT (`64 B` pk / `29,792 B` sig) and 1-byte signature & message tamper rejection |
| **NIST FIPS 180-4** | `SHA-512` | Official NIST CAVP short-message `"abc"` exact hex KAT (`ddaf35a1...a49f`) + empty-input KAT + 1-bit avalanche check |
| **NIST FIPS 202** | `SHA3-512` | Official NIST `"abc"` exact hex KAT (`b751850b...53f0`) + empty-input KAT + 1-bit avalanche check |
| **IETF RFC 5869** | `HKDF-SHA-512` | Exact RFC 5869 Test Case 1 inputs (`IKM=0x0b*22`, `salt`, `info`, `L=42`) verifying both `HKDF-Extract` PRK and `HKDF-Expand` OKM against independent HMAC-SHA-512 cross-check |
| **NIST SP 800-90B** | `RCT` & `APT` | Repetition Count Test (`C = 1 + ceil(-log2(alpha)/H)`, `alpha = 2^-20`) and Adaptive Proportion Test (`W = 512`, exact binomial cutoff) on live `crypto.randomBytes(4096)` (PASS) + synthetic stuck-at-zero and low-entropy biased fault buffers (FAIL caught cleanly) |

Every `runFullAcvpSuite()` evidence bundle is canonically serialized, dual-hashed (`SHA-512||SHA3-512`), and cryptographically signed with **FIPS 204 ML-DSA-87** (`4,627 B` signature).

## Supply-Chain Footprint

- **Runtime dependencies**: `@noble/post-quantum` (`^0.8.0`) + Node.js 22 built-ins (`node:crypto`).
- **Air-gapped offline execution**: zero telemetry, zero external network calls.

## CLI Usage

```bash
# 1. Run full ACVP KAT/PCT + SP 800-90B + ML-DSA-87 attestation self-test
node bin/fips-acvp-harness.mjs selftest

# 2. Execute full suite and write ML-DSA-87 signed ACVP JSON Evidence Bundle
node bin/fips-acvp-harness.mjs run --out=acvp-report.json

# 3. Run NIST SP 800-90B Continuous Entropy Health Tests (CSPRNG + synthetic fault checks)
node bin/fips-acvp-harness.mjs entropy-check
```

## Docker Usage

```bash
docker build -t syzygy-fips-acvp-harness:1.0.0 .
docker run --rm syzygy-fips-acvp-harness:1.0.0
docker run --rm syzygy-fips-acvp-harness:1.0.0 entropy-check
```

## Programmatic API

```js
import {
  runFullAcvpSuite,
  verifyAcvpEvidenceBundle,
  runSp80090bEntropySuite,
} from '@syzygy-pqc/fips-acvp-harness';

const bundle = runFullAcvpSuite({
  moduleName: 'SYZYGY-PQC-CRYPTO-MODULE',
  moduleVersion: '2.0.0',
});
const verification = verifyAcvpEvidenceBundle(bundle);
console.log(verification.valid, bundle.attestation.mlDsa87.signatureBytes); // true, 4627

const entropy = runSp80090bEntropySuite({ sampleBytes: 4096, minEntropyBits: 6 });
console.log(entropy.passed, entropy.liveCsprng.rct.passed, entropy.stuckAtZeroFault.faultDetectedCleanly);
```

## License

Apache-2.0 — Copyright 2026 Syzygy Holdings B.V.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/fips-acvp-harness` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`CMVP / EUCC Accelerator`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
