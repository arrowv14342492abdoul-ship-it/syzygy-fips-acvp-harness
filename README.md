# `@syzygy-pqc/fips-acvp-harness`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Ffips-acvp-harness?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/fips-acvp-harness)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Independent Apache-2.0 Pre-Assessment Cryptographic Self-Test Harness & CLI executing Official Pinned NIST `usnistgov/ACVP-Server` Known-Answer Test (KAT) Vectors, Pairwise Consistency Tests (PCT), NIST SP 800-90B Continuous Entropy Health (`RCT` / `APT`), Pinned ML-DSA-87 Attestation Verification, OASIS SARIF 2.1.0, and CycloneDX 1.6 CBOM.**

> **IMPORTANT — NIST CMVP / CAVP Non-Certification Disclaimer:** `@syzygy-pqc/fips-acvp-harness` is an **independent open-source engineering pre-assessment and regression test harness** developed by Syzygy Holdings B.V. Executing this tool or generating signed `SYZ-ACVP-EVIDENCE-V1` bundles **does NOT constitute NIST Cryptographic Module Validation Program (CMVP) validation, CAVP/ACVTS algorithm certification, accredited CSTL laboratory testing, or a FIPS 140-3 certificate**. Formal FIPS 140-3 / EUCC certification requires accredited laboratory evaluation and official NIST ACVTS server submission.

Designed for pre-assessment CI/CD readiness against FIPS 140-3 (ISO/IEC 19790), EUCC Common Criteria (Commission Implementing Regulation (EU) 2024/482), and EU Cyber Resilience Act (EU CRA — Dec 11, 2027).

## Cryptographic Coverage (Official Pinned NIST ACVP-Server Vectors — Zero Mocks)

Official PQC vectors are extracted verbatim from [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (pinned commit `3adf0837732eab0f801b387692b2db2166687208`) in [`src/nistAcvpVectors.mjs`](./src/nistAcvpVectors.mjs):

| Standard | Algorithm | Official Vector Provenance & Live Test Coverage |
| :--- | :--- | :--- |
| **NIST FIPS 203** | `ML-KEM-1024` | Official `ML-KEM-keyGen-FIPS203` (`vsId:42/tgId:3/tcId:51`) + `ML-KEM-encapDecap-FIPS203` (`vsId:42/tgId:3/tcId:51`) KATs, **FIPS 203 §7.2 encapsulation-key modulus rejection (`coeff >= q = 3329`)**, CSPRNG PCT (`1,568 B` pk / `1,568 B` ct / `32 B` ss), and 1-byte ciphertext implicit rejection independently checked against `SHAKE256(z \|\| c', 32)` |
| **NIST FIPS 204** | `ML-DSA-87` | Official `ML-DSA-keyGen-FIPS204` (`vsId:42/tgId:3/tcId:51`) + `ML-DSA-sigGen-FIPS204` pure external with 53-byte context (`vsId:42/tgId:5/tcId:65`) KATs, context-mismatch rejection, CSPRNG PCT (`2,592 B` pk / `4,627 B` sig), and 1-byte signature & message tamper rejection |
| **NIST FIPS 205** | `SLH-DSA-SHAKE-256s` | Official `SLH-DSA-keyGen-FIPS205` (`vsId:53/tgId:10/tcId:91`) + `SLH-DSA-sigGen-FIPS205` pure external with 255-byte context (`vsId:53/tgId:29/tcId:252`) KATs, CSPRNG PCT (`64 B` pk / `29,792 B` sig), and 1-byte signature & message tamper rejection |
| **NIST FIPS 180-4** | `SHA-512` | Official NIST `"abc"` (`ddaf35a1...a49f`) + empty `""` exact hex KATs + 1-bit avalanche check |
| **NIST FIPS 202** | `SHA3-512` | Official NIST `"abc"` (`b751850b...53f0`) + empty `""` exact hex KATs + 1-bit avalanche check |
| **IETF RFC 5869** | `HKDF-SHA-512` | Derived SHA-512 cross-check using RFC 5869 Test Case 1 inputs (`IKM=0x0b*22`, `salt`, `info`, `L=42`; note RFC 5869 Appendix A publishes Test Case 1 outputs only for SHA-256/SHA-1) cross-verified independently against explicit HMAC-SHA-512 Extract + Expand |
| **NIST SP 800-90B** | `RCT` & `APT` | Exact Table 2 (`W = 512`, `alpha = 2^-20`) cutoffs evaluated on live OS CSPRNG + synthetic stuck-at-zero and alternating low-entropy fault streams. **Caveat:** `node:crypto randomBytes()` is a conditioned OS CSPRNG, not an unconditioned raw physical entropy noise source as required for formal SP 800-90B ESV submission |

Every `runFullAcvpSuite()` evidence bundle is canonically serialized, dual-hashed (`SHA-512||SHA3-512`), and cryptographically signed with **FIPS 204 ML-DSA-87** (`4,627 B` signature). Offline verification (`verify <bundle.json> --pubkey-hex=<hex>`) **fails closed** unless the caller explicitly pins the trusted public key!

## Supply-Chain Footprint (`1` Audited Runtime Dependency)

- **Runtime dependencies (`1`)**: `@noble/post-quantum` (`^0.8.0`) + Node.js (`>= 22.0.0`) built-ins (`node:crypto`).
- **Air-gapped offline execution**: zero telemetry, zero external network calls; `action.yml` runs pre-bundled `dist/action-cli.mjs` offline.

## CLI Usage

```bash
# 1. Run full official ACVP KAT/PCT + SP 800-90B + ML-DSA-87 attestation self-test
node bin/fips-acvp-harness.mjs selftest

# 2. Execute full suite and write ML-DSA-87 signed JSON + SARIF 2.1.0 + CycloneDX 1.6 CBOM
node bin/fips-acvp-harness.mjs run --out=acvp-report.json --sarif-out=acvp.sarif --cbom-out=acvp.cdx.json

# 3. Verify a saved evidence bundle offline with MANDATORY trusted public-key pin (blocks self-signed forgery!)
node bin/fips-acvp-harness.mjs verify acvp-report.json --pubkey-hex=<5184-hex-ml-dsa-87-pk>

# 4. Run NIST SP 800-90B Continuous Entropy Health Tests
node bin/fips-acvp-harness.mjs entropy-check [--json] [--sample-bytes=4096] [--min-entropy=6]
```

## Programmatic API

```js
import {
  runFullAcvpSuite,
  verifyAcvpEvidenceBundle,
  runSp80090bEntropySuite,
  formatSarif,
  formatCycloneDxCbom,
} from '@syzygy-pqc/fips-acvp-harness';

const bundle = runFullAcvpSuite({
  moduleName: 'SYZYGY-PQC-CRYPTO-MODULE',
  moduleVersion: '2.0.0',
});
// Fail-closed verification requires explicit expectedPublicKeyHex pin!
const verification = verifyAcvpEvidenceBundle(bundle, {
  expectedPublicKeyHex: bundle.attestation.mlDsa87.publicKeyHex,
});
console.log(verification.valid, bundle.attestation.mlDsa87.signatureBytes); // true, 4627
```

## License

Apache-2.0 — Copyright 2026 Syzygy Holdings B.V.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD pre-assessment. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, Offline GitHub Action (`action.yml`), SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/fips-acvp-harness` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`CMVP / EUCC Accelerator`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=fips-acvp-harness&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
