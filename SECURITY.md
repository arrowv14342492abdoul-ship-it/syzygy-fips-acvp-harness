# Security Policy

## Supported Versions

`@syzygy-pqc/fips-acvp-harness` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current release (`SYZ-ACVP-EVIDENCE-V1`: official pinned `usnistgov/ACVP-Server` FIPS 203/204/205 KATs, FIPS 203 §7.2 modulus rejection, fail-closed public-key pinned `verifyAcvpEvidenceBundle()`, SARIF 2.1.0, CycloneDX 1.6 CBOM) |
| `< 1.1` | No | Upgrade to `1.1.0` or later (fixes self-signed verification bypass & embeds official NIST ACVP-Server vectors) |

## Non-Certification & Scope Boundary

This software is an **independent open-source pre-assessment self-test harness** and is **NOT** a NIST CMVP/CAVP/ACVTS accredited testing laboratory or FIPS 140-3 certificate. SP 800-90B RCT/APT checks against `crypto.randomBytes()` exercise a conditioned OS CSPRNG rather than an unconditioned physical hardware noise source.

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** for unpatched security defects.
2. Submit a private report via **GitHub Security Advisories** at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-harness/security/advisories/new` or contact `security@syzygy-pqc.eu`.
