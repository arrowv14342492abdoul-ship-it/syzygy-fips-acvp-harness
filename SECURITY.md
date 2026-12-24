# Security Policy

## Supported Versions

`@syzygy-pqc/fips-acvp-harness` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (`SYZ-ACVP-EVIDENCE-V1`: FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA-SHAKE-256s, FIPS 180-4 SHA-512, FIPS 202 SHA3-512, RFC 5869 HKDF-SHA-512, NIST SP 800-90B RCT/APT continuous health tests, ML-DSA-87 signed evidence bundles) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Supply-Chain Surface**: Runtime dependencies are strictly limited to `@noble/post-quantum` (`^0.8.0`) and Node.js 22 built-ins (`node:crypto`).
2. **Real Live Post-Quantum & Hash Execution**: All Known-Answer Tests (KAT), Pairwise Consistency Tests (PCT), implicit-rejection checks (`ML-KEM.Decaps` `J(z || c')`), and 1-byte signature/message tamper-rejection checks execute real cryptographic primitives with zero mocked outcomes.
3. **NIST SP 800-90B Exact Health Cutoffs**: Repetition Count Test (`RCT`, `C = 1 + ceil(-log2(alpha)/H)`) and Adaptive Proportion Test (`APT`, `W = 512`, exact binomial upper-tail cutoff matching NIST SP 800-90B Table 2) verify both live OS CSPRNG health and clean fault detection against stuck-at-zero and low-entropy biased streams.
4. **FIPS 204 ML-DSA-87 Evidence Attestation**: Every `runFullAcvpSuite()` evidence bundle is canonically serialized, dual-hashed with `SHA-512||SHA3-512`, and signed with FIPS 204 `ML-DSA-87` (2,592 B public key, 4,627 B signature) with constant-time digest verification.
5. **Zero-Telemetry Air-Gapped Execution**: All ACVP KAT/PCT and SP 800-90B entropy checks run 100% locally with zero outbound network access.

## Reporting a Vulnerability

If you discover a test-vector defect, SP 800-90B cutoff miscalculation, canonicalization bug, or ML-DSA-87 signature verification bypass:

1. **Do NOT open a public GitHub issue** for unpatched security defects.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-harness/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/fips-acvp-harness` version and Node.js runtime version
   - Minimal reproduction input or sanitized ACVP evidence JSON bundle
4. We aim to acknowledge reports within **48 hours** and issue a verified patch with regression tests within **7 days** for critical findings.
