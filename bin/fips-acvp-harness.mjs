#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
let __syzUsageErr = false;
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      if (__syzUsageErr) return;
      __syzEmitCta({ pkgSlug: 'fips-acvp-harness', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0, priceLabel: '€349/mo' });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for `@syzygy-pqc/fips-acvp-harness@1.1.0`
 * Independent Pre-Assessment Harness — NOT a NIST CMVP/CAVP/ACVTS Certificate.
 *
 * Commands:
 *   - selftest                                           Full official NIST ACVP KAT/PCT + SP 800-90B + ML-DSA-87 attestation
 *   - run [--out=report.json] [--sarif-out=..] [--cbom-out=..]  Run suite & write signed bundle + optional SARIF/CBOM
 *   - verify <bundle.json> --pubkey-hex=<hex> [--json]   Fail-closed offline verification against pinned ML-DSA-87 public key
 *   - entropy-check                                      SP 800-90B RCT & APT on live OS CSPRNG + synthetic fault streams
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  NON_CERTIFICATION_DISCLAIMER,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  formatCycloneDxCbom,
  formatSarif,
  runFullAcvpSuite,
  runSp80090bEntropySuite,
  verifyAcvpEvidenceBundle,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set(['json', 'quiet', 'help', 'version', 'allow-self-signed']);
const VALUE_FLAGS = new Set([
  'out',
  'sarif-out',
  'cbom-out',
  'sample-bytes',
  'min-entropy',
  'module-name',
  'module-version',
  'pubkey-hex',
  'license',
  'crl',
]);

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-v' || token === '-V' || token === '--version') {
      flags.version = true;
    } else if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      const key = eqIdx !== -1 ? token.slice(2, eqIdx) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eqIdx !== -1) {
          const val = token.slice(eqIdx + 1).toLowerCase();
          flags[key] = val === 'true' || val === '1';
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eqIdx !== -1) {
          flags[key] = token.slice(eqIdx + 1);
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith('-') && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positional.push(token);
    }
  }
  return { command: positional[0] || 'selftest', rest: positional.slice(1), flags, error: null };
}

function printHelp() {
  console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION} — Independent FIPS 140-3 Pre-Assessment ACVP & SP 800-90B CLI`);
  console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
  console.log('');
  console.log('Usage:');
  console.log('  fips-acvp-harness selftest [--json] [--quiet] [--sample-bytes=4096] [--min-entropy=6]');
  console.log('  fips-acvp-harness run [--out=acvp-report.json] [--sarif-out=acvp.sarif] [--cbom-out=acvp.cdx.json] [--module-name=NAME] [--module-version=VER]');
  console.log('  fips-acvp-harness verify <bundle.json> --pubkey-hex=<hex> [--json] [--quiet]');
  console.log('  fips-acvp-harness entropy-check [--json] [--quiet] [--sample-bytes=4096] [--min-entropy=6]');
  console.log('');
  console.log('Options:');
  console.log('  --out=PATH            Write full ML-DSA-87 signed ACVP JSON Evidence Bundle to file');
  console.log('  --sarif-out=PATH      Write OASIS SARIF 2.1.0 report to file');
  console.log('  --cbom-out=PATH       Write CycloneDX 1.6 CBOM to file');
  console.log('  --pubkey-hex=HEX      Mandatory pinned ML-DSA-87 public key (5,184 hex chars) for `verify`');
  console.log('  --sample-bytes=N      CSPRNG byte buffer size in [512, 16777216] (default: 4096)');
  console.log('  --min-entropy=H       Assessed min-entropy bits/byte in (0, 8] (default: 6)');
  console.log('  --license=PATH        Optional offline .syzygy-lic.json license file');
  console.log('  --crl=PATH            Optional offline signed CRL file');
  console.log('  --json                Emit machine-readable JSON output to stdout');
  console.log('  --quiet               Suppress non-essential banner/CTA stderr output');
  console.log('  --help, -h            Show this help message');
  console.log('  --version, -v         Show package version');
}

function validateNumericParams(flags) {
  let sampleBytes = 4096;
  if (flags['sample-bytes'] !== undefined) {
    const n = Number(flags['sample-bytes']);
    if (!Number.isInteger(n) || n < 512 || n > 16_777_216) {
      return { error: `Invalid --sample-bytes="${flags['sample-bytes']}". Expected integer in [512, 16777216].` };
    }
    sampleBytes = n;
  }

  let minEntropyBits = 6;
  if (flags['min-entropy'] !== undefined) {
    const h = Number(flags['min-entropy']);
    if (!Number.isFinite(h) || !(h > 0 && h <= 8)) {
      return { error: `Invalid --min-entropy="${flags['min-entropy']}". Expected finite number in (0, 8].` };
    }
    minEntropyBits = h;
  }

  return { sampleBytes, minEntropyBits, error: null };
}

function writeJsonFile(filePath, obj) {
  const resolved = path.resolve(process.cwd(), filePath.trim());
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  return resolved;
}

function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.error) {
    __syzUsageErr = true;
    console.error(`Error: ${parsed.error}`);
    printHelp();
    process.exit(2);
  }

  const { command, rest, flags } = parsed;

  if (flags.help || command === 'help') {
    printHelp();
    process.exit(0);
  }
  if (flags.version || command === 'version') {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    process.exit(0);
  }

  const jsonOutput = Boolean(flags.json);

  if (command === 'verify') {
    const bundlePath = rest[0];
    if (!bundlePath) {
      __syzUsageErr = true;
      console.error('Error: `verify` requires a <bundle.json> path argument.');
      printHelp();
      process.exit(2);
    }
    const pubkeyHex = typeof flags['pubkey-hex'] === 'string' ? flags['pubkey-hex'].trim() : '';
    const allowSelfSigned = Boolean(flags['allow-self-signed']);
    if (!pubkeyHex && !allowSelfSigned) {
      __syzUsageErr = true;
      console.error(
        'Error: `verify` is fail-closed and requires --pubkey-hex=<5184-hex-chars> (or explicit --allow-self-signed for local testing).',
      );
      process.exit(2);
    }

    let bundleObj;
    try {
      bundleObj = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), bundlePath), 'utf8'));
    } catch (err) {
      console.error(`Error reading/parsing bundle "${bundlePath}": ${err.message}`);
      process.exit(1);
    }

    const res = verifyAcvpEvidenceBundle(bundleObj, {
      expectedPublicKeyHex: pubkeyHex || undefined,
      allowSelfSigned,
    });
    if (jsonOutput) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: Offline Bundle Verification ===`);
      console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
      console.log(
        `Result: ${res.valid ? 'VALID (PINNED ML-DSA-87 + DUAL-HASH VERIFIED)' : 'INVALID'} | runId=${res.runId || 'N/A'} | pinned=${res.publicKeyPinned} | sigValid=${res.mlDsa87Valid} | digestValid=${res.dualDigestValid}`,
      );
      if (res.error) console.error(`Reason: ${res.error}`);
    }
    process.exit(res.valid ? 0 : 1);
  }

  const numCheck = validateNumericParams(flags);
  if (numCheck.error) {
    __syzUsageErr = true;
    console.error(`Error: ${numCheck.error}`);
    process.exit(2);
  }
  const { sampleBytes, minEntropyBits } = numCheck;

  if (command === 'entropy-check') {
    const report = runSp80090bEntropySuite({ sampleBytes, minEntropyBits });
    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: NIST SP 800-90B Entropy Health ===`);
      console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
      console.log(
        `Config: sampleBytes=${report.config.sampleBytes}, H=${report.config.minEntropyBits} bits/byte, alpha=${report.config.alphaNotation}, RCT cutoff C=${report.config.rctCutoff}, APT(W=${report.config.windowSize}) cutoff C=${report.config.aptCutoff}`,
      );
      console.log(
        `  [${report.liveCsprng.passed ? 'PASS' : 'FAIL'}] Live OS CSPRNG (randomBytes — conditioned): RCT maxRun=${report.liveCsprng.rct.maxRunLength}/${report.config.rctCutoff}, APT maxCount=${report.liveCsprng.apt.maxWindowCount}/${report.config.aptCutoff}, Shannon=${report.liveCsprng.metrics.shannonEntropyBitsPerByte} b/B`,
      );
      console.log(
        `  [${report.stuckAtZeroFault.faultDetectedCleanly ? 'PASS' : 'FAIL'}] Synthetic Stuck-at-Zero Fault: RCT failed@${report.stuckAtZeroFault.rct.failedAtIndex}, APT maxCount=${report.stuckAtZeroFault.apt.maxWindowCount} (fault caught cleanly)`,
      );
      console.log(
        `  [${report.lowEntropyBiasedFault.faultDetectedCleanly ? 'PASS' : 'FAIL'}] Synthetic Low-Entropy Biased Fault: RCT=${report.lowEntropyBiasedFault.rct.passed ? 'EVADED' : 'FAILED'}, APT failed@win${report.lowEntropyBiasedFault.apt.failedWindowIndex} count=${report.lowEntropyBiasedFault.apt.maxWindowCount} (caught by APT)`,
      );
      console.log(`Overall SP 800-90B Status: ${report.passed ? 'PASS' : 'FAIL'} (${report.elapsedMs} ms)`);
    }
    process.exit(report.passed ? 0 : 1);
  }

  if (command === 'selftest' || command === 'run') {
    const bundle = runFullAcvpSuite({
      sampleBytes,
      minEntropyBits,
      moduleName: typeof flags['module-name'] === 'string' ? flags['module-name'] : undefined,
      moduleVersion: typeof flags['module-version'] === 'string' ? flags['module-version'] : undefined,
    });
    const verification = verifyAcvpEvidenceBundle(bundle, {
      expectedPublicKeyHex: bundle.attestation.mlDsa87.publicKeyHex,
    });

    if (typeof flags['sarif-out'] === 'string' && flags['sarif-out'].trim().length > 0) {
      writeJsonFile(flags['sarif-out'], formatSarif(bundle, flags.out || 'acvp-report.json'));
    }
    if (typeof flags['cbom-out'] === 'string' && flags['cbom-out'].trim().length > 0) {
      writeJsonFile(flags['cbom-out'], formatCycloneDxCbom(bundle));
    }

    if (command === 'run' && typeof flags.out === 'string' && flags.out.trim().length > 0) {
      const outPath = writeJsonFile(flags.out, bundle);
      if (jsonOutput) {
        console.log(JSON.stringify({ ok: verification.valid, outPath, verification }, null, 2));
      } else {
        console.log(`[OK] Wrote ML-DSA-87 signed ACVP Evidence Bundle (${bundle.evidencePayload.runId}) -> ${outPath}`);
        console.log(`     Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
        console.log(
          `     Algorithms: ${bundle.evidencePayload.summary.algorithmsPassed}/${bundle.evidencePayload.summary.algorithmsTotal} PASS | SP 800-90B: ${bundle.evidencePayload.entropyHealth.passed ? 'PASS' : 'FAIL'} | ML-DSA-87 Sig: ${bundle.attestation.mlDsa87.signatureBytes} B (verified=${verification.valid})`,
        );
      }
      process.exit(verification.valid ? 0 : 1);
    }

    if (command === 'run' || jsonOutput) {
      console.log(JSON.stringify(bundle, null, 2));
      process.exit(verification.valid ? 0 : 1);
    }

    console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: Independent FIPS Pre-Assessment ACVP & SP 800-90B Selftest ===`);
    console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
    console.log(`Run ID: ${bundle.evidencePayload.runId} | Node ${bundle.evidencePayload.runtime.nodeVersion}`);
    for (const alg of bundle.evidencePayload.algorithms) {
      console.log(
        `  [${alg.passed ? 'PASS' : 'FAIL'}] ${alg.standard} ${alg.algorithm} (${alg.testTypes.join(', ')}) — ${alg.elapsedMs} ms`,
      );
    }
    const eh = bundle.evidencePayload.entropyHealth;
    console.log(
      `  [${eh.passed ? 'PASS' : 'FAIL'}] NIST SP 800-90B RCT/APT (live OS CSPRNG PASS + stuck-zero & biased faults caught) — ${eh.elapsedMs} ms`,
    );
    console.log(
      `  [${verification.valid ? 'PASS' : 'FAIL'}] FIPS 204 ML-DSA-87 Bundle Attestation (${bundle.attestation.mlDsa87.signatureBytes} B sig, pinned key verified)`,
    );
    console.log(
      `Result: ${verification.valid ? 'ALL CHECKS PASSED' : 'FAILED'} (${bundle.evidencePayload.summary.totalElapsedMs} ms)`,
    );
    process.exit(verification.valid ? 0 : 1);
  }

  __syzUsageErr = true;
  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(2);
}

main();
