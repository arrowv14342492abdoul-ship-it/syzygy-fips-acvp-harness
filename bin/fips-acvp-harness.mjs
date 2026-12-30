#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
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
      __syzEmitCta({ pkgSlug: 'fips-acvp-harness', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for `@syzygy-pqc/fips-acvp-harness@1.0.0`
 * Commands:
 *   - selftest                       Runs full ACVP KAT/PCT + SP 800-90B + ML-DSA-87 verification
 *   - run [--out=acvp-report.json]   Executes full ACVP suite and emits ML-DSA-87 signed JSON evidence
 *   - entropy-check                  Runs SP 800-90B RCT & APT on live CSPRNG + synthetic fault streams
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  runFullAcvpSuite,
  runSp80090bEntropySuite,
  verifyAcvpEvidenceBundle,
} from '../src/index.mjs';

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-h') {
      flags.help = true;
    } else if (token === '-v') {
      flags.version = true;
    } else {
      positional.push(token);
    }
  }
  return { command: positional[0] || 'selftest', flags };
}

function printHelp() {
  console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION} — NIST FIPS 140-3 CMVP ACVP & SP 800-90B CLI`);
  console.log('');
  console.log('Usage:');
  console.log('  fips-acvp-harness selftest [--json] [--sample-bytes=4096] [--min-entropy=6]');
  console.log('  fips-acvp-harness run [--out=acvp-report.json] [--module-name=NAME] [--module-version=VER]');
  console.log('  fips-acvp-harness entropy-check [--json] [--sample-bytes=4096] [--min-entropy=6]');
  console.log('');
  console.log('Options:');
  console.log('  --out=PATH            Write full ML-DSA-87 signed ACVP JSON Evidence Bundle to file');
  console.log('  --sample-bytes=N      CSPRNG byte buffer size for SP 800-90B RCT/APT (default: 4096)');
  console.log('  --min-entropy=H       Assessed min-entropy bits/byte in (0, 8] (default: 6)');
  console.log('  --json                Emit machine-readable JSON output to stdout');
  console.log('  --help, -h            Show this help message');
  console.log('  --version, -v         Show package version');
}

function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));

  if (flags.help || command === 'help') {
    printHelp();
    process.exit(0);
  }
  if (flags.version || command === 'version') {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    process.exit(0);
  }

  const sampleBytes = flags['sample-bytes'] ? Number(flags['sample-bytes']) : 4096;
  const minEntropyBits = flags['min-entropy'] ? Number(flags['min-entropy']) : 6;
  const jsonOutput = Boolean(flags.json);

  if (command === 'entropy-check') {
    const report = runSp80090bEntropySuite({ sampleBytes, minEntropyBits });
    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: NIST SP 800-90B Entropy Health ===`);
      console.log(
        `Config: sampleBytes=${report.config.sampleBytes}, H=${report.config.minEntropyBits} bits/byte, alpha=${report.config.alphaNotation}, RCT cutoff C=${report.config.rctCutoff}, APT(W=${report.config.windowSize}) cutoff C=${report.config.aptCutoff}`,
      );
      console.log(
        `  [${report.liveCsprng.passed ? 'PASS' : 'FAIL'}] Live CSPRNG (randomBytes): RCT maxRun=${report.liveCsprng.rct.maxRunLength}/${report.config.rctCutoff}, APT maxCount=${report.liveCsprng.apt.maxWindowCount}/${report.config.aptCutoff}, Shannon=${report.liveCsprng.metrics.shannonEntropyBitsPerByte} b/B`,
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
    const verification = verifyAcvpEvidenceBundle(bundle);

    if (command === 'run' && typeof flags.out === 'string' && flags.out.trim().length > 0) {
      const outPath = path.resolve(process.cwd(), flags.out.trim());
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
      if (jsonOutput) {
        console.log(JSON.stringify({ ok: verification.valid, outPath, verification }, null, 2));
      } else {
        console.log(
          `[OK] Wrote ML-DSA-87 signed ACVP Evidence Bundle (${bundle.evidencePayload.runId}) -> ${outPath}`,
        );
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

    // selftest human-readable summary
    console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: FIPS 140-3 ACVP & SP 800-90B Selftest ===`);
    console.log(`Run ID: ${bundle.evidencePayload.runId} | Node ${bundle.evidencePayload.runtime.nodeVersion}`);
    for (const alg of bundle.evidencePayload.algorithms) {
      console.log(
        `  [${alg.passed ? 'PASS' : 'FAIL'}] ${alg.standard} ${alg.algorithm} (${alg.testTypes.join(', ')}) — ${alg.elapsedMs} ms`,
      );
    }
    const eh = bundle.evidencePayload.entropyHealth;
    console.log(
      `  [${eh.passed ? 'PASS' : 'FAIL'}] NIST SP 800-90B RCT/APT (live CSPRNG PASS + stuck-zero & biased faults caught) — ${eh.elapsedMs} ms`,
    );
    console.log(
      `  [${verification.valid ? 'PASS' : 'FAIL'}] FIPS 204 ML-DSA-87 Bundle Attestation (${bundle.attestation.mlDsa87.signatureBytes} B sig, SHA-512||SHA3-512 verified)`,
    );
    console.log(
      `Result: ${verification.valid ? 'ALL CHECKS PASSED' : 'FAILED'} (${bundle.evidencePayload.summary.totalElapsedMs} ms)`,
    );
    process.exit(verification.valid ? 0 : 1);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(2);
}

main();
