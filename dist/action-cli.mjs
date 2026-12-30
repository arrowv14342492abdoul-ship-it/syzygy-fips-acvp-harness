#!/usr/bin/env node

// packages/syzygy-fips-acvp-harness/bin/_syzygyLicenseClient.mjs
import crypto from "node:crypto";
import fs from "node:fs";
var CANON_ORIGIN = "https://syzygy-pqc.eu";
var LICENSE_ARTIFACT_CLASS = "SYZYGY-CUSTOMER-LICENSE-V1";
var CRL_ARTIFACT_CLASS = "SYZYGY-LICENSE-CRL-V1";
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_SPKI_DER_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
var DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MIIKMjALBglghkgBZQMEAxMDggohAEpJNujVwZ4zNQb37FiAZNPbV/80JXqxEIxU",
  "vQJ8Hfbbcbuh2TocUiMvSWjnG57rXdVl1PHa0BsshoYkoszx24ee7Zg6ozpV1EWu",
  "MGSBzcEArCHCqIb6Ja1JXHpwArighHv4TS3JK6VNcnWHS1qCeKjzQi/eAY0DbXZB",
  "qwVwetMULN9o4s88Jb3biHh6AUzVihCkg3q/DiHvWqIPlaVKMfEpr+4KqeCeq5n/",
  "9t+Rky7mzVL7diiystHXrxkwQLRuxnButLBVUcKBGzo6msU0Kl/RughelFjfHS7F",
  "fOa8DTM6BArzopkO6IWc4he8ntIUELFuFLT0L4k/GwPw9K/mp9e1hlBUD4Me2QLy",
  "4izSvcXd58ippihyADmVML2kpAKhZ5n0BbH2YD1qh2fQgUgNcWQlxjPZTIZulmAQ",
  "4WaC9pLamUFHXNA9dRzo7wiQSliDHygfTOAHf0GyUB7rAWlNEz4O3bk/KdGByRed",
  "PLIqlT8pmGJEQeDGxUY156qpvePlRJxfA8xNJm+dswSwnfJB/ZdGc2nSan86srek",
  "zegjnwfXpYnYO+pexNo358Mgoeqjx12G6Qt1jyyAaTxBY5E3Ds4w4Bc573S3JTk8",
  "837F1EQ+auy2gBj4ltg40d9BvNklBbD5GHkscr4x985wI8pRkRi+tIdidrt8d/ZI",
  "hcka1vkwfDmLYhcQ0IsrgCz4G/VWCPlKzk2nmzRE7AkbVMczsAp3EmP6LZTYuOv2",
  "HFKqbKCVK9Jcl8AHROa52OVxmFz4MzKn9ZaGHPDUYYDd22jX7KsLHf4mZfcApm4a",
  "h2TR2q+CdwozCLFIjZ2dL9xnpG692SSjasavWStc355PR0rffFz0j7pMDyvFdA2S",
  "HfM+D/UNddYEdAldSFR08BaA9dT4AHe9/96TM0pmyyZLr4+divin/s+eMazVHQAg",
  "VuJt2FZV8lVoymTTBTglZEBGp0M5Ox8+n6nq4tUMvZZL78za90XK4Xwbd22q/A6Q",
  "TjvXh6qWkUMhIZVogNbx6tEEB9Yg/XQHKFYsN0XFA4jNUFsANWUrdeaIKP43OUtC",
  "5pXXwBn8jf0HH9oC81baIXmyDA8ozWTWFGRuou/bqxzRALGwIaex1Eo8yy6NQgqG",
  "7CU52rPBjoMb3A1NrLpFuMONn1Fn8BegoqXq37KgXLfw+7E5i9GCcyl+lDm46Osj",
  "jBePL1NnQSNEftac/IFafzcBHW5nkrF7WZwcLXA9h2XWfrZ35Q556WRoqFkolpv2",
  "4MxobGFgjpL33ZcRIYNexKMIep4q6py+wpnU9WEmJISyVIKnkrVN7aqsTo/XSWWC",
  "o9ZmzO6uqAtpKQt/Ez5Pp5VC4Oe2tu15xP2bUAIw5yLaPY3HKAG08bDLe+I50tE+",
  "ADiyTyFlhdEPpN4T3QF58RZ9LwsncxfG7BLoY9qW29em6Kfu9/ZuFeINmKwz03dq",
  "MNwQS9PxQlm5xFS1tKhUGYiI+bA5XAI2UyKlc5Vwm1UyfwDveBo1LgZtfFCmEB9f",
  "jKOaXt7TcPAmmHZkgnSSMEzme+yGBUgdkyhfWQoJs8eQQWFDXpSUKKVZOWBoK2kc",
  "rohqTIyRwzNQGhncwtxF1JcWifQOzo8tCmMXxOyC0RQIWATCvP1hX1oTmzeP+YJv",
  "RhY2NHnt96It7Ld/066O4DDO/a+i68uOUVTEzZXh+XtZNSu7L5wEPgJdk+Fj+o6G",
  "NHtJewsmVT5xB6u4d5SWsKga1B3vYmlfDnSmUWvgjB7AGuJ4IljCi/ZslB6No6Xk",
  "BHUVDM1nTRwk4qUlDH6DiQ/Fofl+G9E0jHLFgrCHFrS3guegPQdqzSPHutEX5+Q/",
  "nHnEgZJy7LgLz2CLcXMDajmVUGgW0czYAEnYxS5oP7e7OMO9BLv9pE8lQ9n1w3Iu",
  "jZw48hERIoRjlgxRWrR5yZOgAKFe4hnZbecaiJZomFNyrgpd6FimHmlc5TGalukL",
  "ltD+3bsFMDEXHjEntEE1M0esibvoieN5mGSJJSuPofqaUeJdr/EYj2jwBGOt11Wl",
  "u0Y9dSj4+ykQWlas3B72YVVzT9iIL38EjCDmCUyz6INgPylUhk/eaS5AM2flj/+w",
  "MM/WuP9aBZTkcOyS4ODNSDt9rxN6PUv3hOTs+DZEukgFiDeva00yHQh/SgvvLQkn",
  "8gHgNZZtBwas8pwRqdpraUEENniYRuFUUbi0ojeSqcLTKWX5WeMeo2wW/cZTYsLe",
  "hJqwMtgqu+zAaQL9rNNWmuwWbP2lAdxHF8iEYWd6fI4UkdJCWZE3hqc8hELxN6pe",
  "WNrofqP1QCa64Sxh8xFLagLzl5GizqMGsOd7iHXPeIfZ59+CiSjrD2g353RtHwa3",
  "wvTQwBDpBXImBcZAR/E26RtPjUOVLX0fLVkR5L/nKQbFzOK/3xE6gm20+hnFMeyn",
  "0w2lk+Veu4bVvYvDLZ0tx8HrHFi5cDC5X59qYJJ9uw5eHbaEnQuBHW2WFEyQUzMW",
  "eYBlrXw4Ak4owdCDj8xb5gljYsztmqjfdXoC3h4cDcz/+yYC1mRiHB/QQtFWVbHp",
  "SWydy1SzF4yDmrvMYUPgVhsOd49rcsS8sdebaSXgQb1HxHIRBGBJf5HS8dp/Gz4M",
  "gnSWCjglSUwchvwWWkkiT6VB7pFc7Qf8jhBNuPhcIETu8qp/Hb+5Fuvuj2gPgADe",
  "LSRyeL6i7YpQR5zR7FxsHtgOJnehIvUYkjbEpQ4L5M8/voAP3UO95CVhTcSgu02E",
  "ELEEyrQLjV8t0VzZW8BnxZQMah7yYurqXIxaUlezejEEIA6JBK3BH2AuVYa+7gKi",
  "ncEKy9MtwbevGBFEeuYlBL2llms15xwN9z7Nv7XU4zRSQ59SHZwTrDOVfcnJb4kE",
  "CoMQzQ0ELes6dS+cSkkM3ZbWWeht3xl+BMxzBTA+EFKgy1tOs01TvobjNqoUkKEl",
  "4YPASJcSEssU67fjROmZkXhf2tXSzVBjnxNiEQmM2JwtHJByvfF32zp+8BbVj88s",
  "aE3RwCj/IJQnG//x8QfiSlauamc3v944ttTPYFV/UEl2WT+25SQh28taXyDPWtU8",
  "9lBaYqjFA1OsRcNiLrXf5t5coZWwOtFUigSe6eu07TZF1vqLMG2R8s0iTDrIUUp5",
  "bq8cIRW6Ocyl9JaKuqYP8OBpWLqN+G39UtZs79IvZOqFDz6ncsOJM43SP6OKaAxW",
  "MqElplQaqxwS5PzWZRbvgpgF8/EiSUe5YN+NrvzhCKUUwXkaSHD/Y9wSNBHLgE53",
  "7gRnTqcqfHKYCtSo2Acom5pBb4zLI9rGkFDWsx5jXvPDEO4m+DKfAK6XbasYWFug",
  "D+DLyqDRNWfYfrb+H2erJzOdjRFdrqYsl6rKdlYlPZw7o+P5Y7eedY10BJT2fFcZ",
  "TfhvjrCwCIrIeZUIGrn+kAHaF5nrBFIaUmwH5OZ9OGeDbnIKXMsrXyCmPpysUQc0",
  "krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==",
  "-----END PUBLIC KEY-----",
  ""
].join("\n");
function pemToDerBuffer(spkiPem) {
  const clean2 = String(spkiPem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  if (!clean2 || !/^[A-Za-z0-9+/=]+$/.test(clean2)) return null;
  const der = Buffer.from(clean2, "base64");
  return der.length > 0 ? der : null;
}
function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString("hex");
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}
function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString("hex") : null;
}
var DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== void 0) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}
function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}
function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}
function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, "hex"), Buffer.from(nb, "hex"));
}
function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = "LATTICE-ONLY" }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), "utf8");
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const combinedHex = `${sha512Hex}${sha3_512Hex}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, "utf8"),
    payloadBuf
  ]);
  return { domain, sha512Hex, sha3_512Hex, combinedHex, transcript };
}
function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: "INVALID_PINNED_SPKI_PEM" };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: "CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN" };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: "INVALID_ML_DSA_87_SPKI_HEADER" };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}
function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: "REJECTED", reason: "INVALID_ML_DSA_87_SIGNATURE_LENGTH" };
  }
  if (typeof opts.verifyMlDsa87 === "function") {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok ? { verified: true, mode: "CALLBACK_ML_DSA_87", reason: null } : { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
    } catch {
      return { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_CALLBACK_ERROR" };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok ? { verified: true, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: null } : { verified: false, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    const code = err && typeof err === "object" ? String(err.code || "") : "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_INVALID_ARG_VALUE" || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: "FAIL_CLOSED_UNSUPPORTED_RUNTIME", reason: "ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK" };
    }
    return { verified: false, mode: "FAIL_CLOSED_RUNTIME_ERROR", reason: "ML_DSA_87_VERIFY_RUNTIME_ERROR" };
  }
}
function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || "").trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || "").trim().toLowerCase().replace(/^@/, "");
    if (!entry) continue;
    const label = entry.includes(".") ? entry.split(".")[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}
function parseJsonOrBase64(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, "utf8"));
  const decoded = Buffer.from(s, "base64").toString("utf8").trim();
  return decoded.startsWith("{") ? JSON.parse(decoded) : null;
}
function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag("--license") || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag("--crl") || env.SYZYGY_CRL || null;
  try {
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: "UNREADABLE_OR_INVALID_LICENSE_SOURCE" };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: "UNREADABLE_OR_INVALID_CRL_SOURCE" };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}
function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== "object") {
    return { valid: false, reasons: ["MISSING_CRL"], revokedIds: /* @__PURE__ */ new Set() };
  }
  if (crlObj.format !== "syzygy-crl-v1") reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || "")}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || "")}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push("MALFORMED_CRL_REVOKED_LIST");
  if (typeof crlObj.kid !== "string" || !crlObj.kid.trim()) reasons.push("MISSING_CRL_KID");
  if (typeof crlObj.sigB64 !== "string" || !crlObj.sigB64.trim()) reasons.push("MISSING_CRL_SIGNATURE");
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  let cryptoMode = "REJECTED";
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: "LATTICE-ONLY"
    });
    const sigBytes = Buffer.from(crlObj.sigB64, "base64");
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || "SIGNATURE_INVALID"}`);
  }
  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked) ? crlObj.revoked.filter((r) => r && typeof r.id === "string").map((r) => r.id) : []
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}
function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== "object") {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: ["MISSING_LICENSE"], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== "syzygy-lic-v1" && fmt !== "syzygy-lic-v2") {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || "")}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== "object" || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: [...reasons, "MISSING_CLAIMS"], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === "string" && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push("CANONICAL_PAYLOAD_CLAIMS_MISMATCH");
  }
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === "string" ? sigObj.mlDsa87.signatureHex.trim() : "";
  if (!sigObj || typeof sigObj !== "object" || !sigHex) {
    reasons.push("MISSING_ML_DSA_87_SIGNATURE");
  }
  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === "string" && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push("EMBEDDED_PUBKEY_PIN_MISMATCH");
        }
      }
    }
  }
  const kid = String(sigObj?.kid || certObj.verification?.kid || "").trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || "LATTICE-ONLY");
  if (!kid) reasons.push("MISSING_SIGNATURE_KID");
  const { sha512Hex, sha3_512Hex, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== "object" || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push("MISSING_DUAL_DIGEST");
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push("SHA512_PAYLOAD_DIGEST_MISMATCH");
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex)) reasons.push("SHA3_512_PAYLOAD_DIGEST_MISMATCH");
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push("COMBINED_DIGEST_MISMATCH");
    }
  }
  let cryptoMode = "REJECTED";
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push("INVALID_ML_DSA_87_SIGNATURE_HEX");
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, "hex"), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || "ML_DSA_87_SIGNATURE_INVALID");
    }
  }
  if (opts.crlObj !== void 0 && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || "REVOKED"}`);
    }
  }
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || "").trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === "STRICT_CI_ENV";
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }
  const valid = reasons.length === 0;
  const tier = valid ? claims.tier || "PRO" : "FREE";
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || "Licensed Organization",
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings
  };
}
function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || "").slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} \xB7 Valid thru ${until} \xB7 Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}
function emitProUpgradeCta({
  pkgSlug,
  starterSkuId,
  cliffSlug,
  quiet = false,
  jsonMode = false,
  suppressUpsell = false,
  isUsageError = false,
  findingsDetected = true,
  exitCode = 0,
  env = process.env,
  stream = process.stderr
} = {}) {
  const isSilent = suppressUpsell || isUsageError || quiet || jsonMode || env.SYZYGY_NO_CTA === "1" || env.SYZYGY_QUIET === "1";
  if (isSilent) return false;
  if (exitCode === 1 || exitCode === 64 || exitCode === 2 && !findingsDetected) return false;
  if (exitCode === 0 && (env.CI === "true" || !stream?.isTTY)) return false;
  const params = new URLSearchParams({ dealroom: "commercial" });
  if (cliffSlug) params.set("cliff", cliffSlug);
  if (pkgSlug) params.set("pkg", pkgSlug);
  if (starterSkuId) params.set("sku", starterSkuId);
  const url = `${CANON_ORIGIN}/?${params.toString()}`;
  const msg = exitCode === 2 ? `[SYZYGY] Non-compliant findings detected. Automate remediation & 14d Pro trial: ${url}
` : `[SYZYGY] Apache-2.0 Core \xB7 14d ML-DSA-87 Pro Trial or \u20AC249/mo Starter: ${url}
`;
  stream.write(msg);
  return true;
}

// packages/syzygy-fips-acvp-harness/bin/fips-acvp-harness.mjs
import fs2 from "node:fs";
import path from "node:path";

// packages/syzygy-fips-acvp-harness/src/index.mjs
import crypto2 from "node:crypto";

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
  for (let i = 0; i < len; i++)
    state[i] = input[i];
  state[len] ^= suffix;
  const inWords = (len >>> 3) + 1 << 1;
  const lastInTail = len >= blockLen - 8;
  if (lastInTail)
    state[blockLen - 1] ^= 128;
  swap32IfBE(state32);
  toBI(stateI32, inWords);
  if (!lastInTail)
    stateI32[(blockLen >>> 2) - 1] = -2147483648;
  flipLC(stateI32);
  keccakP1600BI(stateI32, 24);
  flipLC(stateI32);
  fromBI(stateI32, outputLen + 7 >>> 3 << 1);
  swap32IfBE(state32);
  wipeScratch();
  const out = new Uint8Array(outputLen);
  for (let i = 0; i < outputLen; i++)
    out[i] = state[i];
  return out;
}
var KeccakFixed = class _KeccakFixed {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  stateI32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF = false;
  constructor(blockLen, suffix, outputLen) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32 } = this;
    swap32IfBE(state32);
    keccakP1600(this.stateI32, 24);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, stateI32 } = this;
    const len = data.length;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        const blocks = Math.floor((len - pos) / blockLen);
        if (isLE && blocks >= 2) {
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { state, suffix, pos, blockLen, outputLen } = this;
    state[pos] ^= suffix;
    state[blockLen - 1] ^= 128;
    this.keccak();
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    this.destroy();
  }
  digest() {
    aexists(this);
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen } = this;
    to ||= new _KeccakFixed(blockLen, suffix, outputLen);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info) => {
  const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
  const buf = new ArrayBuffer(200);
  const sharedState = new Uint8Array(buf);
  const sharedState32 = new Uint32Array(buf);
  const sharedStateI32 = new Int32Array(buf);
  let busy = false;
  const hashOneShot = (input, len) => {
    const shared = !busy;
    const b = shared ? buf : new ArrayBuffer(200);
    const state = shared ? sharedState : new Uint8Array(b);
    const state32 = shared ? sharedState32 : new Uint32Array(b);
    const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
    if (shared)
      busy = true;
    try {
      return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
    } finally {
      for (let i = 0; i < 50; i++)
        stateI32[i] = 0;
      if (shared)
        busy = false;
    }
  };
  return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
};
var sha3_256 = /* @__PURE__ */ genKeccak(
  6,
  136,
  32,
  /* @__PURE__ */ oidNist(8)
);
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-kem.js
var N = 256;
var Q = 3329;
var Q_HALF = 1664;
var F = 3303;
var ROOT_OF_UNITY = 17;
var QINV = -3327;
var F_MONT = 512;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const cmodQ = (x) => {
    const r = (x % Q + Q) % Q;
    return r > Q_HALF ? r - Q : r;
  };
  const pows = new Uint16Array(128);
  let p = 1;
  for (let i = 0; i < 128; i++) {
    pows[i] = p;
    p = p * ROOT_OF_UNITY % Q;
  }
  const zetasMont = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    if (i === 1)
      z1 = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  const gammasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetasMont[64 + (i >> 1)];
    gammasMont[i] = i & 1 ? -zm : zm;
  }
  const z1fMont = cmodQ(z1 * F * 65536);
  return { zetasMont, gammasMont, z1fMont };
})();
function nttForward(a, off) {
  const { zetasMont } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 8; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasMont[++k], k1 = k << 1;
      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[++k], j = off + start;
    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
    const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    a[j] = x0 + t0 | 0;
    a[j + 2] = x0 - t0 | 0;
    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    a[j + 1] = x1 + t1 | 0;
    a[j + 3] = x1 - t1 | 0;
  }
}
function nttInverse(a, off) {
  const { zetasMont, z1fMont } = NTT_TABLES;
  let k = 127;
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[k--], j = off + start;
    const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
    a[j] = x0 + x2 | 0;
    a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
    a[j + 1] = x1 + x3 | 0;
    a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
  }
  for (let len = 4; len <= 16; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
        const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
        const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
        a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
        a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  const zL = zetasMont[3], zR = zetasMont[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
    const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
    const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
    a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
    const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
    a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
    const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
    a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
    const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
    a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
  }
}
function pack12(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 3;
    const t0 = p[j], t1 = p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 4;
    out[o + 2] = t1 >> 4;
  }
}
function unpack12(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
    out[j] = d0 + (d0 >> 31 & Q);
    out[j + 1] = d1 + (d1 >> 31 & Q);
  }
}
function unpack12Checked(out, outOff, src, srcOff, fn) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
    if (t0 >= Q || t1 >= Q)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
    out[j] = t0;
    out[j + 1] = t1;
  }
}
function compressPack1(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i;
    const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
    out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
  }
}
function unpackDecompress1(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i;
    const b0 = src[o];
    out[j] = -(b0 & 1) & 1665;
    out[j + 1] = -(b0 >> 1 & 1) & 1665;
    out[j + 2] = -(b0 >> 2 & 1) & 1665;
    out[j + 3] = -(b0 >> 3 & 1) & 1665;
    out[j + 4] = -(b0 >> 4 & 1) & 1665;
    out[j + 5] = -(b0 >> 5 & 1) & 1665;
    out[j + 6] = -(b0 >> 6 & 1) & 1665;
    out[j + 7] = -(b0 >> 7) & 1665;
  }
}
function compressPack5(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 5;
    const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
    out[o] = t0 | t1 << 5;
    out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
    out[o + 2] = t3 >> 1 | t4 << 4;
    out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
    out[o + 4] = t6 >> 2 | t7 << 3;
  }
}
function unpackDecompress5(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
    out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
    out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
    out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
    out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
    out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
    out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
    out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
  }
}
function compress11(x) {
  const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
}
function compressPack11(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 11;
    const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 3;
    out[o + 2] = t1 >> 5 | t2 << 6;
    out[o + 3] = t2 >> 2;
    out[o + 4] = t2 >> 10 | t3 << 1;
    out[o + 5] = t3 >> 7 | t4 << 4;
    out[o + 6] = t4 >> 4 | t5 << 7;
    out[o + 7] = t5 >> 1;
    out[o + 8] = t5 >> 9 | t6 << 2;
    out[o + 9] = t6 >> 6 | t7 << 5;
    out[o + 10] = t7 >> 3;
  }
}
function unpackDecompress11(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 11;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
    out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
    out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
    out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
    out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
    out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
    out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
    out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
    out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
  }
}
function barrettCanon(v) {
  const q = Math.imul(v, 20159) + 33554432 >> 26;
  const r = v - Math.imul(q, Q) | 0;
  return r + (r >> 31 & Q) | 0;
}
function barrettLarge(v) {
  const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
  const r1 = v - Math.imul(q1, Q) | 0;
  const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
  return r1 - Math.imul(q2, Q) | 0;
}
function canonModQ(v) {
  const r = barrettLarge(v);
  return r + (r >> 31 & Q) | 0;
}
function baseMulAccum(acc, a, aOff, b, bOff) {
  const { gammasMont } = NTT_TABLES;
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[aOff + i2];
    const a1 = a[aOff + i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    const p1 = Math.imul(a1, b1);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function precomputeBaseMulG(vec, outG, K) {
  const { gammasMont } = NTT_TABLES;
  for (let j = 0; j < K; j++) {
    const vOff = j * N;
    const gOff = j * 128;
    for (let i = 0; i < 128; i++) {
      const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
      outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
    }
  }
}
function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[i2];
    const a1 = a[i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function baseMulDotG(out, a, aBase, b, bG, K) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    let c0 = 0;
    let c1 = 0;
    for (let j = 0; j < K; j++) {
      const aj = aBase + j * N + i2;
      const bj = j * N + i2;
      const a0 = a[aj];
      const a1 = a[aj + 1];
      const b0 = b[bj];
      const b1 = b[bj + 1];
      c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
      c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
    out[i2] = barrettLarge(c0);
    out[i2 + 1] = barrettLarge(c1);
  }
}
function reducePolyForINTT(acc) {
  for (let i = 0; i < N; i++)
    acc[i] = barrettLarge(acc[i]);
}
function newSponge() {
  const b = new Uint8Array(200);
  return { b, w: new Uint32Array(b.buffer) };
}
function permute(s) {
  swap32IfBE(s.w);
  keccakP(s.w);
  swap32IfBE(s.w);
}
function hashG33(s, seed, k, out) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = k;
  b[33] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function hashG64(s, m, h, out) {
  const { b } = s;
  b.fill(0);
  b.set(m, 0);
  b.set(h, 32);
  b[64] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function sampleNTT(s, out, off, rho, x, y) {
  const { b } = s;
  b.fill(0);
  b.set(rho, 0);
  b[32] = x;
  b[33] = y;
  b[34] = 31;
  b[167] = 128;
  let j = 0;
  while (j < N) {
    permute(s);
    let i = 0;
    for (; i < 168 && j < N - 1; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      const d2 = b1 >> 4 | b2 << 4;
      out[off + j] = d1;
      j += d1 - Q >>> 31;
      out[off + j] = d2;
      j += d2 - Q >>> 31;
    }
    for (; i < 168 && j < N; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      if (d1 < Q) {
        out[off + j++] = d1;
        break;
      }
      const d2 = b1 >> 4 | b2 << 4;
      if (d2 < Q)
        out[off + j++] = d2;
    }
  }
}
function cbd2(out, off, buf) {
  for (let i = 0; i < 32; i++) {
    const o = i << 2, j = off + (i << 3);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
    const d = (t & 1431655765) + (t >>> 1 & 1431655765);
    out[j] = (d & 3) - (d >>> 2 & 3);
    out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
    out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
    out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
    out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
    out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
    out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
    out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
  }
}
function sampleCBD2(s, out, off, seed, nonce) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = nonce;
  b[33] = 31;
  b[135] = 128;
  permute(s);
  cbd2(out, off, b);
}
function selectKey(cipherText, cipherText2, Khat, Kbar) {
  let diff = 0;
  for (let i = 0; i < cipherText.length; i++)
    diff |= cipherText[i] ^ cipherText2[i];
  const mask = diff - 1 >> 31 & 255;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++)
    out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
  return out;
}
function createKyber(params, coders) {
  const { K, ETA1, du, dv } = params;
  const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
    const rHat = new Int32Array(K * N);
    const rHatG = new Int32Array(K * 128);
    const tmp = new Int32Array(N);
    const polyE = new Int32Array(N);
    const polyA = A === null ? new Int32Array(N) : null;
    const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
    try {
      for (let i = 0; i < K; i++) {
        cbd1(sponge, rHat, i * N, seed, i, buf192);
        nttForward(rHat, i * N);
      }
      precomputeBaseMulG(rHat, rHatG, K);
      const cipherText = new Uint8Array(ctLen);
      for (let i = 0; i < K; i++) {
        if (A !== null) {
          baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
        } else {
          tmp.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, i, j);
            baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
          }
          reducePolyForINTT(tmp);
        }
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, K + i);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackU(cipherText, i * duBytes, tmp);
      }
      baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
      nttInverse(tmp, 0);
      sampleCBD2(sponge, polyE, 0, seed, 2 * K);
      for (let m = 0; m < N; m++)
        tmp[m] = tmp[m] + polyE[m] | 0;
      unpackDecompress1(polyE, msg, 0);
      for (let m = 0; m < N; m++)
        tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
      cPackV(cipherText, K * duBytes, tmp);
      return cipherText;
    } finally {
      rHat.fill(0);
      rHatG.fill(0);
      tmp.fill(0);
      polyE.fill(0);
      if (polyA !== null)
        polyA.fill(0);
      if (buf192 !== void 0)
        buf192.fill(0);
    }
  };
  const decryptCore = (cipherText, privateKey) => {
    const tmp = new Int32Array(N);
    const polyU = new Int32Array(N);
    const polyS = new Int32Array(N);
    try {
      for (let i = 0; i < K; i++) {
        uDecompU(polyU, cipherText, i * duBytes);
        nttForward(polyU, 0);
        unpack12(polyS, 0, privateKey, i * 384);
        baseMulAccum(tmp, polyS, 0, polyU, 0);
      }
      reducePolyForINTT(tmp);
      nttInverse(tmp, 0);
      uDecompV(polyU, cipherText, K * duBytes);
      for (let m = 0; m < N; m++)
        polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
      const msg = new Uint8Array(msgLen);
      compressPack1(msg, 0, polyU);
      return msg;
    } finally {
      tmp.fill(0);
      polyU.fill(0);
      polyS.fill(0);
    }
  };
  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes2(seedLen) : seed;
      const sponge = newSponge();
      const seedHash = new Uint8Array(64);
      const sHat = new Int32Array(K * N);
      const sHatG = new Int32Array(K * 128);
      const polyE = new Int32Array(N);
      const polyA = new Int32Array(N);
      const acc = new Int32Array(N);
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      let publicKeyHash;
      try {
        abytesDoc(s, seedLen, "seed");
        hashG33(sponge, s.subarray(0, 32), K, seedHash);
        const rho = seedHash.subarray(0, 32);
        const sigma = seedHash.subarray(32, 64);
        const publicKey = new Uint8Array(pkLen);
        const secretKey = new Uint8Array(skLen);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, sHat, i * N, sigma, i, buf192);
          nttForward(sHat, i * N);
          const base = i * N;
          for (let m = 0; m < N; m++)
            sHat[base + m] = barrettCanon(sHat[base + m]);
          pack12(secretKey, i * 384, sHat, base);
        }
        precomputeBaseMulG(sHat, sHatG, K);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, polyE, 0, sigma, K + i, buf192);
          nttForward(polyE, 0);
          acc.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, j, i);
            baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
          }
          for (let m = 0; m < N; m++)
            acc[m] = canonModQ(acc[m] + polyE[m] | 0);
          pack12(publicKey, i * 384, acc, 0);
        }
        publicKey.set(rho, dkPkeLen);
        publicKeyHash = sha3_256(publicKey);
        secretKey.set(publicKey, dkPkeLen);
        secretKey.set(publicKeyHash, dkPkeLen + pkLen);
        secretKey.set(s.subarray(32, 64), skLen - 32);
        return { publicKey, secretKey };
      } finally {
        sponge.b.fill(0);
        seedHash.fill(0);
        sHat.fill(0);
        sHatG.fill(0);
        polyE.fill(0);
        polyA.fill(0);
        acc.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
        if (publicKeyHash !== void 0)
          publicKeyHash.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes2(msgLen) : msg;
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      try {
        publicKey = copyBytes(abytesDoc(publicKey, pkLen, "publicKey"));
        abytesDoc(m, msgLen, "message");
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
        hashG64(sponge, m, sha3_256(publicKey), kr);
        const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
        return {
          cipherText,
          sharedSecret: copyBytes(kr.subarray(0, 32))
        };
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (ownMsg)
          m.fill(0);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
      const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
      const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
      if (!equalBytes(sha3_256(ek), storedHash))
        throw new Error("invalid secretKey: hash check failed");
      const z = secretKey.subarray(skLen - 32, skLen);
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      let msg;
      let cipherText2;
      let Kbar;
      try {
        msg = decryptCore(cipherText, secretKey);
        hashG64(sponge, msg, storedHash, kr);
        for (let i = 0; i < K; i++)
          unpack12(tHat, i * N, ek, i * 384);
        cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
        Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
        return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (msg !== void 0)
          msg.fill(0);
        if (cipherText2 !== void 0)
          cipherText2.fill(0);
        if (Kbar !== void 0)
          Kbar.fill(0);
      }
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, pkLen, "publicKey");
      const ek = copyBytes(publicKey);
      const tHat = new Int32Array(K * N);
      for (let i = 0; i < K; i++)
        unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
      const publicKeyHash = sha3_256(ek);
      const A = new Int32Array(K * K * N);
      const rho = ek.subarray(dkPkeLen);
      const prepSponge = newSponge();
      try {
        for (let i = 0; i < K; i++)
          for (let j = 0; j < K; j++)
            sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
      } finally {
        prepSponge.b.fill(0);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          if (cleaned)
            throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes2(msgLen) : msg;
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          try {
            abytesDoc(m, msgLen, "message");
            hashG64(sponge, m, publicKeyHash, kr);
            const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
            return {
              cipherText,
              sharedSecret: copyBytes(kr.subarray(0, 32))
            };
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (ownMsg)
              m.fill(0);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          if (cleaned)
            throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
          abytesDoc(secretKey, skLen, "secretKey");
          cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
          const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
          const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const z = secretKey.subarray(skLen - 32, skLen);
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          let msg;
          let cipherText2;
          let Kbar;
          try {
            msg = decryptCore(cipherText, secretKey);
            hashG64(sponge, msg, publicKeyHash, kr);
            cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
            Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
            return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (msg !== void 0)
              msg.fill(0);
            if (cipherText2 !== void 0)
              cipherText2.fill(0);
            if (Kbar !== void 0)
              Kbar.fill(0);
          }
        },
        clean: () => {
          if (!cleaned) {
            tHat.fill(0);
            A.fill(0);
            cleaned = true;
          }
        }
      });
    }
  });
}
var ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
  cPackU: compressPack11,
  uDecompU: unpackDecompress11,
  cPackV: compressPack5,
  uDecompV: unpackDecompress5,
  cbd1: sampleCBD2
}))();

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N2 = 256;
var Q2 = 8380417;
var Q_HALF2 = 4190208;
var ROOT_OF_UNITY2 = 1753;
var F2 = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES2 = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N2);
  pows[0] = 1;
  for (let i = 1; i < N2; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
  const zetasS = new Int32Array(N2);
  const zetasF = new Float64Array(N2);
  for (let i = 0; i < N2; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF2 ? z - Q2 : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q2;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F2 % Q2;
  const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
})();
function nttForward2(a, off) {
  const { zetasS, zetasF } = NTT_TABLES2;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N2; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N2 / len;
  }
}
function nttInverse2(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES2;
  for (let i = 0; i < N2; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N2; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N2; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q2) | 0;
    p[c] = t - (Q_HALF2 - t >> 31 & Q2) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N2; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge2() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute2(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute2(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute2(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute2(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute2(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N2)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N2)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N2 - tau;
  for (let i = start; i < N2; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute2(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N2; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q2) | 0;
        v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q2) | 0;
        v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N2; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q2;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute2(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute2(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge2();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const s1Hat = new Int32Array(L * N2);
      const acc = new Float64Array(N2);
      const t = new Int32Array(N2);
      const t0 = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N2);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N2);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward2(s1Hat, i * N2);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N2);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N2);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N2);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge2();
      const s1Hat = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const acc = new Float64Array(N2);
      const tmp = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N2, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N2);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N2);
      const s2Hat = new Int32Array(K * N2);
      const t0Hat = new Int32Array(K * N2);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N2, secretKey, off);
          nttForward2(s2Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N2, secretKey, off);
          nttForward2(t0Hat, i * N2);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge2();
      const A = new Int32Array(K * L * N2);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N2);
      const zNtt = new Int32Array(L * N2);
      const w = new Int32Array(K * N2);
      const w1 = new Uint8Array(K * N2);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N2);
      const zOut = new Int32Array(L * N2);
      const tmp = new Int32Array(N2);
      const r0All = new Int32Array(K * N2);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N2);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N2);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward2(zNtt, i * N2);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N2;
            matRowMul(w, wOff, A, i * L * N2, zNtt);
            nttInverse2(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward2(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N2;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N2; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N2;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse2(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N2;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N2; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N2);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N2);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
          return false;
        nttForward2(z, i * N2);
      }
      const sp = newSponge2();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N2);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward2(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N2);
      const wApprox = new Int32Array(N2);
      const t1Poly = new Int32Array(N2);
      const hRow = new Uint8Array(N2);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N2; c++)
          t1Poly[c] <<= D;
        nttForward2(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N2);
        for (let c = 0; c < N2; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
        nttInverse2(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N3, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N3 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N3;
  const AUTH_BYTES = TREE_HEIGHT * N3;
  const FORS_TREE_BYTES = (A + 1) * N3;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N3 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N3;
  const SK_LEN = 4 * N3;
  const SEED_LEN = 3 * N3;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N3; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N3, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N3, context.thash1(prf, leafAddr), 0, N3);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N3, isTarget ? sigWotsOut : null, sigWotsOff + i * N3, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N3;
          const pk = wotsPk.subarray(pkOff, pkOff + N3);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N3);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N3, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N3);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N3, leaf, leafOff, N3);
      copyN(buffer, 0, authSrc, authOff, N3);
    } else {
      copyN(buffer, 0, leaf, leafOff, N3);
      copyN(buffer, N3, authSrc, authOff, N3);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N3;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N3, buffer, addr);
        else
          copyN(buffer, N3, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, 0, authSrc, aOff, N3);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, N3, authSrc, aOff, N3);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N3);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N3
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N3);
      const secretPRF = s.subarray(N3, 2 * N3);
      const publicSeed = s.subarray(2 * N3, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N3);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N3);
        secretKey.set(publicKey, 2 * N3);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N3, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N3);
      const skPRF = sk.subarray(N3, 2 * N3);
      const pk = sk.subarray(2 * N3, SK_LEN);
      const pkSeed = pk.subarray(0, N3);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N3) : abytesDoc(extraEntropy, N3);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const forsStack = new Uint8Array(A * N3);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N3);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N3;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N3);
          sigOff += N3;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N3);
      const pubRoot = publicKey.subarray(N3, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N3);
      const leafBuf = new Uint8Array(N3);
      const root = new Uint8Array(N3);
      try {
        const random = sig.subarray(0, N3);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N3;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N3), forsTreeAddr), 0, N3);
          sigOff += N3;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N3, sig, sigOff + j * N3, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N3;
              const out = wotsPk.subarray(pkOff, pkOff + N3);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N3);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N3 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N3);
  const prfOut = new Uint8Array(N3);
  const chainBuf = new Uint8Array(N3);
  const off1 = N3 + 32;
  const pad1 = off1 + N3;
  const pad2 = off1 + 2 * N3;
  const permute3 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N3; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N3 + i] = addr[i];
    for (let i = 0; i < N3; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute3();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N3;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N3);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N3);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N3);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N3);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(out, outOff, st, 0, N3);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N3);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N3);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N3);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS3["256s"], SHAKE_SIMPLE))();

// packages/syzygy-fips-acvp-harness/src/nistAcvpVectors.mjs
var OFFICIAL_NIST_ACVP_VECTORS = Object.freeze({
  "sourceRepo": "https://github.com/usnistgov/ACVP-Server",
  "commitSha": "3adf0837732eab0f801b387692b2db2166687208",
  "mlKem1024KeyGen": {
    "vsId": 42,
    "tgId": 3,
    "tcId": 51,
    "dHex": "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
    "zHex": "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0",
    "expectedEkSha256": "0dd1df69dfe2385da4c63d10126fac981f52e36658bdc95e1c718c6a34294fc7",
    "expectedDkSha256": "f0b9dd13cd09c85eccf703eb9df8f5e9576d21a8c6e30225e18c0021384d043f"
  },
  "mlKem1024Encap": {
    "vsId": 42,
    "tgId": 3,
    "tcId": 51,
    "ekHex": "1f83753849743b9400284a1e7847a144706f67597d06fbca0f416841b8c2ceb19ff5928dd1b1ae9ddc6ec0fbbe5c113d612a9dc121b48185aa5e40411833426b41b75ea73114a625f7d8687059849e864cb7c07e97eb39d449823dca6cc0ec3e4f734ab7401dec2553623a3065d7c0d8211ea250aa709a4c4f574d5b04c4ed66ccd8b32b09eb17d85004aa9634e1925566bb051d83a5d7a03d71244dae4052e2d06af4c1b4b1360b17c6333bdaa9a0f198fa275c7003892e197ae5b55360c4267ff317c1792bfc910f7ef4632458b5d30c78df02c312fc35ef4257da36877c83c3a2babf52bc120f6c4a962b2902932d9e152457711bee4c700678059384353ea21463ba032a8b2491823a9591a4f3187e3ca6a9300ac7d350107854066c1b580cbbc5ef006de33057e39cae6148c99ab6588fc42b3a0c0d75e26325b72246f005d816ceee30c088292b062193c1b0ac5ae1b63de53467192dca6c34276b730862b3114495f7b74ba6916275a18461d45e56b35e4bd5253ea24e02640374947b08f6c9b7562ae141c8716bb0c4f00955e44023dbc73f98af25b34e821a04e5754070c26a0b3756cda20c5d3267e0686980208eb0507e32722b6cf064eab932b9f593134500b221484baa282dd2112ac63758d2890f040b20b64803541e5715afaf9a110b516b27eba904a024baf827e8d263d92a86b8e06dda242f17b93c10fa083a1c3e427b03424006c31a093783c8cd3875fe689c2a1cbf825a0ad4a20b45683bbf03537d49aa6004ce12c014799159e00534e980a3a4d2082090b4a0e878780a1ba1e673c9b2a89c9a7c9ee692ce8434b7cc4e4d4438d3722922a35664b812ed1ac027ea80c4d87534d14ff6cbb3419b3103453be6989e2796465a3922efe8a5a6741aef256c65a9129ce719c1f6c036737603d82945bcbb2ad2caa3a436132382b4528c60e838f215b265e3c13e67961527bfa382aceaf2112a9040dfc406fbabced2b14aa5302757e26cd1a336294a4423ac601c78c039236d58d3abf9871719c89282a2ac0e98cdc9c169c1e48b872bc2525c12f8110731493e969c706a9626bbf153b58aa57e02ba81653d8cb7c53a7327471343e963c115d78c7434cf22741b31e43295056fff996458ca3b8b00ad4b2b2f5ea02d0a3c1f77ba6fa4bb28ce0b3a6f6665ed10980df05ac953c7dc708003073dc6f49e27b15234548e78641a80379928372a09e107d8478c5b1a3f21c96a56658836656eb893793972cebd68642711bd5fa6647c7b122806959b967aef929d5ff5945eba3ed1497060360c4e4b764947079d0a4faaa19a223932d7824d5e8b0e5285c364769626f042be38a8448a8342879e1a211b178769301a6882981e459cab239b924832bb69cb1c1cd95242630f5fc079c9661ef3a329d413ac456499cb14219262171f8c873fa089673b9b92256de11714cd47902d69bf9deca6a03b64c7a2621c355be7383e510b5bdb3723ed0b706c5234dc400b8cd8c08519680359a7fa669453d23b2b8c44ba049dd5b60ae4c8794c190e95d427d44c6362f74fab5662ffda5e3c9b2d7e5b7d17822c6d720a0dea06bc541aa95bad36986373f2584b158c9dc900904a89737c2a029c86acb563325088aef9346de4b7cd467b6ecac31c4bae9a9cbce96756fd8106b648709f5acb3f7a4130e69271c432f6234aa3e08360232f36472df3a2161b04c152e4c23e853b45dc51a976841ec1b3ebc9ae5617028d015753342c9013270a85b301d83306b6c52e772c331b62206a88d98b246696a89476b2ebf2cf4f22bd7ec861cb09614f5a35a59bc8cdf833f39c73f2a346606065ba10628dd91a16ccb3e48973d9a38ae5e5309678372528c8e7500988f9bb43834d7a5415a7030b9fca8075db48926179e2664853d595298b52b7f4426fac4ef76045ef82a99599b07aeb22ecdb803da220c1e274987617a66365bb851e02810d23679f775cce26a18e9d8434e8755994040728a6559c259973831972b059f2f56dee56852e7700e56417ac905fc512c3dee2161e6bb979288d9719af3ebcca6e385f5d464b8e390f73fc5db1810a22bb5d0c42c446157c18c5ceaa63357f8024b18c3540e978125b4e3d1a9ab9223fa437887844b62361a55f3884cdf334ae13c8fbac4e0b67105ce8982fd90c4718d818083e8711907c7eac3ac8f096a93cd49ef97d26",
    "mHex": "0772afc48a26f9f9509eb2a0116e272c9c1d32225e10666c259d0fe3e3b189d4",
    "expectedCtSha256": "fe2241d556483b3fc5763ed197416380da66a91ebc0cadec91b1498a94f43da0",
    "expectedSharedSecretHex": "007aecd6b1c6562157983764f89c0db5dfebcef26002d9f7f2209c1c3de912ca"
  },
  "mlDsa87KeyGen": {
    "vsId": 42,
    "tgId": 3,
    "tcId": 51,
    "seedHex": "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8",
    "expectedPkSha256": "50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef",
    "expectedSkSha256": "5a4eab3182818d36036fdfc369f8019d136fc404e687f40f65169b5606132ff8"
  },
  "mlDsa87SigGenPureExternal": {
    "vsId": 42,
    "tgId": 5,
    "tcId": 65,
    "pkHex": "a36827a04732c86df4ae58787fd98b7bc7fd459872a4cd1da1373e5ea7e23fb57cc911d09e4f8fa9eacd9a654259cf58d3384da217960040f03008be7a13d0389ebf2e5ac4c049f742a37bcb9ed0b5169e9c52ad6a83909664f79012dd2aae157de1f5ef143096eb6e5889c04f0ff41c4dd27435cd8a0446b9ae4ad041c99236dacfd654f150893a88af38c6b05328b2c2c3c074aab18a9febc106870088be581e16f0cd188df455ed12ae8a1bedce5e382d211e84461791f657b5b3e70fae25efbc866f3c63e03259faf07486df7c3b67cccf6f6d8243559575998c61f0a5654c27185dfb849bf0c7497e337fbeea903e9a00f62dd77c8be4790220973fe789f629c8835af623b470b0d1de4d697b535bbc9915e4991c3ab5ca82d537cc00749cf0288969a322b80cd51d651911ad09017d3710437e3c1b760c6521523a3bf9e5ddf9926caa6c7d2c3711c206d08fe789a2c03058267982179a82f47bd91896e8a71639f115dd2627c848c0b44bd1785aa2597a3620d1833098e4e48c07fdc05314a489cc686c994b2361ea9f423ed5be5a9d9efa8fdf270f6f928be43ab0c850a7dfa740cddedd22941bb73e4f6cd153a0f8c94c8d7023362e99d594fb1b2242800f9060f6b17fcf00ff21a2876f242a5018b64c117edac9f95329dda05f7bf90f4c59b3327e2e6405481851ca10fb58f35ef33872d198eed6f16f13f750e675afd373452b157fbcba59b1e44a5899eb0b7f42ab754f664bfefa66b3da88714f5165a94fda21ba428b3880c6e8e528a33bbcb3887536086ca7a3c8e3bd75d9dea58a3cd3789a37964dd22f5e432f64422c0bbeabba839e977fea18c06f1879ae9be883f44bcb4bb1b3367c9e83f0688480b14a2741261168535672d0d85f98bd6a30e8a77d89ac3631893d8f5f4da0b067f13b4bc67361f6dd28d0fee39e51cc26a1cca48e5e4080d7e5b2fff44c6400975538c09561b8e127c4a9b4cb30236088f776d512324f5b32f04550a8212b23ba0540cf6f61a2fd6e49f104321a2b9e4925b801684ab4f0a24866db776506b08ae2555aaa2405ed26af87770878ea04a9f6f866a20051d60833cb54aa4014d0ea16c9c0c23e1ebad4a55b09e3ed8b340719221b3d47f31b16eb1d4db2647363b30b2170bda0d7146d445d2b09440fe47b1874e1b167508c5a550729b933cb521f80ec1693fae830e0b903def3ad3766eb3620425b2994b8cdfb7393e91445e4afe4c010c1f01c4d7b65aa7211c10d91a3e52b43fccddcaee6f7678488c7b855a0c43a807ee75e70fedf53688c3f1ea982300909e5aa99db243f6e9b4f33f454f445b7e1fe7f1472fe638e1d0e3ea00fa8ce427a0ec0215c0e51c55bdc9dee7348b905caddd5f2253714f288adea9068843b61497ccfa5b5145f7f90fb5b5c8152a41c5c0ee75c9ac26dc20b11cd8f508d1ca9097c652df56defbd8a9dedaa32f9d47f6a43a43a7848a79d3c2386efad4fc4d445295c1eb8f764ef4bd3668e9c0157c618f286b52cee3aa2504280790529e0de97be575816e333f7c321b7bd0f4cb008ff0f213024d79a13d0663f84669f4b98211ca15dbab138c51c7f9dfff77083a7de562c717471a768a6dca59800a5298bcbe757835b5a59408f5dcf50354007a544f80716c0f8176635d6942603525c36edacd052dcafdf2b5fbd3139d78a55f8f1b6472ca34bbc9a342dfa1d2ef1fba189331308a64370b32edd7a73d30e90b9a4e5f0bd655f19cc78dbe0ae7ae2e1dc4895025dfec201c7849e9f1d4cdc21aee0e65327ec1020fd348f80df06d7fc6d70e22c1242406cfc97cd78efc23dfd511d7be887fb355afab7d25d3d9fd61eb8f17dc307b17eb6b43e61fdf103debb47b3101b635d94e64bb1da1f527bf7bfbaed24113aad84ee86af03213a294c10385d596723b928482225f1299692ce2c77cf3376df66890d5a158180119bad6aa6d429c88efe84463a3c19276a9c9e4e580d98639307f455760dcfd1f86744f69af6d62ae2c0cca91577f1fcfb58ba70f3e095671f6f4f98d9f4f2d6509faff347d5e7aa7e4c7d4915077cb463abd2e0b0a31d032fe6636b0c5cfa89e7782e234f220bab4a2160b87dda361bae57b49288cc0c150ba22bf9db9cdfeed9eebb802cd7f1d8da12507067411f837432ee4880434848ace56434b5a447e8aaa05ba61ce44797ce995dc2b3f5fedfdbbc0988d09e9f2f5796d4113cfd6f23acf1480d125ade4d5c5813ee31497d96c5120af43ac02c61c7f3723cbcb6462edf839642c0173768dfdca326512fce606fe8fdb6a5730f67b7c8b9e73ae33837c486c68395c2b6e14bffa05ca15f08bb49b4a58e7566d6cd38fc27f88b2d200741e6d6f67845bf18d07f6ac49a839d0848d92987834450e8464e5e19d3e33b995c8232623c87299b4a6f883c979b6e9df7bc90ae3d8a93b91eb861c39a5cfd7b6eff3c04d45fda6b0baa472f2b442bc60de967648534d5bf69fcfda43cab285e1e258e1922206c430dae5bbfec8ac975d8539a4c39859029336ea8a1deab7a5baba65ed2f24be1abd7acc3a6e8103322e9e4c7274d0979dbc8290c456c7848ceab38cbd6f3f74b018d8e8d74b6924363a6c95de65aa13e19bf12fb39d8be294b244b7c4f880d1c41764628d1b8e0d63c16f5b3cb5c81f063d7773fdb8fc6924c3909a319406ee083a8ea67bd7b1888fb17c9bc3d5f341c3124c335d635694420d8d51a02b937e1e700a086e0b80e334c4ea1082994033bf1b4d8069827d44688f52eae7b7061d06d5a8b19200a99befffd33fa050ecae35bfa0417b5893b041ccfae1131717fe461eed6605cf7a9c262ac9d0f49a169c32d2c9c6858212cc0621175e6437bb30cb075026d4ac547c1192fdf63def91b53f99c08cdf79dc673f67ddd0dd0242643d9db09853d74f60a8cfbf605ec2c8824d86fac15511514f7b273412a18fc3c4d7f21211d36e87952cf3322541ab224e1b42fb40fbfa7cdf1973a6562a006d24e8fc1840cc6ae91bef1ae0c64ba8008e180472ad8aecefd5a1591d122568f9fdf8510a0c227fa01e700e7979f3ca9b5833222b7d028ec9e7752e41c0f94d2a709caeb7375a2fffd601c492c1e3807148566c84c623ed0d8d919cca44269525742a9850d127097bca48d80c01e2ff2e13101416770de8f1484506798ea0748e3efc420d400de5b7bb4cba7d9baf9afaab6afec96d1fd4ca6ac36533ace563e296bb9049c367778a6aee5bb6952c04160886e8fba5fae5bef673284e207c10a242acc1363307bbb8763030fd96d67d906ffb51acbbd03f0c812a959296d84535175c6448362ace52d4742ac18aa90a960508f77effecefd418da1fadfd4f61baed87199c4c8ae834156f06aaed1a7bffdc1c7e1ce22c4bbd5bd23135eea60dcba9f3bc9f995130d105351926cdb5a292ce06588f6e37f8dc25f8addf0b7f511029902e6fc697c722ae3e432120394ae163ae248dd25bdcd918e0da4d21dcf743a65dc67361d6c98397aad024a492c6aa9b393f8d862965f56f93e2ab45978de727955cdb24583e1781c209bb88af2f7b5f05f11650721f588a5dfb7b8cc6b3dd85c49c0a87ce402ece7dcd34c29dcba663a51747ec3abf12113ff4efd349a24add0cd43993c59d5bf8afb75",
    "skHex": "a36827a04732c86df4ae58787fd98b7bc7fd459872a4cd1da1373e5ea7e23fb57f9937a1c874b2d1139f7acdbb941d2330bc02be8a2d233f7abc01c8662252655a2dfb6a3cdda9474e01fcf1b41163eecefafff4abf01fd62e481ea369043d2fb74b5d40cf167888ef1dca3efec7f4db1ff8a86f4345528b69bb69cab0cbffd0198568014932c3044d0b148963a00841c621a1440d804440c4b8318428285b2431a4c00dc18805602644c2064cc89651914090e0047040b6000882089288105340860b196222204d238851134666d90228d38810d9146201c33080868811b7858c426262a8840bc988c1966ca4900c1a41701c022a2033655990619c208e6024001bb39082268c813606634204604849109040ca4880a3c091980821d948842336022040241b1985c1166412312e804042a0b02820074adbb88c41b82862423180908448386a990646d292704cb224484092c10652408271082861d918015bb690011025a0322091169041c40914436c023992a2468219c3088b486a91b4519b044aa18860901205910022482605d0b689d0a44983206460045043a4510b122589a0084a16054c2202a1242818182ec0162a11c488611242db426692b08c52986451c008001031d8006c04a781d1264d9c008a0339661c070a19c010a19250112226db928ccc3888e1160551108ce042412110481110659a36821424691036818442000ca229934228148708223006ccb28518098822c184233792a1b28918852dcc288408878424b9610080088cb0081925105a386963322203920010a60c0cc80d402668a2a291d4c04184102d8a48268c1466cb842081966c4ac201d8166221c11104c86c42b46c04228dd91082c8868c0a092a23c1484c804d99c64d142122cbc04059944059242514225183302a0ab589c0b6241b89889c200ac8381120b8105a4266532230012930648065001702d2484c5c9881c020861bb6111ab8914010105b0864102624d8349143b80492480e18440cd046918484110a1304821420631050023752188509d1c224db9204110331c012659a8624e32822d3b0091b29850a32055b064953046850426012b30d90a66d51406152148c893081c8260613986492b4608a38459b382e42946542c68061a62023c40142a45011420024112862b260d0268a118964614664d4204a8296455aa665903044c186501b126940042cd81648430248d842261a104019306a53006062c091093400e202419c109189b0414924100b3709214741511442002400d89848411806cb3825d2460cca126c2025514190454a12215946118c468dd3100c9084200c1564c0385259b04c1241460a996cd2062a11110014160e4b12059a224a23b710081648a0404d604262da444e9b4845a0182e50a040003229142385d2426010c44d1211602408305248650199919a222a4082414146710119914a485022a0001c27269b88810a204cd3044c44869009376d91b40c60482609320d8242088b400e8a1432ca3689a1182811c5815120040a1232c3888023334e81b04523b571504248c8846921b96518a721493472d9824d08456523b48902b82d8c386104c5209c368900842d58b44011108ed404644b4685c2a66591c28d9a488d18201159a045d9c44893928d91224121232010a36d10418e01b5811c32905b4469ca1286e2923110122644a2091a0800d1800d013086c03842230144132952dc9041d4344612136d1c166d8a124049164061020dc34285cc96841a137219379094b22944c028d2848c8c008aa098245b1086d92625c4142c0b974523866914b8249c025203468291268958804d513450d0366001204012966502b364434468c41628a042911b310d13094a53448a9436812399040292319b9691d94444081492c2a66088380e9b32064c423202c791c14805dbc4605aa6484bb26503144e42306403064c9c08500a19020bb5055b2862513861124145409671d20801e020511ab56854348d81981021a89112a68c8b4020180266ca046100a0095ca24d10c60410240d1b1100092306e4004283440d4c82700c443103288554321101120a0a3572daa48519c6298114910b408dcbb80c1a06429b920da3162a9a908418106459964591b80824098122126c90947188344592129003234e5b80691ab24cc0360e8c280a08238098362dd08249cc22112cee9855be3b8c3f55f7244a6755b8104b5caad0514f13bfd5ff990d0a2b3b9db7e78148ccf845c37ef55449145e05384c97b2839c84848726b96982e79dae4e338f90d8f6e700350efa5df9964e6e655725ad5387681b026357a59cd21402a131f5468cac63e689b3ec926abd859dc935e71b26421328ac46f58ab39cd3ee216d91dc4da2243e19d1947ba073df2f8a17c8edc6626f1b17a102923fd6071d6544b3c17b5d8d3ece77c38f695b3618f9891ac539a36dcd182195ca6847af3817bbdcd42cbb02dc7e03d90d4a45a829ddc1d415cfcb3b8b5fb1cdb24af0dd14716942227aab4af94f3beeb8b816cb8805e4c2843067d9b72d51fb2548fc1a10ba1a30e1b7c79e551cf3e9f6dee3dbc9e720749111b8bd867ddb37ae72fa8fd188a2d5fe4ac5cd6d8f8ba18170b69e26c6ab2616106871a5664b59034277f63870fa6b16a42adfe494d728205cee924aef2605bb4d533561ef64269445050ab144983d60d70841a9663a68957bea33f04663043750208ebfa620d6b1c7997a0d060971d133d7bf40e365a305e6e2c96c2b6f583adb4726cfc34e9165df5fcac020927fcff826dcded0708fe32d57d4e75dfd7bda71ff16a6e4cce2d11114bf2063eff970f6653ce21065347d062ba68da2c00bdf4bc1980be36097899dafa37dd716a4fefd842ba03b48827ad5a78c9f3e483c18f4385a236a5d6d491d2a7daf505afbafe841b2e0f73b85dffe9d27f369ebe499d5c69821c80c08fb70e354082aa59fc931dd3abceb785262da57eaabd6181935f241d930a735b7e1cf9f3355c89a6603da631becc6569daf98ef77e307c8289379ebae3bec92d0a85b7d6f5fe638469a09461f1d05f3cc385d703d361fb7d94b70f11a4715db9d985ec9caafc2d45b722f73bd68677e4517ed2ccae4f0fe122bbed9d6787a32affdd2c27c0b360e27882537f841d6bfe10585a1d0605a953c9c8e1107f077b4a289e4af059bc76d7777579c45c3c1df7e49eed1312bb19b2558dc40cceef55b6aede749c4ff8c5b0634517ec95fcdea1f9303a5befca493fd477570ae60d6efbe4e8a172c321ab4e3ef5e4163ec9ce3bb2830acce47911956ba674e8052c711eee4835029c954e69d7ac1abccdd445d2d197ca482b9d31a23b63b709ba20dcadcabbd9727311a6b95e94bbde29f56a0d5c70605a318f1a6dfdfbd7cf45bb710a8a9f26da72727df557b03b5acf989fc3b01632a7b871531df741cfd23327ccc8d657c12cfd5d2dec54454681998971048561d467314218473b4129e21f245ad7a9cc811c015e0dfc6bb0b2472a496617d5cec0fcc3c2cc683993a2f27beeefd62644f9467066f825f7683bc4b3282c331c52e8f90ac45ded413ea316c2669c12d3100ecedf751c1d03d76957c1392cbee69f70a05fb631c9539fe2fdaba135466ed38d0dc7b7f1265f98a1a8e54c16ae8305b7f96725828fdff0ec0df5577a392828c82a6dfc203d521754f4adda8649fa8d86c59fc6152140873cd450d9bdafeff554685cf031ef8f5667b00bd8505b58c82318defe2216d8b88568cc4306bcd49be7eeb04c306e436731e2043356e88612165781dd3737150238fddf66ee40a4ed094d8d785ca3a12342321b6fb8078123e1c5ab078d6ed48b9ea082a49c6bcec57d5c51dcf13ac7e959faa43520239ed6d9c29cb3d4313c220e6ee3ab4c6a7ccf92cc6c3d9f50b5de009b514ae20b7b7853d8ca87ce0bd5cedd75cef70c8cbfa77bd1e6f5373557897ba9a0eca5b5f7785b61ee33758969a668052f42a1d2ed4ce7167cf7e8acb710f725e815d46c255d03f293aac4298ab9e01d1272b5765fef56642cee8d743ffd934896481dd8ab1cfa6254a7d2a1e9334805e9bd4eb18c7ece54cbbf8a5d31920537f120fc44aaf32abc80e893599c63074f05c3f9b419057b3314ff8bd435bb634252d89a83c51468b41f019558dee7e1cb6be37380917b23cb044ab430fc004a13679530d85a76f97dce8a84a3fb0264f89fff0133f5511308982739dff7637b7e99b3c3315a6fa6776f7a910fabda80720a482ae310f7fbcf1a3fe33b33c48a600ffeac583748bc7eae0d73022199af43c273a7c2b5468a12d3b83b15250f1f92a139435723e3dcd580c101db1b9c92ccbbdc122dcbcf068917843aaa8de1df602a6f3427bcd66be9717fc31a2cba0e5c6c1cc1d1d4253d0bdfc6e77dc68b45b8bfda3443a4c3c28c39ad904b6cf1a151c91fa983259d34bf8905c398b89bb2954535b03f4f0816d6e8cdcfbd988b928e6b02bf076e51774e0d990370e2dbe0e538f85f30baafd0fd8471d9cdd6e870687b09ba2c6a8b4880c89894546c499380545a1ee69a9b0a5c0c104194297c9a789ef29b34930b96e0819414938a1fa78ccec15009f22e76cf91e57796b80538ddd6a05e45b395656c83afd01e00bcfae15ef5adb7c02c85ebbe6fafda4b28faee62b2830c016d61934415837ccfc6f8e8332edb9d2aa08a0ceb0289092a311e5050bec83f4e0d51268a439e5dc0b45c5b7f42f6b0aabf67991ec09784f5a860f2d4cdc0bb3c40f549be308e76b953575d980c994cffd0934e8c48faa344a83e15cbeb2ca9c74d1d0d7878724614fb58265c4540ffa898d3f475745097b678c7969a117c82f55c460697a319c46d4a78777e97ea7c888cb7be9d924623b11fb61e54fd43bdca0e1cd11ae0d3ac532ec15a6c39a86b634d83f775061a19ad728250b61e5f4d291b84e4120497f9345defcb280d52199318fe4b2706bcb611b0873b021eb89fe8ee41d4728aaf0d3997a84d9019960b3620643eccb4a7d5c334d6818208c7717ba389c881e1c5de3faf75709a94494237c5426cdd4e792170dd0aead6ba1c3929db98ad98937d386e5777d507ba6996bd8df0bb849cb5fb1e6cf81ebf1ee9d4cd3bfa553b9ff175ee8aa9bf13622b3aa9329f9fa6abab97d0beda011aa7c364bdea9bf856277fb9b1b2ce601ee0fdb1e3df0222084224cbe2b4c49486a45a49068cbe8f4a4d11e12c79f19017f2ec39e785bac8b9e2beb69f5f0442ade28110e1a79e0b204d7c79406c593b900f6664cf75376620716c685a68799d0c2153bfd13e40debab7f1cf0f2250638181752dd222358f7bc3f4897180816039fd47433d2a2073d590b4942c79667f112048c6987d81fe5c31e8f22dce6ceeb14db04528471c6aa1c8e4b6d6930311da4b58fe8cc65bbb6b5e4c44da85d0eceea83af4d7819133e476e3b9e2e13db9cec06c737f08672370027588a96b47e042e3e78ff0551117f3593bac89115fb416a1d84edb4ffcdb78d107ce37c7dc14ea07d53b603f0dc89afc5f79c7e46cb42b72576d9eaf381f934a70be943eff4e7c2f32fc8bdc610237dcb006083dc01b4800c8bb6be7f8d266486e4bb3192996340242c21d3b88e7553853f94f94cd31f139c31a5d4938533f697cb6ed32dda06a85463b01f5cbdc0f47116c63b2d190a026a38a8837162cfac4914e54086fbea15abe798000fb73fac632903d628cf87e87ed5d707522e20585ee7cc64c06d3e76368ccd921a6f1eb4ddfb317958f3549f2dd5edfd3b7e90ef56d772e889505ff874affb6a6341aa95d2feecf78e14241b22cf26ca1090090e55f8760b9399df107723e068fe45d2b32d207df4959a1ba0bba31f45d3c0366cfda7b2eb8f55b46a0912f173fbff4fd51635d46db270476e9ea60ee614b28b408c23ce24cc203f6f7420d92aaa291f617a1729ee92a7b90e724969ecefa2bf99527e229f9e8f97ec35c60f9ca081ba82e90ed77b6e6b5b97e4a21b60d03848b592b6e23edd7f7559d7eb4382ddd898ad69dc3573a24cf46071b5e29d38db246f093fb8a850589a1bdceed0d4de1c83256a5aefcd208b76de8da49c5cdc5d5648d0f9d39c9afdace3476f117eadbb20c9d8daa548899a992d82b09578f991da38866e82f7e47d4dd6bce6260f8b7a1b45b8a15ebe6bf7b629d872f00f641ea57e785af89342c053fe10043664fd54922189ab40d316d6030cc8dafe0ab980355074b5cd7225dcfb905475d04462018886a3b3915a9037da3da446e6e28b6c8b4053b1d2d643f9e619e951711471bdb6c680a47a4027a09e27c70f901bcb4527f9aee1892fe19f069b81148b29a04d72afa52eb19f6b39b46285ad7d24b8d1f9538f8f420bd60e0efddd358840a6962be43d2b7f5f90b40da403604777b3be830446d036e2cae999ae52d428cfa9e5fc0d7ca8201551742621ae8dfb92cdb3401d46d366a3e4a368677d91d5d26f921fa3845d230a18525731d5ff007f011e7290bb5cde2e5565938a443a0a062c90e930d28db0102dab8e273f0a43e4ecf1d4811aadf0bea21666b9e79df7e8cac9cda68387b5377ab09e6fec6a708442e903fbd3c4aab9aa88c666ae181131c07c30f673d68436a0eb6da8093edd189c8c354da37f8bd5c6f11613b155b99c95731c32ac1aa8c7e9e4463580b30d6488a56466ff0b50ee31176088bb277dd87dc7c18a81f29d45ecef56e3aa8e117d75a2f1b96e29983f4b9e9ea0841231f77cd4e0615c494904ca5209452df934740d1e7cead2a4b3121d11964a1e449267344522bfc0f31c8d77e73b8240cafee4de5d9000660f682f8bcee4620276487c61174b22dea7e753281a4352324995f7be1906cb15fdfab012a627e67ab3593ee673763efb",
    "messageHex": "b7",
    "contextHex": "50bcca743279de959108619ed9b21e89ee84f3eff3a8d559efc93f661bbe3eb97eef76e7cea06d1a676d2d121ee965402d84c5b34c",
    "expectedSignatureSha256": "d27c67440638aa8b4d51e38e30e0f61030fc1c1702471b3db66fcc2989f81cef"
  },
  "mlDsa87SigGenPreHashSha512": null,
  "slhDsaShake256sKeyGen": {
    "vsId": 53,
    "tgId": 10,
    "tcId": 91,
    "skSeedHex": "ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c",
    "skPrfHex": "3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755",
    "pkSeedHex": "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
    "expectedPkHex": "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6",
    "expectedSkHex": "ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d7550251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6"
  },
  "slhDsaShake256sSigGenPureExternal": {
    "vsId": 53,
    "tgId": 29,
    "tcId": 252,
    "pkHex": "1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c930873df08068bd056b9c6fa1343b2bcf54cd82723cbda82718012edd43fd2aa48929",
    "skHex": "cf4e8b85e8c928e53aa372bdba1ee190f693f05815ffd5bd72e20b4b110f0ad832ecfa42232bd46765e6fe939719d9a79eb03659f9a774181fc8c0abe408304c1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c930873df08068bd056b9c6fa1343b2bcf54cd82723cbda82718012edd43fd2aa48929",
    "messageHex": "87",
    "contextHex": "bc06f3155a65390150893fb890dbcfc2cbf2185b7520ab6321e2599b376322e7d9cc3a5437a51becc8e80969d140417edb070db7edc6edf65b2abb755101ea59f211f9d15aaac9d8aa05226217068ddd58aa9d21bc15f8d29e94fe017ec5f2ea4b206f5f1d99297828cacde5988c8a592b3a3b43ec35796270166b8322f2a377ebbaefa260b91793ee8957367769e9091821f3213ddea53ac2d019352c17017f00444e8196a27b1e5b782191703c32894c979a2471a3bc3a3c8545dbd8720b0f1ac872aaf235a1b24664c5fa18e2c008acf1a838261c4773ee41b73755c18321723a743144de7bf4d0c141b917ab7cf4bd9b9d5c947e4a8ef9b7886d297274",
    "expectedSignatureSha256": "904e441072dcbeb1302458db3bf6bd1a106e2553b25546382beddc040b84fabe"
  }
});

// packages/syzygy-fips-acvp-harness/src/index.mjs
var PACKAGE_NAME = "@syzygy-pqc/fips-acvp-harness";
var PACKAGE_VERSION = "1.1.0";
var SCHEMA_VERSION = "SYZ-ACVP-EVIDENCE-V1";
var REPO_URL = "https://github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-harness";
var NON_CERTIFICATION_DISCLAIMER = "INDEPENDENT PRE-ASSESSMENT HARNESS ONLY \u2014 NOT A NIST CMVP/CAVP/ACVTS ACCREDITED VALIDATION OR FIPS 140-3 CERTIFICATE.";
var ML_KEM_1024_PK_BYTES = 1568;
var ML_KEM_1024_SK_BYTES = 3168;
var ML_KEM_1024_CT_BYTES = 1568;
var ML_KEM_1024_SS_BYTES = 32;
var ML_DSA_87_PK_BYTES = 2592;
var ML_DSA_87_SK_BYTES = 4896;
var ML_DSA_87_SIG_BYTES = 4627;
var SLH_DSA_SHAKE_256S_PK_BYTES = 64;
var SLH_DSA_SHAKE_256S_SK_BYTES = 128;
var SLH_DSA_SHAKE_256S_SIG_BYTES = 29792;
var SP800_90B_DEFAULT_ALPHA_EXPONENT = 20;
var SP800_90B_DEFAULT_WINDOW_SIZE = 512;
var SP800_90B_DEFAULT_MIN_ENTROPY_BITS = 6;
var SP800_90B_DEFAULT_SAMPLE_BYTES = 4096;
var KAT_VECTORS = Object.freeze({
  acvpProvenance: Object.freeze({
    sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
    commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha
  }),
  sha512: Object.freeze({
    abcInput: "abc",
    abcExpectedHex: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    emptyExpectedHex: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
  }),
  sha3_512: Object.freeze({
    abcInput: "abc",
    abcExpectedHex: "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    emptyExpectedHex: "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
  }),
  hkdfSha512: Object.freeze({
    provenanceNote: "Derived HKDF-SHA-512 cross-check using RFC 5869 Test Case 1 inputs (RFC 5869 Appendix A defines TC1 outputs for SHA-256/SHA-1 only).",
    ikmHex: "0b".repeat(22),
    saltHex: "000102030405060708090a0b0c",
    infoHex: "f0f1f2f3f4f5f6f7f8f9",
    lengthBytes: 42,
    expectedPrkHex: "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237",
    expectedOkmHex: "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"
  }),
  mlKem1024: OFFICIAL_NIST_ACVP_VECTORS.mlKem1024KeyGen,
  mlKem1024Encap: OFFICIAL_NIST_ACVP_VECTORS.mlKem1024Encap,
  mlDsa87: OFFICIAL_NIST_ACVP_VECTORS.mlDsa87KeyGen,
  mlDsa87SigGen: OFFICIAL_NIST_ACVP_VECTORS.mlDsa87SigGenPureExternal,
  slhDsaShake256s: OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sKeyGen,
  slhDsaShake256sSigGen: OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sSigGenPureExternal
});
function sha256Hex(bytes) {
  return crypto2.createHash("sha256").update(bytes).digest("hex");
}
function hexToU8(hex) {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}
function timingSafeHexEqual2(aHex, bHex) {
  if (typeof aHex !== "string" || typeof bHex !== "string") return false;
  if (aHex.length !== bHex.length || aHex.length === 0 || aHex.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) return false;
  const aBuf = Buffer.from(aHex, "hex");
  const bBuf = Buffer.from(bHex, "hex");
  if (aBuf.length !== bBuf.length) return false;
  return crypto2.timingSafeEqual(aBuf, bBuf);
}
function timingSafeBytesEqual(a, b) {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) return false;
  return crypto2.timingSafeEqual(aBuf, bBuf);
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
function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const key of keys) {
    if (value[key] === void 0) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalizeJson(value[key])}`);
  }
  return `{${entries.join(",")}}`;
}
function dualFamilyDigest(input, domain = "SYZYGY-ACVP-HARNESS-V1") {
  const payloadBuf = Buffer.isBuffer(input) ? input : input instanceof Uint8Array ? Buffer.from(input) : Buffer.from(String(input), "utf8");
  const domainBuf = Buffer.from(`${domain}|`, "utf8");
  const sha512Hex = crypto2.createHash("sha512").update(domainBuf).update(payloadBuf).digest("hex");
  const sha3_512Hex = crypto2.createHash("sha3-512").update(domainBuf).update(payloadBuf).digest("hex");
  return {
    algorithm: "SHA-512||SHA3-512",
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`
  };
}
function runMlKem1024AcvpTest() {
  const start = performance.now();
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.mlKem1024KeyGen;
  const seed = Uint8Array.from(Buffer.concat([Buffer.from(kgVec.dHex, "hex"), Buffer.from(kgVec.zHex, "hex")]));
  const zSecret = hexToU8(kgVec.zHex);
  const kp1 = ml_kem1024.keygen(seed);
  const kp2 = ml_kem1024.keygen(seed);
  const keygenDeterministic = timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) && timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);
  const ekSha256 = sha256Hex(kp1.publicKey);
  const dkSha256 = sha256Hex(kp1.secretKey);
  const keyGenKatMatched = keygenDeterministic && kp1.publicKey.length === ML_KEM_1024_PK_BYTES && kp1.secretKey.length === ML_KEM_1024_SK_BYTES && timingSafeHexEqual2(ekSha256, kgVec.expectedEkSha256) && timingSafeHexEqual2(dkSha256, kgVec.expectedDkSha256);
  const encVec = OFFICIAL_NIST_ACVP_VECTORS.mlKem1024Encap;
  const encOut = ml_kem1024.encapsulate(hexToU8(encVec.ekHex), hexToU8(encVec.mHex));
  const encCtSha256 = sha256Hex(encOut.cipherText);
  const encSsHex = Buffer.from(encOut.sharedSecret).toString("hex");
  const encapKatMatched = encOut.cipherText.length === ML_KEM_1024_CT_BYTES && encOut.sharedSecret.length === ML_KEM_1024_SS_BYTES && timingSafeHexEqual2(encCtSha256, encVec.expectedCtSha256) && timingSafeHexEqual2(encSsHex, encVec.expectedSharedSecretHex);
  const nonCanonicalEk = new Uint8Array(kp1.publicKey);
  nonCanonicalEk[0] = 1;
  nonCanonicalEk[1] = nonCanonicalEk[1] & 240 | 13;
  let modulusCheckRejected = false;
  try {
    ml_kem1024.encapsulate(nonCanonicalEk);
  } catch {
    modulusCheckRejected = true;
  }
  const detEnc = ml_kem1024.encapsulate(kp1.publicKey, hexToU8(encVec.mHex));
  const detDec = ml_kem1024.decapsulate(detEnc.cipherText, kp1.secretKey);
  const detDecapsMatched = timingSafeBytesEqual(detDec, detEnc.sharedSecret);
  const tamperedCt = new Uint8Array(detEnc.cipherText);
  tamperedCt[0] ^= 1;
  const implicitRejectSs = ml_kem1024.decapsulate(tamperedCt, kp1.secretKey);
  const implicitRejectHex = Buffer.from(implicitRejectSs).toString("hex");
  const independentShake256J = crypto2.createHash("shake256", { outputLength: 32 }).update(Buffer.concat([Buffer.from(zSecret), Buffer.from(tamperedCt)])).digest("hex");
  const implicitRejectionPassed = implicitRejectSs.length === ML_KEM_1024_SS_BYTES && !timingSafeBytesEqual(implicitRejectSs, detEnc.sharedSecret) && timingSafeHexEqual2(implicitRejectHex, independentShake256J);
  const pctKp = ml_kem1024.keygen();
  const pctEnc = ml_kem1024.encapsulate(pctKp.publicKey);
  const pctDec = ml_kem1024.decapsulate(pctEnc.cipherText, pctKp.secretKey);
  const pctPassed = pctKp.publicKey.length === ML_KEM_1024_PK_BYTES && pctKp.secretKey.length === ML_KEM_1024_SK_BYTES && pctEnc.cipherText.length === ML_KEM_1024_CT_BYTES && pctEnc.sharedSecret.length === ML_KEM_1024_SS_BYTES && timingSafeBytesEqual(pctEnc.sharedSecret, pctDec);
  const katPassed = keyGenKatMatched && encapKatMatched && detDecapsMatched;
  const passed = katPassed && modulusCheckRejected && implicitRejectionPassed && pctPassed;
  return {
    id: "FIPS-203-ML-KEM-1024",
    standard: "NIST FIPS 203",
    algorithm: "ML-KEM-1024",
    category: "Key Encapsulation Mechanism (CNSA 2.0 Cat-5)",
    testTypes: [
      "Official-NIST-ACVP-KeyGen-KAT",
      "Official-NIST-ACVP-Encap-KAT",
      "FIPS203-7.2-Modulus-Check",
      "Implicit-Rejection-SHAKE256-J",
      "PCT-CSPRNG"
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      encapCase: `vsId:${encVec.vsId}/tgId:${encVec.tgId}/tcId:${encVec.tcId}`
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: implicitRejectionPassed && modulusCheckRejected,
    keySizes: {
      publicKeyBytes: pctKp.publicKey.length,
      secretKeyBytes: pctKp.secretKey.length,
      ciphertextBytes: pctEnc.cipherText.length,
      sharedSecretBytes: pctEnc.sharedSecret.length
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
      independentShake256JVerified: timingSafeHexEqual2(implicitRejectHex, independentShake256J),
      pctPublicKeySha256: sha256Hex(pctKp.publicKey)
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runMlDsa87AcvpTest() {
  const start = performance.now();
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.mlDsa87KeyGen;
  const kp1 = ml_dsa87.keygen(hexToU8(kgVec.seedHex));
  const kp2 = ml_dsa87.keygen(hexToU8(kgVec.seedHex));
  const keygenDeterministic = timingSafeBytesEqual(kp1.publicKey, kp2.publicKey) && timingSafeBytesEqual(kp1.secretKey, kp2.secretKey);
  const pkSha256 = sha256Hex(kp1.publicKey);
  const skSha256 = sha256Hex(kp1.secretKey);
  const keyGenKatMatched = keygenDeterministic && kp1.publicKey.length === ML_DSA_87_PK_BYTES && kp1.secretKey.length === ML_DSA_87_SK_BYTES && timingSafeHexEqual2(pkSha256, kgVec.expectedPkSha256) && timingSafeHexEqual2(skSha256, kgVec.expectedSkSha256);
  const sgVec = OFFICIAL_NIST_ACVP_VECTORS.mlDsa87SigGenPureExternal;
  const msgBytes = hexToU8(sgVec.messageHex);
  const ctxBytes = hexToU8(sgVec.contextHex);
  const sig1 = ml_dsa87.sign(msgBytes, hexToU8(sgVec.skHex), { context: ctxBytes, extraEntropy: false });
  const sig2 = ml_dsa87.sign(msgBytes, hexToU8(sgVec.skHex), { context: ctxBytes, extraEntropy: false });
  const sigSha256 = sha256Hex(sig1);
  const sigVerified = ml_dsa87.verify(sig1, msgBytes, hexToU8(sgVec.pkHex), { context: ctxBytes });
  const wrongCtx = new Uint8Array(ctxBytes);
  wrongCtx[0] ^= 255;
  const wrongCtxRejected = !ml_dsa87.verify(sig1, msgBytes, hexToU8(sgVec.pkHex), { context: wrongCtx });
  const sigGenKatMatched = timingSafeBytesEqual(sig1, sig2) && sig1.length === ML_DSA_87_SIG_BYTES && sigVerified && wrongCtxRejected && timingSafeHexEqual2(sigSha256, sgVec.expectedSignatureSha256);
  const pctKp = ml_dsa87.keygen();
  const pctMsg = Buffer.concat([
    Buffer.from("SYZYGY-FIPS-204-ML-DSA-87-PCT|", "utf8"),
    crypto2.randomBytes(32)
  ]);
  const pctSig = ml_dsa87.sign(pctMsg, pctKp.secretKey);
  const pctPassed = pctKp.publicKey.length === ML_DSA_87_PK_BYTES && pctKp.secretKey.length === ML_DSA_87_SK_BYTES && pctSig.length === ML_DSA_87_SIG_BYTES && ml_dsa87.verify(pctSig, pctMsg, pctKp.publicKey);
  const tamperedSig = new Uint8Array(pctSig);
  tamperedSig[0] ^= 1;
  const sigTamperRejected = !ml_dsa87.verify(tamperedSig, pctMsg, pctKp.publicKey);
  const tamperedMsg = new Uint8Array(pctMsg);
  tamperedMsg[tamperedMsg.length - 1] ^= 1;
  const msgTamperRejected = !ml_dsa87.verify(pctSig, tamperedMsg, pctKp.publicKey);
  const katPassed = keyGenKatMatched && sigGenKatMatched;
  const tamperRejected = sigTamperRejected && msgTamperRejected && wrongCtxRejected;
  const passed = katPassed && pctPassed && tamperRejected;
  return {
    id: "FIPS-204-ML-DSA-87",
    standard: "NIST FIPS 204",
    algorithm: "ML-DSA-87",
    category: "Lattice Digital Signature (CNSA 2.0 Cat-5)",
    testTypes: [
      "Official-NIST-ACVP-KeyGen-KAT",
      "Official-NIST-ACVP-SigGen-Context-KAT",
      "PCT-CSPRNG",
      "Tamper-Rejection-1B-And-Context"
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      sigGenCase: `vsId:${sgVec.vsId}/tgId:${sgVec.tgId}/tcId:${sgVec.tcId}`,
      contextBytes: ctxBytes.length
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: tamperRejected,
    keySizes: {
      publicKeyBytes: pctKp.publicKey.length,
      secretKeyBytes: pctKp.secretKey.length,
      signatureBytes: pctSig.length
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
      msgTamperRejected
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runSlhDsaShake256sAcvpTest() {
  const start = performance.now();
  const kgVec = OFFICIAL_NIST_ACVP_VECTORS.slhDsaShake256sKeyGen;
  const tKeygen0 = performance.now();
  const slhSeed = Uint8Array.from(
    Buffer.concat([
      Buffer.from(kgVec.skSeedHex, "hex"),
      Buffer.from(kgVec.skPrfHex, "hex"),
      Buffer.from(kgVec.pkSeedHex, "hex")
    ])
  );
  const kp = slh_dsa_shake_256s.keygen(slhSeed);
  const keygenMs = Number((performance.now() - tKeygen0).toFixed(2));
  const keyGenKatMatched = kp.publicKey.length === SLH_DSA_SHAKE_256S_PK_BYTES && kp.secretKey.length === SLH_DSA_SHAKE_256S_SK_BYTES && timingSafeHexEqual2(Buffer.from(kp.publicKey).toString("hex"), kgVec.expectedPkHex) && timingSafeHexEqual2(Buffer.from(kp.secretKey).toString("hex"), kgVec.expectedSkHex);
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
  const sigGenKatMatched = sig.length === SLH_DSA_SHAKE_256S_SIG_BYTES && verified && timingSafeHexEqual2(sigSha256, sgVec.expectedSignatureSha256);
  const tamperedSig = new Uint8Array(sig);
  tamperedSig[tamperedSig.length - 1] ^= 128;
  const sigTamperRejected = !slh_dsa_shake_256s.verify(tamperedSig, msgBytes, pkBytes, { context: ctxBytes });
  const tamperedMsg = new Uint8Array(msgBytes);
  tamperedMsg[0] ^= 1;
  const msgTamperRejected = !slh_dsa_shake_256s.verify(sig, tamperedMsg, pkBytes, { context: ctxBytes });
  const wrongCtx = new Uint8Array(ctxBytes);
  wrongCtx[0] ^= 1;
  const wrongCtxRejected = !slh_dsa_shake_256s.verify(sig, msgBytes, pkBytes, { context: wrongCtx });
  const csprngKp = slh_dsa_shake_256s.keygen();
  const derivedPk = slh_dsa_shake_256s.getPublicKey(csprngKp.secretKey);
  const pctPassed = csprngKp.publicKey.length === SLH_DSA_SHAKE_256S_PK_BYTES && csprngKp.secretKey.length === SLH_DSA_SHAKE_256S_SK_BYTES && timingSafeBytesEqual(csprngKp.publicKey, derivedPk) && verified;
  const katPassed = keyGenKatMatched && sigGenKatMatched;
  const tamperRejected = sigTamperRejected && msgTamperRejected && wrongCtxRejected;
  const passed = katPassed && pctPassed && tamperRejected;
  return {
    id: "FIPS-205-SLH-DSA-SHAKE-256S",
    standard: "NIST FIPS 205",
    algorithm: "SLH-DSA-SHAKE-256s",
    category: "Stateless Hash-Based Signature (Cat-5 Orthogonal to Lattices)",
    testTypes: [
      "Official-NIST-ACVP-KeyGen-KAT",
      "Official-NIST-ACVP-SigGen-Context-KAT",
      "PCT-Verify-And-KeyDerivation",
      "Tamper-Rejection-1B-And-Context"
    ],
    vectorProvenance: {
      sourceRepo: OFFICIAL_NIST_ACVP_VECTORS.sourceRepo,
      commitSha: OFFICIAL_NIST_ACVP_VECTORS.commitSha,
      keyGenCase: `vsId:${kgVec.vsId}/tgId:${kgVec.tgId}/tcId:${kgVec.tcId}`,
      sigGenCase: `vsId:${sgVec.vsId}/tgId:${sgVec.tgId}/tcId:${sgVec.tcId}`,
      contextBytes: ctxBytes.length
    },
    passed,
    katPassed,
    pctPassed,
    tamperOrImplicitRejectPassed: tamperRejected,
    keySizes: {
      publicKeyBytes: kp.publicKey.length,
      secretKeyBytes: kp.secretKey.length,
      signatureBytes: sig.length
    },
    evidence: {
      keyGenKatMatched,
      sigGenKatMatched,
      publicKeySha256: sha256Hex(pkBytes),
      signatureSha256: sigSha256,
      sigTamperRejected,
      msgTamperRejected,
      wrongCtxRejected,
      timingsMs: { keygenMs, signMs, verifyMs }
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runSha512AcvpTest() {
  const start = performance.now();
  const abcDigest = crypto2.createHash("sha512").update(KAT_VECTORS.sha512.abcInput, "utf8").digest();
  const abcHex = abcDigest.toString("hex");
  const abcMatched = timingSafeHexEqual2(abcHex, KAT_VECTORS.sha512.abcExpectedHex);
  const emptyHex = crypto2.createHash("sha512").update("", "utf8").digest("hex");
  const emptyMatched = timingSafeHexEqual2(emptyHex, KAT_VECTORS.sha512.emptyExpectedHex);
  const mutatedInput = Buffer.from(KAT_VECTORS.sha512.abcInput, "utf8");
  mutatedInput[0] ^= 1;
  const mutatedDigest = crypto2.createHash("sha512").update(mutatedInput).digest();
  const avalancheBits = hammingDistanceBytes(abcDigest, mutatedDigest);
  const tamperMismatchVerified = !timingSafeBytesEqual(abcDigest, mutatedDigest) && avalancheBits > 128;
  const passed = abcMatched && emptyMatched && tamperMismatchVerified;
  return {
    id: "FIPS-180-4-SHA-512",
    standard: "NIST FIPS 180-4",
    algorithm: "SHA-512",
    category: "Cryptographic Hash (Merkle-Damg\xE5rd 512-bit)",
    testTypes: ["Official-NIST-ShortMsg-KAT", "EmptyMsg-KAT", "Avalanche-1b-Check"],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: { digestBytes: abcDigest.length, blockBytes: 128 },
    evidence: {
      vectorInput: "abc",
      computedHex: abcHex,
      expectedHex: KAT_VECTORS.sha512.abcExpectedHex,
      abcMatched,
      emptyMatched,
      avalancheHammingBits: avalancheBits
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runSha3_512AcvpTest() {
  const start = performance.now();
  const abcDigest = crypto2.createHash("sha3-512").update(KAT_VECTORS.sha3_512.abcInput, "utf8").digest();
  const abcHex = abcDigest.toString("hex");
  const abcMatched = timingSafeHexEqual2(abcHex, KAT_VECTORS.sha3_512.abcExpectedHex);
  const emptyHex = crypto2.createHash("sha3-512").update("", "utf8").digest("hex");
  const emptyMatched = timingSafeHexEqual2(emptyHex, KAT_VECTORS.sha3_512.emptyExpectedHex);
  const mutatedInput = Buffer.from(KAT_VECTORS.sha3_512.abcInput, "utf8");
  mutatedInput[0] ^= 1;
  const mutatedDigest = crypto2.createHash("sha3-512").update(mutatedInput).digest();
  const avalancheBits = hammingDistanceBytes(abcDigest, mutatedDigest);
  const tamperMismatchVerified = !timingSafeBytesEqual(abcDigest, mutatedDigest) && avalancheBits > 128;
  const passed = abcMatched && emptyMatched && tamperMismatchVerified;
  return {
    id: "FIPS-202-SHA3-512",
    standard: "NIST FIPS 202",
    algorithm: "SHA3-512",
    category: "Cryptographic Hash (Keccak Sponge 512-bit)",
    testTypes: ["Official-NIST-ShortMsg-KAT", "EmptyMsg-KAT", "Avalanche-1b-Check"],
    passed,
    katPassed: abcMatched && emptyMatched,
    pctPassed: null,
    tamperOrImplicitRejectPassed: tamperMismatchVerified,
    keySizes: { digestBytes: abcDigest.length, rateBytes: 72 },
    evidence: {
      vectorInput: "abc",
      computedHex: abcHex,
      expectedHex: KAT_VECTORS.sha3_512.abcExpectedHex,
      abcMatched,
      emptyMatched,
      avalancheHammingBits: avalancheBits
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runHkdfSha512AcvpTest() {
  const start = performance.now();
  const ikm = Buffer.from(KAT_VECTORS.hkdfSha512.ikmHex, "hex");
  const salt = Buffer.from(KAT_VECTORS.hkdfSha512.saltHex, "hex");
  const info = Buffer.from(KAT_VECTORS.hkdfSha512.infoHex, "hex");
  const lengthBytes = KAT_VECTORS.hkdfSha512.lengthBytes;
  const nativeOkm = Buffer.from(crypto2.hkdfSync("sha512", ikm, salt, info, lengthBytes));
  const nativeOkmHex = nativeOkm.toString("hex");
  const prk = crypto2.createHmac("sha512", salt).update(ikm).digest();
  const prkHex = prk.toString("hex");
  const t1 = crypto2.createHmac("sha512", prk).update(Buffer.concat([info, Buffer.from([1])])).digest();
  const manualOkm = t1.subarray(0, lengthBytes);
  const manualOkmHex = manualOkm.toString("hex");
  const prkMatched = timingSafeHexEqual2(prkHex, KAT_VECTORS.hkdfSha512.expectedPrkHex);
  const okmMatched = timingSafeHexEqual2(nativeOkmHex, KAT_VECTORS.hkdfSha512.expectedOkmHex) && timingSafeHexEqual2(manualOkmHex, KAT_VECTORS.hkdfSha512.expectedOkmHex);
  const alteredInfo = Buffer.from(info);
  alteredInfo[0] ^= 1;
  const alteredOkm = Buffer.from(crypto2.hkdfSync("sha512", ikm, salt, alteredInfo, lengthBytes));
  const domainSeparationVerified = !timingSafeBytesEqual(nativeOkm, alteredOkm);
  const passed = prkMatched && okmMatched && domainSeparationVerified;
  return {
    id: "RFC-5869-HKDF-SHA-512",
    standard: "IETF RFC 5869 / NIST SP 800-56C",
    algorithm: "HKDF-SHA-512",
    category: "Key Derivation Function (Extract-then-Expand)",
    testTypes: ["RFC5869-TC1-Inputs-Derived-SHA512-CrossCheck", "Independent-HMAC-CrossCheck", "Info-Domain-Separation"],
    vectorProvenance: {
      note: KAT_VECTORS.hkdfSha512.provenanceNote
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
      okmBytes: nativeOkm.length
    },
    evidence: {
      computedPrkHex: prkHex,
      expectedPrkHex: KAT_VECTORS.hkdfSha512.expectedPrkHex,
      computedOkmHex: nativeOkmHex,
      expectedOkmHex: KAT_VECTORS.hkdfSha512.expectedOkmHex,
      independentManualMatch: timingSafeHexEqual2(nativeOkmHex, manualOkmHex),
      domainSeparationVerified
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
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
function computeRctCutoff(minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS, alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT) {
  if (!Number.isFinite(minEntropyBits) || !(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError("minEntropyBits must be a finite number in (0, 8].");
  }
  if (!Number.isFinite(alphaExponent) || !(alphaExponent > 0 && alphaExponent <= 64)) {
    throw new RangeError("alphaExponent must be a finite number in (0, 64].");
  }
  return 1 + Math.ceil(alphaExponent / minEntropyBits);
}
function computeAptCutoff(windowSize = SP800_90B_DEFAULT_WINDOW_SIZE, minEntropyBits = SP800_90B_DEFAULT_MIN_ENTROPY_BITS, alphaExponent = SP800_90B_DEFAULT_ALPHA_EXPONENT) {
  if (!Number.isInteger(windowSize) || windowSize < 64) {
    throw new RangeError("windowSize must be an integer >= 64.");
  }
  if (!Number.isFinite(minEntropyBits) || !(minEntropyBits > 0 && minEntropyBits <= 8)) {
    throw new RangeError("minEntropyBits must be a finite number in (0, 8].");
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
function runRepetitionCountTest(samples, options = {}) {
  const buf = Buffer.isBuffer(samples) ? samples : Buffer.from(samples);
  if (buf.length < 2) {
    throw new RangeError("RCT requires at least 2 sample bytes.");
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
    test: "NIST-SP-800-90B-RCT",
    formula: "C = 1 + ceil(-log2(alpha) / H)",
    passed: failedAtIndex === -1,
    cutoff,
    maxRunLength,
    maxRunSymbolHex: `0x${maxRunSymbol.toString(16).padStart(2, "0")}`,
    failedAtIndex,
    totalSamples: buf.length,
    minEntropyBits,
    alphaExponent,
    alphaNotation: `2^-${alphaExponent}`
  };
}
function runAdaptiveProportionTest(samples, options = {}) {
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
      targetByteHex: `0x${targetByte.toString(16).padStart(2, "0")}`,
      occurrences: count,
      cutoff,
      passed: windowPassed
    });
  }
  return {
    test: "NIST-SP-800-90B-APT",
    formula: "C = 1 + CRITBINOM(W, 2^(-H), 1 - alpha)",
    passed: failedWindowIndex === -1,
    cutoff,
    windowSize,
    windowsEvaluated,
    maxWindowCount,
    failedWindowIndex,
    failedTargetByteHex: failedTargetByte !== null ? `0x${failedTargetByte.toString(16).padStart(2, "0")}` : null,
    totalSamples: buf.length,
    minEntropyBits,
    alphaExponent,
    alphaNotation: `2^-${alphaExponent}`,
    windowSummaries
  };
}
function computeByteEntropyMetrics(samples) {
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
    chiSquare += diff * diff / expectedPerByte;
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
    nibbleDistribution16Bins: hexBins
  };
}
function runSp80090bEntropySuite(options = {}) {
  const start = performance.now();
  const rawSampleBytes = Number(options.sampleBytes ?? SP800_90B_DEFAULT_SAMPLE_BYTES);
  const windowSize = Number(options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE);
  const minEntropyBits = Number(options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS);
  const alphaExponent = Number(options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT);
  if (!Number.isInteger(rawSampleBytes) || rawSampleBytes < windowSize || rawSampleBytes > 16777216) {
    throw new RangeError(`sampleBytes must be an integer in [${windowSize}, 16777216].`);
  }
  const sampleBytes = rawSampleBytes;
  const testOpts = { minEntropyBits, alphaExponent, windowSize };
  const liveBuf = crypto2.randomBytes(sampleBytes);
  const liveRct = runRepetitionCountTest(liveBuf, testOpts);
  const liveApt = runAdaptiveProportionTest(liveBuf, testOpts);
  const liveMetrics = computeByteEntropyMetrics(liveBuf);
  const livePassed = liveRct.passed && liveApt.passed;
  const stuckZeroBuf = Buffer.alloc(sampleBytes, 0);
  const stuckRct = runRepetitionCountTest(stuckZeroBuf, testOpts);
  const stuckApt = runAdaptiveProportionTest(stuckZeroBuf, testOpts);
  const stuckMetrics = computeByteEntropyMetrics(stuckZeroBuf);
  const stuckDetectedCleanly = !stuckRct.passed && !stuckApt.passed;
  const biasedBuf = Buffer.alloc(sampleBytes);
  for (let i = 0; i < sampleBytes; i += 1) {
    biasedBuf[i] = i % 2 === 0 ? 165 : (i >> 1 & 255) === 165 ? 90 : i >> 1 & 255;
  }
  const biasedRct = runRepetitionCountTest(biasedBuf, testOpts);
  const biasedApt = runAdaptiveProportionTest(biasedBuf, testOpts);
  const biasedMetrics = computeByteEntropyMetrics(biasedBuf);
  const biasedDetectedCleanly = !biasedApt.passed;
  const passed = livePassed && stuckDetectedCleanly && biasedDetectedCleanly;
  return {
    standard: "NIST SP 800-90B \xA74.4 Continuous Health Tests",
    scopeCaveat: "Evaluates conditioned OS CSPRNG output (`node:crypto randomBytes`) plus synthetic faults; formal SP 800-90B ESV submission requires testing an unconditioned physical hardware noise source.",
    passed,
    config: {
      sampleBytes,
      minEntropyBits,
      alphaExponent,
      alphaNotation: `2^-${alphaExponent}`,
      windowSize,
      rctCutoff: liveRct.cutoff,
      aptCutoff: liveApt.cutoff
    },
    liveCsprng: {
      source: "node:crypto randomBytes (Conditioned OS CSPRNG \u2014 not raw physical noise source)",
      passed: livePassed,
      sampleSha256: sha256Hex(liveBuf),
      rct: liveRct,
      apt: liveApt,
      metrics: liveMetrics
    },
    stuckAtZeroFault: {
      faultMode: "STUCK_AT_ZERO_0X00",
      expectedOutcome: "FAIL_CAUGHT_CLEANLY",
      faultDetectedCleanly: stuckDetectedCleanly,
      rct: stuckRct,
      apt: stuckApt,
      metrics: stuckMetrics
    },
    lowEntropyBiasedFault: {
      faultMode: "LOW_ENTROPY_BIASED_ALTERNATING_0XA5",
      expectedOutcome: "FAIL_CAUGHT_BY_APT",
      faultDetectedCleanly: biasedDetectedCleanly,
      rctEvadedAsExpected: biasedRct.passed,
      rct: biasedRct,
      apt: biasedApt,
      metrics: biasedMetrics
    },
    elapsedMs: Number((performance.now() - start).toFixed(2))
  };
}
function runFullAcvpSuite(options = {}) {
  const start = performance.now();
  const runId = `ACVP-${crypto2.randomBytes(6).toString("hex").toUpperCase()}`;
  const executedAtIso = (/* @__PURE__ */ new Date()).toISOString();
  const algorithms = [
    runMlKem1024AcvpTest(),
    runMlDsa87AcvpTest(),
    runSlhDsaShake256sAcvpTest(),
    runSha512AcvpTest(),
    runSha3_512AcvpTest(),
    runHkdfSha512AcvpTest()
  ];
  const entropyHealth = runSp80090bEntropySuite({
    sampleBytes: options.sampleBytes ?? SP800_90B_DEFAULT_SAMPLE_BYTES,
    minEntropyBits: options.minEntropyBits ?? SP800_90B_DEFAULT_MIN_ENTROPY_BITS,
    alphaExponent: options.alphaExponent ?? SP800_90B_DEFAULT_ALPHA_EXPONENT,
    windowSize: options.windowSize ?? SP800_90B_DEFAULT_WINDOW_SIZE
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
      name: options.moduleName || "SYZYGY-PQC-CRYPTO-MODULE",
      version: options.moduleVersion || "2.0.0",
      standardsTarget: [
        "FIPS 140-3 / ISO/IEC 19790 (Pre-Assessment Self-Test)",
        "EUCC Common Criteria (EU) 2024/482 (Pre-Assessment)",
        "EU CRA (EU) 2024/2847 (Dec 11, 2027)",
        "NSA CNSA 2.0 Category 5 (FIPS 203/204) + Orthogonal FIPS 205"
      ]
    },
    runtime: {
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl || "unknown",
      platform: process.platform,
      arch: process.arch
    },
    summary: {
      overallPassed,
      algorithmsTotal: algorithms.length,
      algorithmsPassed: algorithmsPassedCount,
      entropyHealthPassed: entropyHealth.passed,
      stuckAtZeroFaultDetected: entropyHealth.stuckAtZeroFault.faultDetectedCleanly,
      lowEntropyBiasedFaultDetected: entropyHealth.lowEntropyBiasedFault.faultDetectedCleanly,
      totalElapsedMs: Number((performance.now() - start).toFixed(2))
    },
    algorithms,
    entropyHealth
  };
  const canonicalPayload = canonicalizeJson(evidencePayload);
  const digest = dualFamilyDigest(canonicalPayload, "SYZ-ACVP-EVIDENCE-V1");
  const signingInput = Buffer.from(digest.combinedHex, "hex");
  const attestKeyPair = options.attestationKeyPair && options.attestationKeyPair.publicKey && options.attestationKeyPair.secretKey ? options.attestationKeyPair : ml_dsa87.keygen();
  const signatureBytes = ml_dsa87.sign(signingInput, attestKeyPair.secretKey);
  const publicKeyHex = Buffer.from(attestKeyPair.publicKey).toString("hex");
  const signatureHex = Buffer.from(signatureBytes).toString("hex");
  const bundle = {
    evidencePayload,
    attestation: {
      scheme: "FIPS-204-ML-DSA-87+SHA-512||SHA3-512",
      signedAtIso: (/* @__PURE__ */ new Date()).toISOString(),
      dualDigest: digest,
      mlDsa87: {
        algorithm: "FIPS-204-ML-DSA-87",
        publicKeyBytes: attestKeyPair.publicKey.length,
        publicKeySha256: sha256Hex(attestKeyPair.publicKey),
        publicKeyHex,
        signatureBytes: signatureBytes.length,
        signatureSha256: sha256Hex(signatureBytes),
        signatureHex
      }
    }
  };
  const selfCheck = verifyAcvpEvidenceBundle(bundle, { expectedPublicKeyHex: publicKeyHex });
  if (!selfCheck.valid) {
    throw new Error("FIPS 204 ML-DSA-87 ACVP evidence bundle self-verification failed.");
  }
  return bundle;
}
function verifyAcvpEvidenceBundle(bundle, options = {}) {
  if (!bundle || typeof bundle !== "object" || !bundle.evidencePayload || !bundle.attestation) {
    return {
      valid: false,
      dualDigestValid: false,
      mlDsa87Valid: false,
      publicKeyPinned: false,
      algorithmsPassed: false,
      entropyPassed: false,
      error: "Malformed ACVP evidence bundle structure."
    };
  }
  const expectedPkHex = typeof options?.expectedPublicKeyHex === "string" ? options.expectedPublicKeyHex.trim() : "";
  const allowSelfSigned = options?.allowSelfSigned === true;
  const embeddedPkHex = String(bundle.attestation.mlDsa87?.publicKeyHex || "").trim();
  if (!expectedPkHex && !allowSelfSigned) {
    return {
      valid: false,
      dualDigestValid: false,
      mlDsa87Valid: false,
      publicKeyPinned: false,
      algorithmsPassed: false,
      entropyPassed: false,
      runId: bundle.evidencePayload.runId,
      error: "FAIL-CLOSED: expectedPublicKeyHex pin is required to verify evidence bundles (blocks self-signed attacker forgery). Pass { expectedPublicKeyHex } or explicit { allowSelfSigned: true }."
    };
  }
  const publicKeyPinned = expectedPkHex ? timingSafeHexEqual2(embeddedPkHex.toLowerCase(), expectedPkHex.toLowerCase()) : false;
  const canonicalPayload = canonicalizeJson(bundle.evidencePayload);
  const expectedDomain = bundle.attestation.dualDigest?.domain || "SYZ-ACVP-EVIDENCE-V1";
  const recomputedDigest = dualFamilyDigest(canonicalPayload, expectedDomain);
  const dualDigestValid = timingSafeHexEqual2(recomputedDigest.sha512Hex, bundle.attestation.dualDigest?.sha512Hex) && timingSafeHexEqual2(recomputedDigest.sha3_512Hex, bundle.attestation.dualDigest?.sha3_512Hex) && timingSafeHexEqual2(recomputedDigest.combinedHex, bundle.attestation.dualDigest?.combinedHex);
  let mlDsa87Valid = false;
  try {
    const pkBytes = hexToU8(expectedPkHex || embeddedPkHex);
    const sigBytes = hexToU8(bundle.attestation.mlDsa87.signatureHex);
    const signingInput = Buffer.from(recomputedDigest.combinedHex, "hex");
    mlDsa87Valid = pkBytes.length === ML_DSA_87_PK_BYTES && sigBytes.length === ML_DSA_87_SIG_BYTES && ml_dsa87.verify(sigBytes, signingInput, pkBytes);
  } catch {
    mlDsa87Valid = false;
  }
  const algorithms = Array.isArray(bundle.evidencePayload.algorithms) ? bundle.evidencePayload.algorithms : [];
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
    error: !keyTrustSatisfied ? "Embedded attestation publicKeyHex does not match pinned expectedPublicKeyHex." : null
  };
}
function formatSarif(bundle, targetFile = "acvp-report.json") {
  const algorithms = Array.isArray(bundle?.evidencePayload?.algorithms) ? bundle.evidencePayload.algorithms : [];
  const rules = [
    ...algorithms.map((alg) => ({
      id: alg.id,
      name: alg.id.replace(/[^A-Za-z0-9_]/g, "_"),
      shortDescription: { text: `${alg.standard} ${alg.algorithm} ACVP KAT/PCT` },
      defaultConfiguration: { level: "error" },
      properties: { tags: ["pqc", "acvp-pre-assessment", alg.standard.toLowerCase()] }
    })),
    {
      id: "NIST-SP-800-90B-ENTROPY",
      name: "NIST_SP_800_90B_ENTROPY",
      shortDescription: { text: "NIST SP 800-90B RCT & APT Continuous Entropy Health" },
      defaultConfiguration: { level: "error" },
      properties: { tags: ["entropy", "sp-800-90b"] }
    }
  ];
  const results = [];
  const normalizedUri = String(targetFile || "acvp-report.json").replace(/^\/+/, "");
  for (const alg of algorithms) {
    if (!alg.passed) {
      results.push({
        ruleId: alg.id,
        level: "error",
        message: { text: `${alg.standard} ${alg.algorithm} failed ACVP KAT/PCT verification.` },
        locations: [{ physicalLocation: { artifactLocation: { uri: normalizedUri }, region: { startLine: 1 } } }]
      });
    }
  }
  if (!bundle?.evidencePayload?.entropyHealth?.passed) {
    results.push({
      ruleId: "NIST-SP-800-90B-ENTROPY",
      level: "error",
      message: { text: "NIST SP 800-90B RCT/APT entropy health test suite failed." },
      locations: [{ physicalLocation: { artifactLocation: { uri: normalizedUri }, region: { startLine: 1 } } }]
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: REPO_URL,
            rules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: bundle?.evidencePayload?.executedAtIso || (/* @__PURE__ */ new Date()).toISOString()
          }
        ],
        results,
        properties: {
          nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
          runId: bundle?.evidencePayload?.runId || null,
          overallPassed: Boolean(bundle?.evidencePayload?.summary?.overallPassed)
        }
      }
    ]
  };
}
function formatCycloneDxCbom(bundle) {
  const algList = Array.isArray(bundle?.evidencePayload?.algorithms) ? bundle.evidencePayload.algorithms : [];
  const metaMap = {
    "FIPS-203-ML-KEM-1024": {
      name: "ML-KEM-1024",
      primitive: "kem",
      param: "1024",
      oid: "2.16.840.1.101.3.4.4.3",
      fns: ["keygen", "encapsulate", "decapsulate"],
      qLevel: 5
    },
    "FIPS-204-ML-DSA-87": {
      name: "ML-DSA-87",
      primitive: "signature",
      param: "87",
      oid: "2.16.840.1.101.3.4.3.19",
      fns: ["keygen", "sign", "verify"],
      qLevel: 5
    },
    "FIPS-205-SLH-DSA-SHAKE-256S": {
      name: "SLH-DSA-SHAKE-256s",
      primitive: "signature",
      param: "SHAKE-256s",
      oid: "2.16.840.1.101.3.4.3.30",
      fns: ["keygen", "sign", "verify"],
      qLevel: 5
    },
    "FIPS-180-4-SHA-512": {
      name: "SHA-512",
      primitive: "hash",
      param: "512",
      oid: "2.16.840.1.101.3.4.2.3",
      fns: ["digest"],
      qLevel: 3
    },
    "FIPS-202-SHA3-512": {
      name: "SHA3-512",
      primitive: "hash",
      param: "512",
      oid: "2.16.840.1.101.3.4.2.10",
      fns: ["digest"],
      qLevel: 3
    },
    "RFC-5869-HKDF-SHA-512": {
      name: "HKDF-SHA-512",
      primitive: "kdf",
      param: "SHA-512",
      oid: "1.2.840.113549.2.11",
      fns: ["keygen"],
      qLevel: 3
    }
  };
  const components = algList.filter((a) => metaMap[a.id]).map((a) => {
    const m = metaMap[a.id];
    return {
      type: "cryptographic-asset",
      "bom-ref": `crypto:${a.id.toLowerCase()}`,
      name: m.name,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: m.primitive,
          parameterSetIdentifier: m.param,
          executionEnvironment: "software-plain-ram",
          implementationPlatform: "generic",
          cryptoFunctions: m.fns,
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: m.qLevel
        },
        oid: m.oid
      },
      properties: [
        { name: "syzygy:acvpPreAssessmentPassed", value: String(Boolean(a.passed)) },
        { name: "syzygy:katPassed", value: String(Boolean(a.katPassed)) },
        { name: "syzygy:standard", value: a.standard }
      ]
    };
  });
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto2.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: bundle?.evidencePayload?.executedAtIso || (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [{ type: "application", name: PACKAGE_NAME, version: PACKAGE_VERSION }]
      },
      component: {
        type: "library",
        name: bundle?.evidencePayload?.moduleUnderTest?.name || "SYZYGY-PQC-CRYPTO-MODULE",
        version: bundle?.evidencePayload?.moduleUnderTest?.version || "2.0.0",
        properties: [
          { name: "syzygy:nonCertificationDisclaimer", value: NON_CERTIFICATION_DISCLAIMER },
          { name: "syzygy:acvpVectorCommit", value: OFFICIAL_NIST_ACVP_VECTORS.commitSha }
        ]
      }
    },
    components
  };
}

// packages/syzygy-fips-acvp-harness/bin/fips-acvp-harness.mjs
var __syzUsageErr = false;
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes("--json") || __syzArgv.includes("--sarif") || __syzArgv.some((a) => a.startsWith("--format=json") || a.startsWith("--format=sarif"));
  const __syzQuiet = __syzArgv.includes("--quiet") || process.env.SYZYGY_QUIET === "1";
  const __syzLic = resolveSyzygyLicense(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = verifySyzygyLicenseOffline(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = formatCiAttestationBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}
`);
  }
  process.on("exit", (code) => {
    try {
      if (__syzUsageErr) return;
      emitProUpgradeCta({ pkgSlug: "fips-acvp-harness", starterSkuId: "syz-pqc-radar-mtc-starter-mo", cliffSlug: "cnsa2-cra-nis2-jan1", quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === "number" ? code : 0, priceLabel: "\u20AC349/mo" });
    } catch {
    }
  });
} catch {
}
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(["json", "quiet", "help", "version", "allow-self-signed"]);
var VALUE_FLAGS = /* @__PURE__ */ new Set([
  "out",
  "sarif-out",
  "cbom-out",
  "sample-bytes",
  "min-entropy",
  "module-name",
  "module-version",
  "pubkey-hex",
  "license",
  "crl"
]);
function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "-h" || token === "--help") {
      flags.help = true;
    } else if (token === "-v" || token === "-V" || token === "--version") {
      flags.version = true;
    } else if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      const key = eqIdx !== -1 ? token.slice(2, eqIdx) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eqIdx !== -1) {
          const val = token.slice(eqIdx + 1).toLowerCase();
          flags[key] = val === "true" || val === "1";
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eqIdx !== -1) {
          flags[key] = token.slice(eqIdx + 1);
        } else {
          const next = argv[i + 1];
          if (next === void 0 || next.startsWith("-")) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith("-") && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positional.push(token);
    }
  }
  return { command: positional[0] || "selftest", rest: positional.slice(1), flags, error: null };
}
function printHelp() {
  console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION} \u2014 Independent FIPS 140-3 Pre-Assessment ACVP & SP 800-90B CLI`);
  console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
  console.log("");
  console.log("Usage:");
  console.log("  fips-acvp-harness selftest [--json] [--quiet] [--sample-bytes=4096] [--min-entropy=6]");
  console.log("  fips-acvp-harness run [--out=acvp-report.json] [--sarif-out=acvp.sarif] [--cbom-out=acvp.cdx.json] [--module-name=NAME] [--module-version=VER]");
  console.log("  fips-acvp-harness verify <bundle.json> --pubkey-hex=<hex> [--json] [--quiet]");
  console.log("  fips-acvp-harness entropy-check [--json] [--quiet] [--sample-bytes=4096] [--min-entropy=6]");
  console.log("");
  console.log("Options:");
  console.log("  --out=PATH            Write full ML-DSA-87 signed ACVP JSON Evidence Bundle to file");
  console.log("  --sarif-out=PATH      Write OASIS SARIF 2.1.0 report to file");
  console.log("  --cbom-out=PATH       Write CycloneDX 1.6 CBOM to file");
  console.log("  --pubkey-hex=HEX      Mandatory pinned ML-DSA-87 public key (5,184 hex chars) for `verify`");
  console.log("  --sample-bytes=N      CSPRNG byte buffer size in [512, 16777216] (default: 4096)");
  console.log("  --min-entropy=H       Assessed min-entropy bits/byte in (0, 8] (default: 6)");
  console.log("  --license=PATH        Optional offline .syzygy-lic.json license file");
  console.log("  --crl=PATH            Optional offline signed CRL file");
  console.log("  --json                Emit machine-readable JSON output to stdout");
  console.log("  --quiet               Suppress non-essential banner/CTA stderr output");
  console.log("  --help, -h            Show this help message");
  console.log("  --version, -v         Show package version");
}
function validateNumericParams(flags) {
  let sampleBytes = 4096;
  if (flags["sample-bytes"] !== void 0) {
    const n = Number(flags["sample-bytes"]);
    if (!Number.isInteger(n) || n < 512 || n > 16777216) {
      return { error: `Invalid --sample-bytes="${flags["sample-bytes"]}". Expected integer in [512, 16777216].` };
    }
    sampleBytes = n;
  }
  let minEntropyBits = 6;
  if (flags["min-entropy"] !== void 0) {
    const h = Number(flags["min-entropy"]);
    if (!Number.isFinite(h) || !(h > 0 && h <= 8)) {
      return { error: `Invalid --min-entropy="${flags["min-entropy"]}". Expected finite number in (0, 8].` };
    }
    minEntropyBits = h;
  }
  return { sampleBytes, minEntropyBits, error: null };
}
function writeJsonFile(filePath, obj) {
  const resolved = path.resolve(process.cwd(), filePath.trim());
  fs2.mkdirSync(path.dirname(resolved), { recursive: true });
  fs2.writeFileSync(resolved, `${JSON.stringify(obj, null, 2)}
`, "utf8");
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
  if (flags.help || command === "help") {
    printHelp();
    process.exit(0);
  }
  if (flags.version || command === "version") {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    process.exit(0);
  }
  const jsonOutput = Boolean(flags.json);
  if (command === "verify") {
    const bundlePath = rest[0];
    if (!bundlePath) {
      __syzUsageErr = true;
      console.error("Error: `verify` requires a <bundle.json> path argument.");
      printHelp();
      process.exit(2);
    }
    const pubkeyHex = typeof flags["pubkey-hex"] === "string" ? flags["pubkey-hex"].trim() : "";
    const allowSelfSigned = Boolean(flags["allow-self-signed"]);
    if (!pubkeyHex && !allowSelfSigned) {
      __syzUsageErr = true;
      console.error(
        "Error: `verify` is fail-closed and requires --pubkey-hex=<5184-hex-chars> (or explicit --allow-self-signed for local testing)."
      );
      process.exit(2);
    }
    let bundleObj;
    try {
      bundleObj = JSON.parse(fs2.readFileSync(path.resolve(process.cwd(), bundlePath), "utf8"));
    } catch (err) {
      console.error(`Error reading/parsing bundle "${bundlePath}": ${err.message}`);
      process.exit(1);
    }
    const res = verifyAcvpEvidenceBundle(bundleObj, {
      expectedPublicKeyHex: pubkeyHex || void 0,
      allowSelfSigned
    });
    if (jsonOutput) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: Offline Bundle Verification ===`);
      console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
      console.log(
        `Result: ${res.valid ? "VALID (PINNED ML-DSA-87 + DUAL-HASH VERIFIED)" : "INVALID"} | runId=${res.runId || "N/A"} | pinned=${res.publicKeyPinned} | sigValid=${res.mlDsa87Valid} | digestValid=${res.dualDigestValid}`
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
  if (command === "entropy-check") {
    const report = runSp80090bEntropySuite({ sampleBytes, minEntropyBits });
    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: NIST SP 800-90B Entropy Health ===`);
      console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
      console.log(
        `Config: sampleBytes=${report.config.sampleBytes}, H=${report.config.minEntropyBits} bits/byte, alpha=${report.config.alphaNotation}, RCT cutoff C=${report.config.rctCutoff}, APT(W=${report.config.windowSize}) cutoff C=${report.config.aptCutoff}`
      );
      console.log(
        `  [${report.liveCsprng.passed ? "PASS" : "FAIL"}] Live OS CSPRNG (randomBytes \u2014 conditioned): RCT maxRun=${report.liveCsprng.rct.maxRunLength}/${report.config.rctCutoff}, APT maxCount=${report.liveCsprng.apt.maxWindowCount}/${report.config.aptCutoff}, Shannon=${report.liveCsprng.metrics.shannonEntropyBitsPerByte} b/B`
      );
      console.log(
        `  [${report.stuckAtZeroFault.faultDetectedCleanly ? "PASS" : "FAIL"}] Synthetic Stuck-at-Zero Fault: RCT failed@${report.stuckAtZeroFault.rct.failedAtIndex}, APT maxCount=${report.stuckAtZeroFault.apt.maxWindowCount} (fault caught cleanly)`
      );
      console.log(
        `  [${report.lowEntropyBiasedFault.faultDetectedCleanly ? "PASS" : "FAIL"}] Synthetic Low-Entropy Biased Fault: RCT=${report.lowEntropyBiasedFault.rct.passed ? "EVADED" : "FAILED"}, APT failed@win${report.lowEntropyBiasedFault.apt.failedWindowIndex} count=${report.lowEntropyBiasedFault.apt.maxWindowCount} (caught by APT)`
      );
      console.log(`Overall SP 800-90B Status: ${report.passed ? "PASS" : "FAIL"} (${report.elapsedMs} ms)`);
    }
    process.exit(report.passed ? 0 : 1);
  }
  if (command === "selftest" || command === "run") {
    const bundle = runFullAcvpSuite({
      sampleBytes,
      minEntropyBits,
      moduleName: typeof flags["module-name"] === "string" ? flags["module-name"] : void 0,
      moduleVersion: typeof flags["module-version"] === "string" ? flags["module-version"] : void 0
    });
    const verification = verifyAcvpEvidenceBundle(bundle, {
      expectedPublicKeyHex: bundle.attestation.mlDsa87.publicKeyHex
    });
    if (typeof flags["sarif-out"] === "string" && flags["sarif-out"].trim().length > 0) {
      writeJsonFile(flags["sarif-out"], formatSarif(bundle, flags.out || "acvp-report.json"));
    }
    if (typeof flags["cbom-out"] === "string" && flags["cbom-out"].trim().length > 0) {
      writeJsonFile(flags["cbom-out"], formatCycloneDxCbom(bundle));
    }
    if (command === "run" && typeof flags.out === "string" && flags.out.trim().length > 0) {
      const outPath = writeJsonFile(flags.out, bundle);
      if (jsonOutput) {
        console.log(JSON.stringify({ ok: verification.valid, outPath, verification }, null, 2));
      } else {
        console.log(`[OK] Wrote ML-DSA-87 signed ACVP Evidence Bundle (${bundle.evidencePayload.runId}) -> ${outPath}`);
        console.log(`     Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
        console.log(
          `     Algorithms: ${bundle.evidencePayload.summary.algorithmsPassed}/${bundle.evidencePayload.summary.algorithmsTotal} PASS | SP 800-90B: ${bundle.evidencePayload.entropyHealth.passed ? "PASS" : "FAIL"} | ML-DSA-87 Sig: ${bundle.attestation.mlDsa87.signatureBytes} B (verified=${verification.valid})`
        );
      }
      process.exit(verification.valid ? 0 : 1);
    }
    if (command === "run" || jsonOutput) {
      console.log(JSON.stringify(bundle, null, 2));
      process.exit(verification.valid ? 0 : 1);
    }
    console.log(`=== ${PACKAGE_NAME}@${PACKAGE_VERSION} :: Independent FIPS Pre-Assessment ACVP & SP 800-90B Selftest ===`);
    console.log(`Notice: ${NON_CERTIFICATION_DISCLAIMER}`);
    console.log(`Run ID: ${bundle.evidencePayload.runId} | Node ${bundle.evidencePayload.runtime.nodeVersion}`);
    for (const alg of bundle.evidencePayload.algorithms) {
      console.log(
        `  [${alg.passed ? "PASS" : "FAIL"}] ${alg.standard} ${alg.algorithm} (${alg.testTypes.join(", ")}) \u2014 ${alg.elapsedMs} ms`
      );
    }
    const eh = bundle.evidencePayload.entropyHealth;
    console.log(
      `  [${eh.passed ? "PASS" : "FAIL"}] NIST SP 800-90B RCT/APT (live OS CSPRNG PASS + stuck-zero & biased faults caught) \u2014 ${eh.elapsedMs} ms`
    );
    console.log(
      `  [${verification.valid ? "PASS" : "FAIL"}] FIPS 204 ML-DSA-87 Bundle Attestation (${bundle.attestation.mlDsa87.signatureBytes} B sig, pinned key verified)`
    );
    console.log(
      `Result: ${verification.valid ? "ALL CHECKS PASSED" : "FAILED"} (${bundle.evidencePayload.summary.totalElapsedMs} ms)`
    );
    process.exit(verification.valid ? 0 : 1);
  }
  __syzUsageErr = true;
  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(2);
}
main();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Official Pinned NIST ACVP-Server Test Vectors for FIPS 203 (ML-KEM-1024),
 * FIPS 204 (ML-DSA-87 Pure & HashML-DSA SHA-512), and FIPS 205 (SLH-DSA-SHAKE-256s).
 *
 * Source: https://github.com/usnistgov/ACVP-Server (commit 3adf0837732eab0f801b387692b2db2166687208)
 * Files: gen-val/json-files/{ML-KEM-keyGen-FIPS203,ML-KEM-encapDecap-FIPS203,
 *        ML-DSA-keyGen-FIPS204,ML-DSA-sigGen-FIPS204,SLH-DSA-keyGen-FIPS205,
 *        SLH-DSA-sigGen-FIPS205}/internalProjection.json
 */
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
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
