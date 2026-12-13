/**
 * juristech-sentinel-mcp
 * ─────────────────────────────────────────────────────────────────────────────
 * Zero-dependency SDK + Offline Ed25519 JWKS Mandate Verifier + HTTP MCP Client
 */

import crypto from 'node:crypto';

const DEFAULT_BASE_URL = 'https://www.juristech.solutions';

let cachedJwks = null;
let cachedJwksFetchedAt = 0;

/**
 * Fetches & caches JurisTech Sentinel's public Ed25519 JWKS for offline JWT verification.
 */
export async function fetchSentinelJwks(baseUrl = DEFAULT_BASE_URL, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedJwks && now - cachedJwksFetchedAt < 300_000) {
    return cachedJwks;
  }
  const res = await fetch(`${baseUrl.replace(/\/$/, '')}/.well-known/jwks.json`, {
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) throw new Error(`JWKS fetch failed (${res.status})`);
  cachedJwks = await res.json();
  cachedJwksFetchedAt = now;
  return cachedJwks;
}

/**
 * Verifies a 300s Ed25519 Attestation JWT strictly using published JWKS (zero DB round-trips).
 */
export async function verifySentinelJwtOffline(token, {
  baseUrl = DEFAULT_BASE_URL,
  expectedInputHash,
  requiredMaxValue,
} = {}) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_JWT' };
  const parts = token.trim().split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };

  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (header.alg !== 'EdDSA') return { valid: false, reason: 'INVALID_ALG' };

  const jwks = await fetchSentinelJwks(baseUrl);
  const matchedKey = (jwks?.keys || []).find((k) => !header.kid || k.kid === header.kid);
  if (!matchedKey) return { valid: false, reason: 'SIGNING_KEY_NOT_FOUND' };

  const pubKey = crypto.createPublicKey({ key: matchedKey, format: 'jwk' });
  const signingInput = `${parts[0]}.${parts[1]}`;
  const sigBytes = Buffer.from(parts[2], 'base64url');
  const verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, sigBytes);
  if (!verified) return { valid: false, reason: 'INVALID_SIGNATURE' };

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || nowSec >= Number(payload.exp)) {
    return { valid: false, reason: 'TOKEN_EXPIRED', exp: payload.exp };
  }
  if (payload.decision !== 'APPROVE') {
    return { valid: false, reason: 'NON_APPROVE_DECISION' };
  }
  if (expectedInputHash && payload.input_hash !== expectedInputHash) {
    return { valid: false, reason: 'INPUT_HASH_MISMATCH' };
  }
  if (requiredMaxValue !== undefined && Number(requiredMaxValue) > Number(payload.max_value || 0)) {
    return { valid: false, reason: 'DEAL_VALUE_EXCEEDS_ATTESTED_CEILING' };
  }

  return { valid: true, header, payload };
}

/**
 * Evaluates a clause or autonomous agent action and enforces APPROVE + Ed25519 JWT lock.
 */
export async function evaluateAndVerifySentinel({
  apiKey,
  clauseText,
  dealValue = 0,
  jurisdiction = 'US-DE',
  baseUrl = DEFAULT_BASE_URL,
  verifySignature = true,
}) {
  const res = await fetch(`${baseUrl.replace(/\/$/, '')}/api/sentinel/v1/evaluate`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      clause_text: clauseText,
      deal_value: dealValue,
      jurisdiction,
    }),
    signal: AbortSignal.timeout(8000),
  });

  const data = await res.json();
  if (!verifySignature || data.decision !== 'APPROVE' || !data.attestation_jwt) {
    return { ...data, signatureVerified: false };
  }

  const inputHash = crypto.createHash('sha256').update(String(clauseText).trim(), 'utf8').digest('hex');
  const check = await verifySentinelJwtOffline(data.attestation_jwt, {
    baseUrl,
    expectedInputHash: inputHash,
    requiredMaxValue: dealValue,
  });

  return { ...data, signatureVerified: check.valid, verificationReason: check.reason || 'OK' };
}

/**
 * Helper wrapper that blocks payment/signature execution unless Sentinel attests APPROVE.
 */
export async function withSentinelGuard({
  apiKey,
  clauseText,
  dealValue = 0,
  jurisdiction = 'US-DE',
  executeFn,
}) {
  const verdict = await evaluateAndVerifySentinel({ apiKey, clauseText, dealValue, jurisdiction });
  if (verdict.decision !== 'APPROVE' || !verdict.signatureVerified) {
    const err = new Error(`SENTINEL_EXECUTION_DENIED (${verdict.decision}): ${verdict.rationale || 'Policy gate triggered'}`);
    err.sentinelVerdict = verdict;
    throw err;
  }
  return executeFn({ attestationJwt: verdict.attestation_jwt, verdict });
    }
