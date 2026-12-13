/**
 * TypeScript definitions for juristech-sentinel-mcp
 */

export type SentinelJurisdiction = 'EU-AI-ACT' | 'US-DE' | 'UK-ENG' | 'UAE-DIFC';
export type SentinelDecision = 'APPROVE' | 'BLOCK' | 'MODIFY' | 'ESCALATE';

export interface SentinelJwksDocument {
  keys: Array<{
    kty: 'OKP';
    crv: 'Ed25519';
    x: string;
    alg: 'EdDSA';
    use: 'sig';
    kid: string;
  }>;
}

export interface SentinelEvalResponse {
  decision: SentinelDecision;
  risk_score: number;
  risk_threshold?: number;
  jurisdiction?: string;
  input_hash?: string;
  triggered_rules?: Array<{ id: string; title: string; weight: number; matchedPattern?: string }>;
  rationale?: string;
  actuarial_risk_vector?: Record<string, number>;
  suggested_redline?: string | null;
  redline_summary?: string | null;
  redline_model_invoked?: boolean;
  triage_model?: string | null;
  layer?: string;
  fail_closed?: boolean;
  attestation_jwt?: string | null;
  attestation_expires_in_seconds?: number;
  jwks_url?: string;
  latency_ms?: number;
  decision_log_id?: string | null;
  signatureVerified?: boolean;
  verificationReason?: string;
}

export function fetchSentinelJwks(baseUrl?: string, forceRefresh?: boolean): Promise<SentinelJwksDocument>;

export function verifySentinelJwtOffline(
  token: string,
  options?: {
    baseUrl?: string;
    expectedInputHash?: string;
    requiredMaxValue?: number;
  }
): Promise<{
  valid: boolean;
  reason?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
}>;

export function evaluateAndVerifySentinel(params: {
  apiKey: string;
  clauseText: string;
  dealValue?: number;
  jurisdiction?: SentinelJurisdiction;
  baseUrl?: string;
  verifySignature?: boolean;
}): Promise<SentinelEvalResponse>;

export function withSentinelGuard<T>(params: {
  apiKey: string;
  clauseText: string;
  dealValue?: number;
  jurisdiction?: SentinelJurisdiction;
  executeFn: (ctx: { attestationJwt: string; verdict: SentinelEvalResponse }) => Promise<T>;
}): Promise<T>;
