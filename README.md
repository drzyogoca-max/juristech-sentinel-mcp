# `juristech-sentinel-mcp`

Mandatory B2B2A Legal Guardrail SDK, Offline `Ed25519` Attestation Verifier, and **Model Context Protocol (MCP)** integration for autonomous AI agents.

## Installation

```bash
npm install github:drzyogoca-max/juristech-sentinel-mcp
```

## 5-Minute Integration Examples

### 1. Claude Desktop / MCP HTTP Config
```json
{
  "mcpServers": {
    "juristech-sentinel": {
      "type": "http",
      "url": "https://www.juristech.solutions/api/sentinel/mcp-rpc",
      "headers": {
        "Authorization": "Bearer jts_live_YOUR_AGENT_KEY"
      }
    }
  }
}
```
Exposed MCP tools:
- `sentinel_evaluate_action`: Evaluates `clause_text` + `deal_value` against Playbooks & Delegation Ledger and emits a 300s `Ed25519` JWT on `APPROVE`.
- `sentinel_verify_mandate`: Cryptographically verifies an attestation JWT, `input_hash`, and spend cap.

### 2. Guarding Stripe / DocuSign Execution (Node / TypeScript)
```ts
import { withSentinelGuard } from 'juristech-sentinel-mcp';

await withSentinelGuard({
  apiKey: process.env.SENTINEL_API_KEY!,
  clauseText: contractDraft,
  dealValue: 18500,
  jurisdiction: 'US-DE',
  executeFn: async ({ attestationJwt }) => {
    return releasePaymentOrEnvelope(attestationJwt);
  },
});
```

### 3. LangChain Tool Wrapper (Python)
```python
import os, requests
from langchain.tools import tool

@tool
def sentinel_evaluate_action(clause_text: str, deal_value: float = 0.0, jurisdiction: str = "EU-AI-ACT") -> dict:
    """Enforce JurisTech Sentinel legal & spend guardrails before autonomous signing."""
    r = requests.post(
        "https://www.juristech.solutions/api/sentinel/v1/evaluate",
        headers={"Authorization": f"Bearer {os.environ['SENTINEL_API_KEY']}"},
        json={"clause_text": clause_text, "deal_value": deal_value, "jurisdiction": jurisdiction},
        timeout=4.0,
    )
    return r.json()
```
