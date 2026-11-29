# Security Policy

## Security Architecture

RevertX is a **Deterministic Execution Safety, Policy Enforcement, and Recovery Layer**:
- **Isolated Ledger:** The proxied AI agent never receives write/delete access to `revertx_ledger` or `policies/policy.yaml`.
- **Fail-Closed Defaults:** Unclassified write tools, malformed policies, snapshot failures, expired approvals, and mismatched `action_hash` payloads block execution.
- **Cryptographic Approval Binding:** Approvals bind `sha256(canonical_json(tool_name, args, target_resource))` with single-use atomic database transitions and hard `expires_at` enforcement.
- **OCC Lost-Update Prevention:** Compensating rollbacks verify live `version` / `ETag` / SHA-256 hashes before restoring state and halt as `ROLLBACK_CONFLICT` on external edits.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via GitHub Security Advisories or directly to the RevertX maintainers with reproduction steps and impact assessment. Never include real API keys, Telegram bot tokens, or production credentials in reports or logs.
