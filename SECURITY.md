# Security Policy

## Core Security Invariants

1. **Zero-secret persistence:** Audit logs (`events.jsonl`) record only `timestamp`, `harness`, `event`, `decision`, `ruleId`, `reason`, and `inputLength`. Raw command strings, file contents, and matched secret substrings are never logged.
2. **Fail-closed resolved-argv analysis:** Unresolvable variable expansions in credential-store subcommands (e.g. `security "$SUB"`) are denied, not allowed.
3. **Credential-store ordering invariant:** Credential-store and env-dump checks always execute *before* the metadata-only (`stat`/`ls`/`chmod`) exemption.
4. **Monotonic repo overlays:** Repository-local `.agents/safety-policy.json` / `.safety.json` files can tighten rules or add repo-anchored value-free paths, but cannot disable built-in `credentialStores`, `blockEnvDumps`, `hardDenyPatterns`, or `redaction`.

## Reporting a Vulnerability

Please report security issues privately to the maintainers rather than opening a public issue. Include reproduction steps, affected harness/adapter, and expected vs actual decision.
