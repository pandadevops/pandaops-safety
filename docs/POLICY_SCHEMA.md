# Policy Schema Reference

Policies validate against [schemas/safety-policy.schema.json](../schemas/safety-policy.schema.json) (`schemaVersion: 1`).

## Overlay Merge Semantics (Fail-Closed Monotonicity)

| Layer | Can add deny/ask rules & `repoAllowlist`? | Can set `refusalHint` / `canonicalWaiter`? | Can toggle `allowMainPushEnvOverride` / `forcePushMode`? |
|---|---|---|---|
| **User (`~/.config/pandaops-safety/policy.json`)** | Yes | Yes | Yes |
| **Repo (`.agents/safety-policy.json` / `.safety.json`)** | Yes | Yes | **No** (user-only) |

`paths.repoAllowlist` only exempts repo-anchored paths from `paths.secretNamePatterns` (such as `*credentials*`); it **never** overrides `paths.hardDenyPatterns` (`.env`, `.pem`, `.sops.yaml`, `*.keychain*`, `.netrc`).
