# @pandadevops/safety

Zero-dependency, cross-harness agent safety engine for **OpenCode**, **Antigravity (`agy`)**, **Claude Code**, and **Codex**.

## Why `@pandadevops/safety`?

Regex-only safety hooks fail in two opposite directions: they get bypassed by trivial shell quoting (`secur"ity" dump\-keychain`, `env -i /usr/bin/security ...`, `tok=$(...)`) and they false-positive on prose (`git commit -m "do not run ..."` or `--target-branch main`).

`@pandadevops/safety` provides a single, deterministic TypeScript core (running natively on Node 22.18+ / 24+ with **zero third-party runtime dependencies**) across every coding harness:

- **Resolved-argv credential-store guard:** Splits pipelines, collapses quotes/escapes, explores wrapper option readings (`env`, `sudo`, `xargs`), recurses into `bash -c`, `find -exec`, and `$(...)` substitutions, and enforces a positive fail-closed allowlist for `security`, `rbw`, `op`, `bw`, `pass`, `gopass`, and `git credential fill`.
- **Hard-denied secret material:** Blocks `.env` (except `.env.example`), `.pem`/`.key`/`.p12`/`.pfx`, `.sops.yaml`, `*.keychain*`, and `.netrc` regardless of repo allowlists.
- **Git common-dir repo anchoring:** Allows value-free manifest/doc paths inside your main checkout, linked `git worktree`s, and managed submodules while blocking `/tmp` decoys and foreign nested clones.
- **Destination-refspec protected-branch guard:** Inspects `git push` target refspecs (`HEAD:main`, `refs/heads/main`) instead of greedy line regexes.
- **Value-free audit logging & output redaction:** Scrubs `AKIA`, `ghp_`, `glpat-`, `glrt-`, `xoxb-`, `sk-ant-`, `Bearer`, and keychain dump shapes; audit logs record only rule IDs, decisions, and input lengths — never raw commands or secret values.

## Quick Start

```bash
# 1. Inspect runtime and effective policy
node ./bin/pandaops-safety.mjs doctor

# 2. Check a shell command or file path
node ./bin/pandaops-safety.mjs check --shell "git push origin feat/demo"
node ./bin/pandaops-safety.mjs check --edit "docker-compose.yml"

# 3. Preview cross-harness integration (non-destructive)
node ./bin/pandaops-safety.mjs integrate --target all --dry-run

# 4. Run full test suite
npm test
```

## Documentation

- [User Manual](docs/USER_MANUAL.md) — Installation, harness wiring, and policy overlays
- [Policy Schema Reference](docs/POLICY_SCHEMA.md) — Declarative rules and monotonic merge semantics
- [Security Policy](SECURITY.md) — Value-free invariants and vulnerability reporting
- [Contributing](CONTRIBUTING.md) — Conformance vectors and PR checklist

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
