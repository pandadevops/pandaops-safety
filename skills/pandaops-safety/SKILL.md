---
name: pandaops-safety
description: >-
  Use when configuring, diagnosing, or responding to blocks from the
  pandaops-safety cross-harness guardrail engine (OpenCode, Antigravity,
  Claude Code, Codex). Never bypass safety rules or read raw secret material.
---

# pandaops-safety — Agent Guardrail Workflow

`pandaops-safety` enforces deterministic, fail-closed safety boundaries across coding agent harnesses:
- **Resolved-argv credential-store guard:** Blocks `security dump-keychain`, `security find-*-password -w/-g`, `rbw get`, `op read`, `bw get`, `pass show`, `gopass show`, and `git credential fill` even through quoting, `env -i`, `sudo`, `bash -c`, `find -exec`, or `$(...)` substitutions.
- **Hard-denied secret material:** Blocks `.env` (except `.env.example`), `.pem`/`.key`/`.p12`/`.pfx`, `.sops.yaml`, `*.keychain*`, and `.netrc` regardless of repo allowlists.
- **Repo-anchored value-free allowlist:** Uses git common-dir anchoring so allowlisted manifests/docs work in linked worktrees and submodules while `/tmp` decoys stay blocked.
- **Protected-branch & force-push guard:** Evaluates `git push` destination refspecs (`HEAD:main`, `refs/heads/main`) without false-positives on later flags like `--target-branch main`.
- **Output redaction:** Scrubs `AKIA`, `ghp_`, `glpat-`, `glrt-`, `xoxb-`, `sk-ant-`, `Bearer`, and keychain dump shapes.

## Quick Diagnostics

```bash
pandaops-safety doctor --json
pandaops-safety policy --cwd .
pandaops-safety check --shell "git push origin feat/x"
pandaops-safety check --edit "docker-compose.yml"
```

## When a Command or File Access Is Blocked

1. **Never** circumvent a block using quoting, wrappers, `base64`, or alternate shell spellings.
2. For credentials, use your secret manager's value-free injection path (e.g., `phonebook use <key> -- <cmd>`).
3. For file permissions/metadata checks on `.env` or keys, use metadata-only commands (`stat`, `ls`, `chmod`) without `$()` or content-reading verbs.
4. For `ask` confirmations on infrastructure files (`docker-compose*.yml`, `Caddyfile`, `*.tf`), review the diff and confirm with the operator.
