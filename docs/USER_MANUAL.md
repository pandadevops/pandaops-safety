# User Manual

## Installation

Requires **Node.js >= 22.18.0** (Node 24 recommended).

```bash
git clone https://github.com/pandadevops/pandaops-safety.git
cd pandaops-safety
npm test
npm link   # exposes `pandaops-safety` on PATH
```

## Wiring Coding Agent Harnesses

Preview changes first with `--dry-run`:

```bash
pandaops-safety integrate --target all --dry-run
```

Apply to one or all harnesses:

```bash
pandaops-safety integrate --target opencode
pandaops-safety integrate --target agy
pandaops-safety integrate --target claude
pandaops-safety integrate --target codex
```

### What `integrate` Modifies

- **OpenCode:** Writes a thin `~/.config/opencode/plugins/safety.ts` wrapper and archives legacy `safety.ts.bak-*` files under `~/.local/state/pandaops-safety/retired-backups/`.
- **Antigravity (`agy`):** Registers `pandaops-safety` in `~/.gemini/config/hooks.json` while preserving existing entries (such as `herdr` or `orca-status`).
- **Claude Code & Codex:** Replaces overlapping `PreToolUse` shell/push/poll safety scripts with a single `pandaops-safety hook pre-tool` entry while preserving all workflow hooks and `PostToolUse` leak detectors.

## Policy Overlays

1. **Built-in defaults:** `presets/default.json`
2. **User overlay:** `${XDG_CONFIG_HOME:-~/.config}/pandaops-safety/policy.json` (or `$PANDAOPS_SAFETY_POLICY`)
3. **Repo overlay:** `.agents/safety-policy.json` or `.safety.json` in the current repo

See [POLICY_SCHEMA.md](POLICY_SCHEMA.md) and [presets/](../presets) for examples.
