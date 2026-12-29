# Changelog

## 0.1.7 (2026-12-29)

- Close fail-open stdin parsing in `hook-cli`: reject empty, malformed, and non-object JSON payloads with harness-specific deny JSON on `PreToolUse` (dual-compatible fallback when harness is unspecified) and strict fail-closed warnings on `PostToolUse`.
- Add `--harness <agy|claude|codex>` to `pandaops-safety hook` and wire it in `pandaops-safety integrate`.
- Widen `PreToolUse` matchers to `*` across Antigravity, Claude Code, and Codex, and expand `checkTool` to gate search (`Grep`/`Glob`/`grep_search`/`find_by_name`/`list_dir`) and MCP (`mcp__*`, `call_mcp_tool`) path and shell-command arguments without false-positiving on `Grep` content regexes.

## 0.1.6 (2026-12-26)

- Add proactive `denyPatterns` for `gitlab-runner list` (token dump to stdout) and `phonebook use ... <<` heredoc stdin collisions (`MR !8`, `pan-l1b65`).
- Emit `{ overwriteResult }` for Antigravity (`agy`) `PostToolUse` secret-shape warnings to match the documented protojson contract (`MR !9`, `pan-qsj7s`).

## 0.1.5 (2026-12-26)

- Add `tsc -p tsconfig.build.json` build emitting `dist/*.js` + `dist/*.d.ts` (zero runtime dependencies, `typescript` devDependency only) so `@pandadevops/safety` works under `npm install -g` / `npx` / `node_modules` on Node 22.18+/24 (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`, `pan-bnl9i`).
- Point `bin/pandaops-safety.mjs` and `package.json` `exports` at `dist/`, update `integrateOpenCode` to prefer `dist/adapters/opencode.js` with fallback to `src/adapters/opencode.ts`, and add `scripts/smoke-pack.mjs` tarball-in-`node_modules` smoke test to CI and release workflows.
- Emit `{}` for Antigravity (`agy`) `PostToolUse` clean allow (protojson compatibility, MR `!6`).

## 0.1.4 (2026-12-18)

- Fix OpenCode `tool.execute.before` shell hook (`SHELL_TOOLS`) and prose command argument stripping.

## 0.1.3 (2026-12-18)

- Wire GitHub Actions OIDC Trusted Publishing (`release.yml` using `npm stage publish --access public`), normalize `package.json` `bin` and `repository.url`, and upgrade GitHub Actions to `checkout@v6` / `setup-node@v6`.

## 0.1.2 (2026-12-18)

- Rename npm package scope from `@pandaops/safety` to `@pandadevops/safety` (matching the `pandadevops` npm org), add `"pandadevops-safety"` CLI alias alongside `"pandaops-safety"`, and set `"publishConfig": { "access": "public" }`.

## 0.1.1 (2026-12-18)

- Allow explicit `POST .../projects/:id/pipeline` triggers while keeping `GET /pipelines` and sleep-polling blocked.
- Allow standalone `pipeline-wait` basename when `canonicalWaiter` is configured.
- Verified clean `tsc --noEmit` strict type-check.

## 0.1.0 (2026-12-18)

- Initial standalone Apache-2.0 release of `@pandaops/safety`.
- Zero-dependency TypeScript core: resolved-argv credential-store guard, git common-dir repo anchoring, destination-refspec protected-branch push guard, prose heredoc stripping, metadata-only exemption, and output redaction with keychain-dump backstop.
- Adapters for OpenCode V2 (`shell.create.before`, `tool.execute.before`, `tool.execute.after` in-place scrubbing), Antigravity (`agy`), Claude Code, and Codex, plus `pandaops-safety integrate`.
- Draft 2020-12 JSON Schema (`schemas/safety-policy.schema.json`), starter presets, and conformance/anchoring/adapter/value-free test suite.
