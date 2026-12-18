# Contributing

1. **Zero runtime dependencies:** `package.json` must keep `"dependencies": {}`. Use only Node.js built-in modules (`node:fs`, `node:path`, etc.).
2. **Erasable TypeScript only:** Code must run directly on Node 22.18+ / 24+ type-stripping (`erasableSyntaxOnly: true`, `import type`, `.ts` relative extensions).
3. **Add conformance vectors for every rule change:** New bypasses or false positives should include a vector in `tests/vectors/` and pass `npm test`.
4. **Keep core and presets generic:** Never commit personal usernames, hostnames, private LAN IPs, or internal URLs outside isolated test fixtures.
