import { describe, it } from "node:test"
import assert from "node:assert/strict"
import { readdirSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"

const ROOT = new URL("..", import.meta.url).pathname
const FORBIDDEN_LITERALS = ["d8vee", "pandaops.dev", "192.168.0.", "drmejia"]
const REAL_SECRET_PATTERNS = [
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bglpat-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/,
]

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === ".git" || name === "node_modules" || name === "tests") continue
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walk(full, out)
    else out.push(full)
  }
  return out
}

describe("repository value-free & public-hygiene gate", () => {
  const files = walk(ROOT)
  it("contains zero personal homelab identifiers outside tests/", () => {
    for (const file of files) {
      const content = readFileSync(file, "utf8")
      for (const lit of FORBIDDEN_LITERALS) {
        assert.ok(!content.includes(lit), `forbidden identifier ${lit} found in ${file}`)
      }
      for (const pat of REAL_SECRET_PATTERNS) {
        assert.ok(!pat.test(content), `secret-like literal ${pat} found in ${file}`)
      }
    }
  })
})
