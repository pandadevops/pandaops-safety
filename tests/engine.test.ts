import { describe, it } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import {
  checkFile,
  checkShell,
  loadDefaultPolicy,
  mergePolicy,
  redactOutput,
  scrubOutputInPlace,
} from "../src/index.ts"

const policy = loadDefaultPolicy()

function loadVectors<T>(rel: string): T[] {
  return JSON.parse(readFileSync(new URL(rel, import.meta.url), "utf8")) as T[]
}

describe("shell-guard conformance vectors", () => {
  const vectors = loadVectors<Array<{ name: string; command: string; expect: string }>[number]>("./vectors/shell-guard.json")
  for (const vec of vectors) {
    it(vec.name, () => {
      const res = checkShell(vec.command, { policy })
      assert.equal(res?.effect ?? "allow", vec.expect, `command: ${vec.command}`)
    })
  }
})

describe("credential-store conformance vectors", () => {
  const vectors = loadVectors<Array<{ name: string; command: string; expect: string }>[number]>("./vectors/credential-stores.json")
  for (const vec of vectors) {
    it(vec.name, () => {
      const res = checkShell(vec.command, { policy })
      assert.equal(res?.effect ?? "allow", vec.expect, `command: ${vec.command}`)
    })
  }
})

describe("path-guard conformance vectors", () => {
  const vectors = loadVectors<Array<{ name: string; action: "read" | "edit"; path: string; expect: string }>[number]>("./vectors/path-guard.json")
  for (const vec of vectors) {
    it(vec.name, () => {
      const res = checkFile(vec.action, vec.path, { policy })
      assert.equal(res?.effect ?? "allow", vec.expect, `path: ${vec.path}`)
    })
  }
})

describe("redaction conformance vectors", () => {
  const vectors = loadVectors<Array<{ name: string; input: string; mustNotContain: string; mustContain: string }>[number]>("./vectors/redaction.json")
  for (const vec of vectors) {
    it(vec.name, () => {
      const out = String(redactOutput(vec.input, policy))
      assert.ok(!out.includes(vec.mustNotContain), `leaked ${vec.mustNotContain}`)
      assert.ok(out.includes(vec.mustContain), `expected ${vec.mustContain} in ${out}`)
    })
  }

  it("scrubOutputInPlace mutates nested arrays and objects in-place", () => {
    const payload = { nested: ["ok", { text: "Bearer abcdefghijklmnop123456" }] }
    const changed = scrubOutputInPlace(payload, policy)
    assert.equal(changed, true)
    assert.equal((payload.nested[1] as { text: string }).text, "Authorization: [REDACTED]".replace("Authorization: ", ""))
  })
})

describe("monotonic policy merge", () => {
  it("prevents repo overlay from disabling credentialStores or redaction", () => {
    const merged = mergePolicy(
      policy,
      {
        shell: { credentialStores: { enabled: false }, blockEnvDumps: false, allowMainPushEnvOverride: true },
        redaction: { enabled: false },
      },
      "repo",
    )
    assert.equal(merged.shell.credentialStores.enabled, true)
    assert.equal(merged.shell.blockEnvDumps, true)
    assert.equal(merged.shell.allowMainPushEnvOverride, false)
    assert.equal(merged.redaction.enabled, true)
  })
})
