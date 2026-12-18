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

function validateAgainstSchema(node: unknown, schemaNode: any, path = "$") {
  if (schemaNode.type === "object") {
    assert.equal(typeof node, "object", `${path} must be object`)
    assert.ok(node !== null && !Array.isArray(node), `${path} must not be null/array`)
    const obj = node as Record<string, unknown>
    const props = schemaNode.properties ?? {}
    for (const req of schemaNode.required ?? []) {
      assert.ok(req in obj, `${path}.${req} is required`)
    }
    if (schemaNode.additionalProperties === false) {
      for (const k of Object.keys(obj)) {
        assert.ok(k in props, `${path}.${k} is not allowed by schema`)
      }
    }
    for (const [k, v] of Object.entries(obj)) {
      if (props[k]) validateAgainstSchema(v, props[k], `${path}.${k}`)
    }
  } else if (schemaNode.type === "array") {
    assert.ok(Array.isArray(node), `${path} must be array`)
    if (schemaNode.items) {
      for (let i = 0; i < (node as unknown[]).length; i++) {
        validateAgainstSchema((node as unknown[])[i], schemaNode.items, `${path}[${i}]`)
      }
    }
  } else if (schemaNode.type === "string") {
    assert.equal(typeof node, "string", `${path} must be string`)
  } else if (schemaNode.type === "boolean") {
    assert.equal(typeof node, "boolean", `${path} must be boolean`)
  } else if (schemaNode.type === "integer") {
    assert.ok(Number.isInteger(node), `${path} must be integer`)
  }
}

describe("preset JSON Schema validation", () => {
  const schema = JSON.parse(readFileSync(new URL("../schemas/safety-policy.schema.json", import.meta.url), "utf8"))
  for (const preset of ["default.json", "infra-homelab.example.json", "phonebook.example.json"]) {
    it(`validates presets/${preset}`, () => {
      const data = JSON.parse(readFileSync(new URL(`../presets/${preset}`, import.meta.url), "utf8"))
      validateAgainstSchema(data, schema)
    })
  }
})

describe("pipeline trigger and canonical waiter basename", () => {
  const base = loadDefaultPolicy()
  const triggerPolicy = mergePolicy(
    base,
    {
      shell: {
        pipelinePolling: {
          enabled: true,
          canonicalWaiter: "/Users/d8vee/.local/bin/pipeline-wait",
          extraPatterns: [
            "(?:curl|wget|http|httpie|xh|fetch)\\b[^\\n;&|]*?(?:/pipelines?(?:[/?\\s]|$)|pipeline_id|pipeline-id)",
          ],
        },
      },
    },
    "user",
  )

  it("allows explicit POST /pipeline trigger while blocking GET /pipelines and sleep loops", () => {
    const postTrigger = checkShell(
      'curl -X POST "https://gitlab.example/api/v4/projects/1/pipeline?ref=main"',
      { policy: triggerPolicy },
    )
    assert.equal(postTrigger?.effect ?? "allow", "allow")

    const getPipelines = checkShell(
      'curl "https://gitlab.example/api/v4/projects/1/pipelines/123"',
      { policy: triggerPolicy },
    )
    assert.equal(getPipelines?.effect, "deny")
    assert.equal(getPipelines?.ruleId, "pipeline-polling")

    const sleepLoop = checkShell(
      'while true; do sleep 5; curl -X POST "https://gitlab.example/api/v4/projects/1/pipeline?ref=main"; done',
      { policy: triggerPolicy },
    )
    assert.equal(sleepLoop?.effect, "deny")
    assert.equal(sleepLoop?.ruleId, "pipeline-polling")
  })

  it("allows standalone pipeline-wait basename when canonicalWaiter is configured", () => {
    const res = checkShell("pipeline-wait --project 1 --pipeline 5616", { policy: triggerPolicy })
    assert.equal(res?.effect ?? "allow", "allow")
  })
})

describe("prose command argument stripping", () => {
  it("allows quoted prose mentioning .env or destructive phrases in bd/git/glab/gh commands", () => {
    const allowedCommands = [
      'cd /Users/d8vee/infra-manager && bd comments add pan-1drqi "2026-12-18 17:42 CST — ... Pi5 staging uses host-local staging.env; VM2 uses host-local .env ..." && bd close pan-1drqi --reason "Scoped 4 vars; .env confirmed"',
      'git commit -m "fix .env guard and rm -rf handling"',
      'git -C /repo tag -a v1.0 -m "handles .env and git reset --hard"',
      'glab mr create --title "guard .env" --description "fix rm -rf"',
      'gh pr comment 12 --body "checked staging.env"',
    ]
    for (const cmd of allowedCommands) {
      const res = checkShell(cmd, { policy })
      assert.equal(res?.effect ?? "allow", "allow", `expected allow for: ${cmd}, got ${res?.ruleId}: ${res?.reason}`)
    }
  })

  it("remains fail-closed on substitutions, literal tokens, file flags, redirects, chained commands, and wrappers", () => {
    const deniedCommands = [
      'bd comments add pan-1 "$(cat .env)"',
      'bd comments add pan-1 "`cat .env`"',
      'bd comments add pan-1 "glpat-abcdef1234567890"',
      'git commit -F ".env"',
      'git commit --file=".env"',
      'gh pr create --body-file ".env"',
      'bd comments add pan-1 "ok" < .env',
      'bd comments add pan-1 "ok" && cat .env',
      'cat ".env"',
      'sh -c \'bd comments add pan-1 "ok" && cat .env\'',
    ]
    for (const cmd of deniedCommands) {
      const res = checkShell(cmd, { policy })
      assert.equal(res?.effect, "deny", `expected deny for: ${cmd}`)
    }
  })
})
