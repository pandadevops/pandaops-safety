import { afterEach, describe, it } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createOpenCodePlugin, handleHookPayload, loadDefaultPolicy } from "../src/index.ts"

const tempDirs: string[] = []
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "pandaops-safety-adapter-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  delete process.env.PANDAOPS_SAFETY_AUDIT_LOG
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe("hook-cli adapter", () => {
  it("handles Antigravity PreToolUse deny, ask, and allow envelopes", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const denyRes = handleHookPayload(
      "pre-tool",
      JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "security dump-keychain" } } }),
      policy,
    )
    assert.equal(JSON.parse(denyRes.stdout).decision, "deny")

    const askRes = handleHookPayload(
      "pre-tool",
      JSON.stringify({ toolCall: { name: "edit_file", args: { Path: "docker-compose.yml" } } }),
      policy,
    )
    assert.equal(JSON.parse(askRes.stdout).decision, "ask")

    const allowRes = handleHookPayload(
      "pre-tool",
      JSON.stringify({ toolCall: { name: "read_file", args: { Path: "README.md" } } }),
      policy,
    )
    assert.equal(JSON.parse(allowRes.stdout).decision, "allow")

    const logContent = readFileSync(process.env.PANDAOPS_SAFETY_AUDIT_LOG, "utf8")
    assert.ok(!logContent.includes("dump-keychain"), "audit log must never store raw commands")
  })

  it("returns empty JSON object for Antigravity PostToolUse clean allow", () => {
    const policy = loadDefaultPolicy()

    const viaToolCall = handleHookPayload(
      "post-tool",
      JSON.stringify({
        toolCall: { name: "read_file", args: { Path: "README.md" } },
        tool_response: "plain README contents",
      }),
      policy,
    )
    assert.equal(viaToolCall.exitCode, 0)
    assert.equal(viaToolCall.stdout, "{}")
    assert.equal("decision" in JSON.parse(viaToolCall.stdout), false)

    const viaToolName = handleHookPayload(
      "post-tool",
      JSON.stringify({
        tool_name: "run_command",
        tool_response: "ok",
      }),
      policy,
    )
    assert.equal(viaToolName.exitCode, 0)
    assert.equal(viaToolName.stdout, "{}")
    assert.equal("decision" in JSON.parse(viaToolName.stdout), false)

    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const fakeToken = "ghp_1234567890abcdefghijklmnop"
    const warnRes = handleHookPayload(
      "post-tool",
      JSON.stringify({
        toolCall: { name: "run_command", args: { CommandLine: "echo ok" } },
        tool_response: `leaked ${fakeToken}`,
      }),
      policy,
    )
    assert.equal(warnRes.exitCode, 0)
    const warnParsed = JSON.parse(warnRes.stdout)
    assert.ok(warnParsed.overwriteResult.includes("github-token@"))
    assert.ok(!warnParsed.overwriteResult.includes(fakeToken), "PostToolUse warning must be value-free")
    assert.equal("decision" in warnParsed, false)
    assert.equal("reason" in warnParsed, false)
  })

  it("handles Claude/Codex PreToolUse and value-free PostToolUse", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const preDeny = handleHookPayload(
      "pre-tool",
      JSON.stringify({ tool_name: "Bash", tool_input: { command: "rm -rf /tmp/x" } }),
      policy,
    )
    assert.equal(JSON.parse(preDeny.stdout).hookSpecificOutput.permissionDecision, "deny")

    const preAllow = handleHookPayload(
      "pre-tool",
      JSON.stringify({ tool_name: "Bash", tool_input: { command: "git status" } }),
      policy,
    )
    assert.equal(preAllow.stdout, "")

    const fakeToken = "ghp_1234567890abcdefghijklmnop"
    const postWarn = handleHookPayload(
      "post-tool",
      JSON.stringify({ tool_name: "Bash", tool_response: `leaked ${fakeToken}` }),
      policy,
    )
    const ctx = JSON.parse(postWarn.stdout).hookSpecificOutput.additionalContext as string
    assert.ok(ctx.includes("github-token@"))
    assert.ok(!ctx.includes(fakeToken), "PostToolUse warning must be value-free")
  })
})

describe("OpenCode V2 adapter", () => {
  it("registers hooks, blocks dangerous shell/file actions, and scrubs result in-place", async () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const plugin = createOpenCodePlugin(loadDefaultPolicy())
    const hooks: Record<string, (ev: any) => Promise<void>> = {}

    await plugin.setup({
      shell: {
        async hook(name, cb) {
          hooks[`shell:${name}`] = cb
        },
      },
      tool: {
        async hook(name, cb) {
          hooks[`tool:${name}`] = cb
        },
      },
    })

    await assert.rejects(() => hooks["shell:create.before"]!({ command: "security dump-keychain" }))
    await assert.rejects(() => hooks["tool:execute.before"]!({ tool: "shell", input: { command: "security dump-keychain" } }))
    await assert.rejects(() => hooks["tool:execute.before"]!({ tool: "bash", input: { command: "cat .env" } }))
    await hooks["tool:execute.before"]!({
      tool: "shell",
      input: {
        command: 'cd /Users/d8vee/infra-manager && bd comments add pan-1drqi "VM2 uses host-local .env; staging.env" && bd close pan-1drqi --reason "verified .env"',
      },
    })
    await assert.rejects(() => hooks["tool:execute.before"]!({ tool: "read", input: { filePath: ".env" } }))

    const resultObj = { output: "token=glpat-abcdefghij123456" }
    await hooks["tool:execute.after"]!({ status: "completed", result: resultObj })
    assert.equal(resultObj.output, "[REDACTED]")
  })
})
