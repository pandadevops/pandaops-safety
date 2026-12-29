import { afterEach, describe, it } from "node:test"
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { checkTool, handleHookPayload, loadDefaultPolicy } from "../src/index.ts"

const ROOT = resolve(import.meta.dirname, "..")
const tempDirs: string[] = []
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "pandaops-safety-fc-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  delete process.env.PANDAOPS_SAFETY_AUDIT_LOG
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe("fail-closed hook stdin parsing", () => {
  it("returns AGY deny JSON on malformed stdin when harness is agy", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const res = handleHookPayload("pre-tool", "{invalid", policy, { harness: "agy" })
    assert.equal(res.exitCode, 0)
    const parsed = JSON.parse(res.stdout)
    assert.equal(parsed.decision, "deny")
    assert.equal("hookSpecificOutput" in parsed, false)
  })

  it("returns Claude/Codex deny JSON on malformed stdin when harness is claude-codex", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const res = handleHookPayload("pre-tool", "{invalid", policy, { harness: "claude-codex" })
    assert.equal(res.exitCode, 0)
    const parsed = JSON.parse(res.stdout)
    assert.equal(parsed.hookSpecificOutput.hookEventName, "PreToolUse")
    assert.equal(parsed.hookSpecificOutput.permissionDecision, "deny")
    assert.equal("decision" in parsed, false)
  })

  it("returns dual-compatible deny JSON on unrecognizable malformed stdin without harness hint", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const res = handleHookPayload("pre-tool", "{invalid", policy)
    assert.equal(res.exitCode, 0)
    const parsed = JSON.parse(res.stdout)
    assert.equal(parsed.decision, "deny")
    assert.equal(parsed.hookSpecificOutput.permissionDecision, "deny")
  })

  it("fails closed on empty stdin and non-object JSON values on pre-tool", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    for (const raw of ["", "   ", "null", "[]", "42", '"str"']) {
      const res = handleHookPayload("pre-tool", raw, policy, { harness: "agy" })
      assert.equal(res.exitCode, 0, `expected exitCode 0 for ${JSON.stringify(raw)}`)
      const parsed = JSON.parse(res.stdout)
      assert.equal(parsed.decision, "deny", `expected deny for ${JSON.stringify(raw)}`)
    }
  })

  it("returns strict post-tool warning envelope on malformed stdin", () => {
    const logDir = makeTmp()
    process.env.PANDAOPS_SAFETY_AUDIT_LOG = join(logDir, "events.jsonl")
    const policy = loadDefaultPolicy()

    const agyRes = handleHookPayload("post-tool", "{invalid", policy, { harness: "agy" })
    assert.equal(agyRes.exitCode, 0)
    const agyParsed = JSON.parse(agyRes.stdout)
    assert.match(agyParsed.overwriteResult, /fail-closed/)
    assert.equal("hookSpecificOutput" in agyParsed, false)

    const ccRes = handleHookPayload("post-tool", "{invalid", policy, { harness: "claude-codex" })
    assert.equal(ccRes.exitCode, 0)
    const ccParsed = JSON.parse(ccRes.stdout)
    assert.equal(ccParsed.hookSpecificOutput.hookEventName, "PostToolUse")
    assert.match(ccParsed.hookSpecificOutput.additionalContext, /fail-closed/)
  })

  it("supports --harness agy and --harness claude via CLI", () => {
    const logDir = makeTmp()
    const env = { ...process.env, PANDAOPS_SAFETY_AUDIT_LOG: join(logDir, "events.jsonl") }
    const cliEntry = join(ROOT, "src", "cli.ts")

    const agyOut = execFileSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { runCli } from ${JSON.stringify(cliEntry)}; process.exitCode = runCli(["hook", "pre-tool", "--harness", "agy"]);`,
      ],
      { input: "{broken", encoding: "utf8", env },
    )
    assert.equal(JSON.parse(agyOut).decision, "deny")

    const claudeOut = execFileSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { runCli } from ${JSON.stringify(cliEntry)}; process.exitCode = runCli(["hook", "pre-tool", "--harness", "claude"]);`,
      ],
      { input: "{broken", encoding: "utf8", env },
    )
    assert.equal(JSON.parse(claudeOut).hookSpecificOutput.permissionDecision, "deny")
  })
})

describe("checkTool gating for search and MCP tools", () => {
  const policy = loadDefaultPolicy()

  it("gates Grep and Glob path/pattern targets without false positives on content regex", () => {
    const grepDeny = checkTool("Grep", { path: ".env", pattern: "KEY" }, { policy })
    assert.equal(grepDeny?.effect, "deny")

    const grepAllow = checkTool("Grep", { path: "src/", pattern: "credentials" }, { policy })
    assert.equal(grepAllow, undefined)

    const globDeny = checkTool("Glob", { pattern: "**/.env" }, { policy })
    assert.equal(globDeny?.effect, "deny")

    const globAllow = checkTool("Glob", { pattern: "**/*.ts" }, { policy })
    assert.equal(globAllow, undefined)
  })

  it("gates MCP file and shell tools while leaving benign tools allowed", () => {
    const mcpRead = checkTool("mcp__filesystem__read_file", { path: "/tmp/.env" }, { policy })
    assert.equal(mcpRead?.effect, "deny")

    const agyMcpRead = checkTool(
      "call_mcp_tool",
      { ServerName: "fs", ToolName: "read_file", Arguments: { path: ".env" } },
      { policy },
    )
    assert.equal(agyMcpRead?.effect, "deny")

    const agyMcpEdit = checkTool(
      "call_mcp_tool",
      { ServerName: "fs", ToolName: "write_file", Arguments: { path: "docker-compose.yml" } },
      { policy },
    )
    assert.equal(agyMcpEdit?.effect, "ask")

    const mcpExec = checkTool("mcp__ssh__exec", { command: "security dump-keychain" }, { policy })
    assert.equal(mcpExec?.effect, "deny")

    assert.equal(checkTool("update_steps", { steps: [] }, { policy }), undefined)
    assert.equal(checkTool("search_web", { query: "dotenv" }, { policy }), undefined)
  })
})
