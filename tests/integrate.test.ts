import { afterEach, describe, it } from "node:test"
import assert from "node:assert/strict"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { integrate } from "../src/index.ts"

const tempDirs: string[] = []
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "pandaops-safety-int-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

function seedHome(home: string) {
  mkdirSync(join(home, ".config", "opencode", "plugins"), { recursive: true })
  writeFileSync(join(home, ".config", "opencode", "plugins", "safety.ts"), "// old")
  writeFileSync(join(home, ".config", "opencode", "plugins", "safety.ts.bak-1"), "// bak")

  mkdirSync(join(home, ".gemini", "config"), { recursive: true })
  writeFileSync(
    join(home, ".gemini", "config", "hooks.json"),
    JSON.stringify({ herdr: { PreInvocation: [] }, "orca-status": { PreToolUse: [] } }),
  )

  mkdirSync(join(home, ".claude"), { recursive: true })
  writeFileSync(
    join(home, ".claude", "settings.json"),
    JSON.stringify({
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash",
            hooks: [
              { type: "command", command: "/tmp/.claude/hooks/bash-leak-prevent.sh" },
              { type: "command", command: "python3 /tmp/.claude/hooks/git-bash-destructive-guard.py" },
              { type: "command", command: "python3 /tmp/.claude/hooks/git-push-main-guard.py" },
              { type: "command", command: "python3 /tmp/.claude/hooks/pipeline-poll-guard.py" },
            ],
          },
        ],
        PostToolUse: [
          {
            matcher: "Bash",
            hooks: [{ type: "command", command: "/tmp/.claude/hooks/bash-token-leak-detect.sh" }],
          },
        ],
      },
    }),
  )

  mkdirSync(join(home, ".codex"), { recursive: true })
  writeFileSync(
    join(home, ".codex", "hooks.json"),
    JSON.stringify({
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash",
            hooks: [
              { type: "command", command: "'/tmp/.codex/hooks/bash-leak-prevent.sh'" },
              { type: "command", command: "python3 '/tmp/.codex/hooks/pretooluse-force-push-block.py'" },
            ],
          },
        ],
      },
    }),
  )
}

describe("integrate command", () => {
  it("dry-run writes nothing and live apply preserves non-safety hooks idempotently", () => {
    const home = makeTmp()
    seedHome(home)

    const dry = integrate({ target: "all", dryRun: true, homeDir: home, binPath: "/usr/local/bin/pandaops-safety" })
    assert.equal(dry.length, 5)
    assert.equal(readFileSync(join(home, ".config", "opencode", "plugins", "safety.ts"), "utf8"), "// old")
    assert.ok(existsSync(join(home, ".config", "opencode", "plugins", "safety.ts.bak-1")))

    integrate({ target: "all", dryRun: false, homeDir: home, binPath: "/usr/local/bin/pandaops-safety" })
    integrate({ target: "all", dryRun: false, homeDir: home, binPath: "/usr/local/bin/pandaops-safety" })

    assert.ok(!existsSync(join(home, ".config", "opencode", "plugins", "safety.ts.bak-1")))
    assert.ok(existsSync(join(home, ".local", "state", "pandaops-safety", "retired-backups", "safety.ts.bak-1")))

    const agy = JSON.parse(readFileSync(join(home, ".gemini", "config", "hooks.json"), "utf8"))
    assert.ok(agy.herdr)
    assert.ok(agy["orca-status"])
    assert.ok(agy["pandaops-safety"])
    assert.equal(agy["pandaops-safety"].PreToolUse[0].matcher, "*")
    assert.match(agy["pandaops-safety"].PreToolUse[0].hooks[0].command, /--harness agy/)
    assert.equal(agy["pandaops-safety"].PostToolUse[0].matcher, "*")
    assert.match(agy["pandaops-safety"].PostToolUse[0].hooks[0].command, /hook post-tool --harness agy/)

    const claude = JSON.parse(readFileSync(join(home, ".claude", "settings.json"), "utf8"))
    const claudeCmds = claude.hooks.PreToolUse.flatMap((e: any) => e.hooks.map((h: any) => h.command))
    assert.equal(claude.hooks.PreToolUse[0].matcher, "*")
    assert.match(claude.hooks.PreToolUse[0].hooks[0].command, /--harness claude/)
    assert.equal(claudeCmds.filter((c: string) => c.includes("pandaops-safety")).length, 1)
    assert.ok(claudeCmds.some((c: string) => c.includes("git-bash-destructive-guard.py")))
    assert.ok(!claudeCmds.some((c: string) => c.includes("bash-leak-prevent.sh")))
    assert.equal(claude.hooks.PostToolUse.length, 1)

    const codex = JSON.parse(readFileSync(join(home, ".codex", "hooks.json"), "utf8"))
    const codexCmds = codex.hooks.PreToolUse.flatMap((e: any) => e.hooks.map((h: any) => h.command))
    assert.equal(codex.hooks.PreToolUse[0].matcher, "*")
    assert.match(codex.hooks.PreToolUse[0].hooks[0].command, /--harness codex/)
    assert.ok(codexCmds.some((c: string) => c.includes("pretooluse-force-push-block.py")))
    assert.ok(!codexCmds.some((c: string) => c.includes("bash-leak-prevent.sh")))
    assert.ok(existsSync(join(home, ".agents", "skills", "pandaops-safety", "SKILL.md")))
  })
})
