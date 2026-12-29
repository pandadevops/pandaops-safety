// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from "node:fs"
import { handleHookPayload, type HookHarness } from "./adapters/hook-cli.ts"
import { resolveAuditLogPath } from "./audit.ts"
import { checkFile, checkShell } from "./engine.ts"
import { integrate, type IntegrateTarget } from "./integrate.ts"
import { findRepoPolicyPath, loadEffectivePolicy, userPolicyPath } from "./policy.ts"

const PKG_PATH = new URL("../package.json", import.meta.url)

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(PKG_PATH, "utf8")) as { version?: string }
    return pkg.version ?? "0.1.1"
  } catch {
    return "0.1.1"
  }
}

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag)
  if (idx === -1 || idx + 1 >= args.length) return undefined
  return args[idx + 1]
}

export function runCli(argv: string[]): number {
  const cmd = argv[0]
  const rest = argv.slice(1)
  const jsonFlag = rest.includes("--json")

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    console.log(
      [
        "pandaops-safety — cross-harness agent safety engine",
        "",
        "Commands:",
        "  hook <pre-tool|post-tool> [--harness agy|claude|codex]  Evaluate stdin JSON hook payload",
        "  check --shell <cmd> [--cwd <dir>]       Evaluate a shell command",
        "  check --read <path> | --edit <path>     Evaluate a file path",
        "  policy [--effective] [--cwd <dir>]      Print effective merged policy JSON",
        "  doctor [--json]                         Check runtime, policy paths, and audit log",
        "  integrate [--target all|agy|claude|codex|opencode] [--dry-run]",
        "  version                                 Print version",
      ].join("\n"),
    )
    return 0
  }

  if (cmd === "version" || cmd === "--version" || cmd === "-v") {
    console.log(readVersion())
    return 0
  }

  if (cmd === "hook") {
    const phase = rest[0]
    if (phase !== "pre-tool" && phase !== "post-tool") {
      console.error("Usage: pandaops-safety hook <pre-tool|post-tool> [--harness agy|claude|codex]")
      return 2
    }
    const harnessArg = getArg(rest, "--harness")
    let harness: HookHarness | undefined
    if (harnessArg !== undefined) {
      if (harnessArg === "agy") {
        harness = "agy"
      } else if (harnessArg === "claude" || harnessArg === "codex" || harnessArg === "claude-codex") {
        harness = "claude-codex"
      } else {
        console.error(`Unknown hook harness: ${harnessArg}`)
        return 2
      }
    }
    const stdinText = readFileSync(0, "utf8")
    const { stdout, exitCode } = handleHookPayload(phase, stdinText, undefined, harness ? { harness } : undefined)
    if (stdout) console.log(stdout)
    return exitCode
  }

  if (cmd === "check") {
    const cwd = getArg(rest, "--cwd") ?? process.cwd()
    const shellCmd = getArg(rest, "--shell")
    const readPath = getArg(rest, "--read")
    const editPath = getArg(rest, "--edit")

    let match
    if (shellCmd !== undefined) {
      match = checkShell(shellCmd, { cwd })
    } else if (readPath !== undefined) {
      match = checkFile("read", readPath, { cwd })
    } else if (editPath !== undefined) {
      match = checkFile("edit", editPath, { cwd })
    } else {
      console.error("Usage: pandaops-safety check --shell <cmd> | --read <path> | --edit <path>")
      return 2
    }

    const result = match ?? { effect: "allow", ruleId: "none", reason: "allowed" }
    if (jsonFlag) {
      console.log(JSON.stringify(result, null, 2))
    } else {
      console.log(`${result.effect.toUpperCase()}: ${result.reason} (${result.ruleId})`)
    }
    return result.effect === "deny" ? 3 : result.effect === "ask" ? 4 : 0
  }

  if (cmd === "policy") {
    const cwd = getArg(rest, "--cwd") ?? process.cwd()
    const policy = loadEffectivePolicy(cwd)
    console.log(JSON.stringify(policy, null, 2))
    return 0
  }

  if (cmd === "doctor") {
    const cwd = getArg(rest, "--cwd") ?? process.cwd()
    const userPol = userPolicyPath()
    const repoPol = findRepoPolicyPath(cwd)
    const policy = loadEffectivePolicy(cwd)
    const info = {
      ok: true,
      version: readVersion(),
      nodeVersion: process.version,
      userPolicyPath: userPol,
      userPolicyExists: existsSync(userPol),
      repoPolicyPath: repoPol ?? null,
      auditLogPath: resolveAuditLogPath(policy),
      denyPatternCount: policy.shell.denyPatterns.length,
      hardDenyPathCount: policy.paths.hardDenyPatterns.length,
      pathRuleCount: policy.paths.rules.length,
      redactionPatternCount: policy.redaction.patterns.length,
    }
    if (jsonFlag) {
      console.log(JSON.stringify(info, null, 2))
    } else {
      console.log(`pandaops-safety v${info.version} (Node ${info.nodeVersion})`)
      console.log(`  user policy: ${info.userPolicyPath} (exists=${info.userPolicyExists})`)
      console.log(`  repo policy: ${info.repoPolicyPath ?? "none"}`)
      console.log(`  audit log:   ${info.auditLogPath}`)
    }
    return 0
  }

  if (cmd === "integrate") {
    const targetArg = (getArg(rest, "--target") ?? "all") as IntegrateTarget
    if (!["all", "agy", "claude", "codex", "opencode"].includes(targetArg)) {
      console.error(`Unknown integrate target: ${targetArg}`)
      return 2
    }
    const dryRun = rest.includes("--dry-run")
    const results = integrate({ target: targetArg, dryRun })
    if (jsonFlag) {
      console.log(JSON.stringify(results, null, 2))
    } else {
      for (const res of results) {
        console.log(`[${res.target}]`)
        for (const act of res.actions) {
          console.log(`  ${act}`)
        }
      }
    }
    return 0
  }

  console.error(`Unknown command: ${cmd}`)
  return 2
}
