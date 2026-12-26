// SPDX-License-Identifier: Apache-2.0
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"

export type IntegrateTarget = "agy" | "claude" | "codex" | "opencode" | "all"

export interface IntegrateOptions {
  target: IntegrateTarget
  dryRun?: boolean
  homeDir?: string
  binPath?: string
  packageRoot?: string
}

export interface IntegrateResult {
  target: string
  actions: string[]
}

const SUBSUMED_PRETOOL_PATTERNS = [
  "bash-leak-prevent.sh",
  "git-push-main-guard.py",
  "pipeline-poll-guard.py",
  "bash-token-leak-detect.sh",
]

function isSubsumedPreToolCommand(command: string): boolean {
  return SUBSUMED_PRETOOL_PATTERNS.some((name) => command.includes(name))
}

function isPandaopsSafetyCommand(command: string): boolean {
  return command.includes("pandaops-safety")
}

function integrateOpenCode(opts: Required<Pick<IntegrateOptions, "dryRun" | "homeDir" | "packageRoot">>): string[] {
  const actions: string[] = []
  const pluginsDir = join(opts.homeDir, ".config", "opencode", "plugins")
  if (!existsSync(pluginsDir)) {
    actions.push(`[skip] opencode plugins dir absent (${pluginsDir})`)
    return actions
  }

  const safetyTs = join(pluginsDir, "safety.ts")
  const distAdapter = join(opts.packageRoot, "dist", "adapters", "opencode.js")
  const srcAdapter = join(opts.packageRoot, "src", "adapters", "opencode.ts")
  const adapterPath = existsSync(distAdapter) ? distAdapter : srcAdapter
  const adapterLabel = existsSync(distAdapter)
    ? "pandaops-safety/dist/adapters/opencode.js"
    : "pandaops-safety/src/adapters/opencode.ts"
  const shimContent =
    `// Managed by pandaops-safety integrate\n` +
    `export { default } from ${JSON.stringify(adapterPath)}\n` +
    `export * from ${JSON.stringify(adapterPath)}\n`

  if (opts.dryRun) {
    actions.push(`[dry-run] write ${safetyTs} (thin wrapper -> ${adapterLabel})`)
  } else {
    writeFileSync(safetyTs, shimContent, "utf8")
    actions.push(`wrote ${safetyTs}`)
  }

  const backupDestDir = join(opts.homeDir, ".local", "state", "pandaops-safety", "retired-backups")
  const baks = readdirSync(pluginsDir).filter((f) => f.startsWith("safety.ts.bak-"))
  for (const bak of baks) {
    const src = join(pluginsDir, bak)
    const dst = join(backupDestDir, bak)
    if (opts.dryRun) {
      actions.push(`[dry-run] archive backup ${src} -> ${dst}`)
    } else {
      mkdirSync(backupDestDir, { recursive: true })
      renameSync(src, dst)
      actions.push(`archived ${src} -> ${dst}`)
    }
  }
  return actions
}

function integrateAgy(opts: Required<Pick<IntegrateOptions, "dryRun" | "homeDir" | "binPath">>): string[] {
  const actions: string[] = []
  const hooksPath = join(opts.homeDir, ".gemini", "config", "hooks.json")
  if (!existsSync(dirname(hooksPath))) {
    actions.push(`[skip] agy config dir absent (${dirname(hooksPath)})`)
    return actions
  }

  const existing = existsSync(hooksPath)
    ? (JSON.parse(readFileSync(hooksPath, "utf8")) as Record<string, unknown>)
    : {}

  const updated: Record<string, unknown> = {
    ...existing,
    "pandaops-safety": {
      PreToolUse: [
        {
          matcher: "run_command|read_file|edit_file|write_file",
          hooks: [
            {
              type: "command",
              command: `${opts.binPath} hook pre-tool`,
              timeout: 5,
            },
          ],
        },
      ],
      PostToolUse: [
        {
          matcher: "run_command|read_file",
          hooks: [
            {
              type: "command",
              command: `${opts.binPath} hook post-tool`,
              timeout: 5,
            },
          ],
        },
      ],
    },
  }

  if (opts.dryRun) {
    actions.push(`[dry-run] register pandaops-safety in ${hooksPath} (preserving existing keys: ${Object.keys(existing).join(", ") || "none"})`)
  } else {
    writeFileSync(hooksPath, `${JSON.stringify(updated, null, 2)}\n`, "utf8")
    actions.push(`registered pandaops-safety in ${hooksPath}`)
  }
  return actions
}

function filterPreToolEntries(
  entries: Array<Record<string, unknown>>,
): { kept: Array<Record<string, unknown>>; removedCount: number } {
  const kept: Array<Record<string, unknown>> = []
  let removedCount = 0

  for (const entry of entries) {
    const hooks = Array.isArray(entry.hooks) ? (entry.hooks as Array<Record<string, unknown>>) : []
    const remainingHooks = hooks.filter((h) => {
      const cmd = String(h.command ?? "")
      if (isSubsumedPreToolCommand(cmd) || isPandaopsSafetyCommand(cmd)) {
        removedCount++
        return false
      }
      return true
    })
    if (remainingHooks.length > 0) {
      kept.push({ ...entry, hooks: remainingHooks })
    }
  }
  return { kept, removedCount }
}

function integrateClaudeOrCodex(
  kind: "claude" | "codex",
  opts: Required<Pick<IntegrateOptions, "dryRun" | "homeDir" | "binPath">>,
): string[] {
  const actions: string[] = []
  const filePath =
    kind === "claude"
      ? join(opts.homeDir, ".claude", "settings.json")
      : join(opts.homeDir, ".codex", "hooks.json")

  if (!existsSync(filePath)) {
    actions.push(`[skip] ${kind} config absent (${filePath})`)
    return actions
  }

  const root = JSON.parse(readFileSync(filePath, "utf8")) as Record<string, unknown>
  const hooksObj = ((root.hooks ?? {}) as Record<string, unknown>)
  const preList = Array.isArray(hooksObj.PreToolUse)
    ? (hooksObj.PreToolUse as Array<Record<string, unknown>>)
    : []

  const { kept, removedCount } = filterPreToolEntries(preList)
  const safetyEntry: Record<string, unknown> = {
    matcher: "Bash|Read|Edit|Write|MultiEdit",
    hooks: [
      {
        type: "command",
        command: `${opts.binPath} hook pre-tool`,
        timeout: 5,
      },
    ],
  }

  const nextHooks = {
    ...hooksObj,
    PreToolUse: [safetyEntry, ...kept],
  }
  const nextRoot = { ...root, hooks: nextHooks }

  if (opts.dryRun) {
    actions.push(
      `[dry-run] update ${filePath}: replace ${removedCount} overlapping PreToolUse safety hook(s) with pandaops-safety (preserving PostToolUse & workflow hooks)`,
    )
  } else {
    writeFileSync(filePath, `${JSON.stringify(nextRoot, null, 2)}\n`, "utf8")
    actions.push(`updated ${filePath} (replaced ${removedCount} overlapping PreToolUse hook(s))`)
  }
  return actions
}

export function integrate(options: IntegrateOptions): IntegrateResult[] {
  const homeDir = options.homeDir ?? process.env.HOME ?? ""
  const packageRoot = options.packageRoot ?? new URL("..", import.meta.url).pathname.replace(/\/$/, "")
  const binPath = options.binPath ?? join(homeDir, ".local", "bin", "pandaops-safety")
  const dryRun = Boolean(options.dryRun)

  const targets: Array<"opencode" | "agy" | "claude" | "codex"> =
    options.target === "all" ? ["opencode", "agy", "claude", "codex"] : [options.target]

  const results: IntegrateResult[] = []
  for (const t of targets) {
    if (t === "opencode") {
      results.push({ target: t, actions: integrateOpenCode({ dryRun, homeDir, packageRoot }) })
    } else if (t === "agy") {
      results.push({ target: t, actions: integrateAgy({ dryRun, homeDir, binPath }) })
    } else {
      results.push({ target: t, actions: integrateClaudeOrCodex(t, { dryRun, homeDir, binPath }) })
    }
  }
  const skillActions = syncSkill({ dryRun, homeDir, packageRoot })
  if (skillActions.length > 0) {
    results.push({ target: "skills", actions: skillActions })
  }
  return results
}

export function syncSkill(opts: { dryRun: boolean; homeDir: string; packageRoot: string }): string[] {
  const src = join(opts.packageRoot, "skills", "pandaops-safety", "SKILL.md")
  if (!existsSync(src)) return []
  const targets = [
    join(opts.homeDir, ".agents", "skills"),
    join(opts.homeDir, ".gemini", "config", "skills"),
    join(opts.homeDir, ".claude", "skills"),
    join(opts.homeDir, ".config", "opencode", "skills"),
    join(opts.homeDir, ".codex", "skills"),
  ]
  const actions: string[] = []
  for (const base of targets) {
    if (!base.endsWith(".agents/skills") && !existsSync(dirname(base))) continue
    const dest = join(base, "pandaops-safety", "SKILL.md")
    if (opts.dryRun) {
      actions.push(`[dry-run] sync ${src} -> ${dest}`)
    } else {
      mkdirSync(dirname(dest), { recursive: true })
      copyFileSync(src, dest)
      actions.push(`synced ${dest}`)
    }
  }
  return actions
}
