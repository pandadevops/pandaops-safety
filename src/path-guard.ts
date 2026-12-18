// SPDX-License-Identifier: Apache-2.0
import { readFileSync, realpathSync, statSync, type Stats } from "node:fs"
import { dirname, posix } from "node:path"
import type { DecisionEffect, RuleMatch, SafetyPolicy } from "./types.ts"

export function normalizePath(candidate: string): string {
  return candidate.replace(/\\/g, "/").toLowerCase()
}

export function normalizeLexically(input: string): string {
  const parts: string[] = []
  for (const segment of input.replace(/\\/g, "/").split("/")) {
    if (segment === "" || segment === ".") continue
    if (segment === "..") parts.pop()
    else parts.push(segment)
  }
  return `/${parts.join("/")}`
}

export function realPath(candidate: string, cwd?: string): string {
  const base = cwd ?? process.cwd()
  const raw = candidate.startsWith("/") ? candidate : `${base}/${candidate}`
  try {
    return realpathSync(raw)
  } catch {
    return normalizeLexically(raw)
  }
}

export function commonDirAt(dir: string): string | undefined {
  const dotGit = `${dir}/.git`
  let stat: Stats | undefined
  try {
    stat = statSync(dotGit)
  } catch {
    return undefined
  }
  if (stat.isDirectory()) {
    try {
      return realpathSync(dotGit)
    } catch {
      return undefined
    }
  }
  try {
    const match = readFileSync(dotGit, "utf8").match(/gitdir:\s*(.+)/)
    if (!match) return undefined
    const raw = match[1]!.trim()
    const gitdir = realpathSync(raw.startsWith("/") ? raw : `${dir}/${raw}`)
    const worktreeSuffix = gitdir.match(/^(.*)\/\.git\/worktrees\/[^/]+$/)
    return worktreeSuffix ? `${worktreeSuffix[1]}/.git` : gitdir
  } catch {
    return undefined
  }
}

export function commonDirFrom(startDir: string): string | undefined {
  let dir = startDir
  for (let depth = 0; depth < 64; depth++) {
    const found = commonDirAt(dir)
    if (found) return found
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

export function resolveRepoCommonDir(cwd?: string): string | undefined {
  const override = process.env.PANDAOPS_REPO_ROOT
  if (override) return commonDirFrom(override)
  return commonDirFrom(cwd ?? process.cwd())
}

function hasDotGit(dir: string): boolean {
  try {
    statSync(`${dir}/.git`)
    return true
  } catch {
    return false
  }
}

function readGitDirPointer(dir: string): string | undefined {
  const dotGit = `${dir}/.git`
  try {
    if (statSync(dotGit).isDirectory()) return undefined
    const match = readFileSync(dotGit, "utf8").match(/gitdir:\s*(.+)/)
    if (!match) return undefined
    const value = match[1]!.trim()
    return realpathSync(value.startsWith("/") ? value : `${dir}/${value}`)
  } catch {
    return undefined
  }
}

function managedByThisRepo(dir: string, repoCommonDir: string): boolean {
  const raw = readGitDirPointer(dir)
  if (!raw) return false
  return raw === repoCommonDir || raw.startsWith(`${repoCommonDir}/`)
}

export function insideRepoCheckout(candidate: string, cwd?: string): boolean {
  const repoCommonDir = resolveRepoCommonDir(cwd)
  if (!repoCommonDir) return false
  const resolved = realPath(candidate, cwd)
  if (!resolved.startsWith("/") || resolved.includes("/../")) return false

  let dir = dirname(resolved)
  for (let depth = 0; depth < 64; depth++) {
    if (commonDirAt(dir) === repoCommonDir) return true
    if (hasDotGit(dir) && !managedByThisRepo(dir, repoCommonDir)) return false
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return false
}

export function repoScoped(fragment: string, cwd?: string): string {
  const repoCommonDir = resolveRepoCommonDir(cwd)
  const root = repoCommonDir ? dirname(repoCommonDir) : ""
  return root ? normalizeLexically(`${root}/${fragment}`) : ""
}

export function pathAllowlisted(
  candidate: string,
  allowlist: string[],
  cwd?: string,
): boolean {
  if (allowlist.length === 0) return false
  if (!insideRepoCheckout(candidate, cwd)) return false
  const resolved = realPath(candidate, cwd)
  return allowlist.some((fragment) => {
    const isTree = fragment.endsWith("/")
    if (isTree) {
      const dir = fragment.slice(0, -1)
      const scoped = repoScoped(dir, cwd)
      if (scoped && (resolved === scoped || resolved.startsWith(`${scoped}/`))) return true
      return resolved.endsWith(`/${dir}`) || resolved.includes(`/${dir}/`)
    }
    return resolved.endsWith(`/${fragment}`) || resolved.includes(`/${fragment}/`)
  })
}

export function globMatch(value: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "\u0000")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\u0000/g, ".*")
  // Allow `*` in path-rule patterns like `*credentials*` or `*.env` to match full paths too
  const reStr = pattern.includes("/") ? `^${escaped}$` : `^${escaped.replace(/\[\^\/\]\*/g, ".*")}$`
  return new RegExp(reStr).test(value)
}

function fileCandidates(candidate: string, cwd?: string): string[] {
  const normalized = candidate.replace(/\\/g, "/")
  const base = posix.basename(normalized)
  const results = new Set<string>([normalized, base])
  const resolved = realPath(candidate, cwd)
  results.add(resolved)
  results.add(posix.basename(resolved))

  const repoCommonDir = resolveRepoCommonDir(cwd)
  if (repoCommonDir) {
    const root = dirname(repoCommonDir)
    if (resolved.startsWith(`${root}/`)) {
      results.add(resolved.slice(root.length + 1))
    }
  }
  if (cwd) {
    const cwdNorm = normalizeLexically(cwd)
    if (resolved.startsWith(`${cwdNorm}/`)) {
      results.add(resolved.slice(cwdNorm.length + 1))
    }
  }
  return Array.from(results)
}

const EFFECT_RANK: Record<DecisionEffect, number> = { allow: 0, ask: 1, deny: 2 }

export function evaluateFile(
  action: "read" | "edit",
  candidate: string,
  policy: SafetyPolicy,
  cwd?: string,
): RuleMatch | undefined {
  if (!candidate) return undefined
  if (/\.env\.example$/i.test(candidate)) return undefined

  const normalized = normalizePath(candidate)
  for (const rule of policy.paths.hardDenyPatterns) {
    if (new RegExp(rule.pattern, rule.flags ?? "").test(normalized)) {
      return {
        effect: "deny",
        ruleId: rule.id,
        reason: `${rule.reason} access denied`,
      }
    }
  }

  if (!pathAllowlisted(candidate, policy.paths.repoAllowlist, cwd)) {
    for (const rule of policy.paths.secretNamePatterns) {
      if (new RegExp(rule.pattern, rule.flags ?? "").test(candidate)) {
        return {
          effect: "deny",
          ruleId: rule.id,
          reason: `${rule.reason} access denied`,
        }
      }
    }
  }

  const candidates = fileCandidates(candidate, cwd)
  let best: RuleMatch | undefined
  for (const rule of policy.paths.rules) {
    if (rule.action !== action) continue
    if (candidates.some((item) => globMatch(item, rule.resource))) {
      if (!best || EFFECT_RANK[rule.effect] > EFFECT_RANK[best.effect]) {
        best = {
          effect: rule.effect,
          ruleId: `path-rule:${rule.resource}`,
          reason: rule.reason ? `${rule.reason} (${rule.resource})` : `${rule.action} ${rule.resource}`,
        }
      }
    }
  }

  if (best && best.effect !== "allow") return best
  return undefined
}
