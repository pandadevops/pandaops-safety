// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import type { PolicyOverlay, SafetyPolicy } from "./types.ts"

const DEFAULT_POLICY_URL = new URL("../presets/default.json", import.meta.url)

export function loadDefaultPolicy(): SafetyPolicy {
  return JSON.parse(readFileSync(DEFAULT_POLICY_URL, "utf8")) as SafetyPolicy
}

function readJsonOverlay(filePath: string): PolicyOverlay | undefined {
  if (!existsSync(filePath)) return undefined
  const raw = readFileSync(filePath, "utf8")
  return JSON.parse(raw) as PolicyOverlay
}

export function findRepoPolicyPath(cwd: string): string | undefined {
  let dir = cwd
  for (let depth = 0; depth < 40; depth++) {
    for (const rel of [".agents/safety-policy.json", ".safety.json"]) {
      const candidate = join(dir, rel)
      if (existsSync(candidate)) return candidate
    }
    if (existsSync(join(dir, ".git"))) break
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

export function userPolicyPath(homeDir?: string): string {
  const override = process.env.PANDAOPS_SAFETY_POLICY
  if (override) return override
  const home = homeDir ?? process.env.HOME ?? ""
  const xdg = process.env.XDG_CONFIG_HOME || join(home, ".config")
  return join(xdg, "pandaops-safety", "policy.json")
}

function dedupeStrings(base: string[], extra?: string[]): string[] {
  if (!extra || extra.length === 0) return [...base]
  return Array.from(new Set([...base, ...extra]))
}

export function mergePolicy(
  base: SafetyPolicy,
  overlay: PolicyOverlay,
  scope: "user" | "repo",
): SafetyPolicy {
  const s = overlay.shell ?? {}
  const p = overlay.paths ?? {}
  const r = overlay.redaction ?? {}

  // Fail-closed monotonic merge: repo overlays cannot weaken built-in
  // credential-store guards, env-dump guards, argv-token blocks, or redaction.
  const allowUserWeakening = scope === "user"

  return {
    schemaVersion: 1,
    auditLogPath: allowUserWeakening ? (overlay.auditLogPath ?? base.auditLogPath) : base.auditLogPath,
    refusalHint: overlay.refusalHint ?? base.refusalHint,
    shell: {
      denyPatterns: [...base.shell.denyPatterns, ...(s.denyPatterns ?? [])],
      protectedBranches: dedupeStrings(base.shell.protectedBranches, s.protectedBranches),
      exemptRepos: allowUserWeakening
        ? dedupeStrings(base.shell.exemptRepos, s.exemptRepos)
        : base.shell.exemptRepos,
      mirrorRemotePattern: s.mirrorRemotePattern ?? base.shell.mirrorRemotePattern,
      allowMainPushEnvOverride: allowUserWeakening
        ? (s.allowMainPushEnvOverride ?? base.shell.allowMainPushEnvOverride)
        : base.shell.allowMainPushEnvOverride,
      forcePushMode: allowUserWeakening
        ? (s.forcePushMode ?? base.shell.forcePushMode)
        : base.shell.forcePushMode,
      blockArgvTokens: allowUserWeakening
        ? (s.blockArgvTokens ?? base.shell.blockArgvTokens)
        : base.shell.blockArgvTokens,
      argvTokenSelfRefAllowlist: dedupeStrings(
        base.shell.argvTokenSelfRefAllowlist ?? [],
        s.argvTokenSelfRefAllowlist,
      ),
      blockEnvDumps: allowUserWeakening
        ? (s.blockEnvDumps ?? base.shell.blockEnvDumps)
        : base.shell.blockEnvDumps,
      allowLeakOkOverride: allowUserWeakening
        ? (s.allowLeakOkOverride ?? base.shell.allowLeakOkOverride)
        : base.shell.allowLeakOkOverride,
      credentialStores: {
        enabled: allowUserWeakening
          ? (s.credentialStores?.enabled ?? base.shell.credentialStores.enabled)
          : base.shell.credentialStores.enabled,
        extraSafeSecuritySubcommands: dedupeStrings(
          base.shell.credentialStores.extraSafeSecuritySubcommands ?? [],
          s.credentialStores?.extraSafeSecuritySubcommands,
        ),
      },
      pipelinePolling: {
        enabled: allowUserWeakening
          ? (s.pipelinePolling?.enabled ?? base.shell.pipelinePolling.enabled)
          : base.shell.pipelinePolling.enabled,
        canonicalWaiter: s.pipelinePolling?.canonicalWaiter ?? base.shell.pipelinePolling.canonicalWaiter,
        extraPatterns: dedupeStrings(
          base.shell.pipelinePolling.extraPatterns ?? [],
          s.pipelinePolling?.extraPatterns,
        ),
      },
    },
    paths: {
      hardDenyPatterns: [...base.paths.hardDenyPatterns, ...(p.hardDenyPatterns ?? [])],
      secretNamePatterns: [...base.paths.secretNamePatterns, ...(p.secretNamePatterns ?? [])],
      repoAllowlist: dedupeStrings(base.paths.repoAllowlist, p.repoAllowlist),
      rules: [...base.paths.rules, ...(p.rules ?? [])],
    },
    redaction: {
      enabled: allowUserWeakening ? (r.enabled ?? base.redaction.enabled) : base.redaction.enabled,
      keychainDumpBackstop: allowUserWeakening
        ? (r.keychainDumpBackstop ?? base.redaction.keychainDumpBackstop)
        : base.redaction.keychainDumpBackstop,
      patterns: [...base.redaction.patterns, ...(r.patterns ?? [])],
    },
  }
}

export function loadEffectivePolicy(cwd?: string, homeDir?: string): SafetyPolicy {
  let policy = loadDefaultPolicy()

  const userPath = userPolicyPath(homeDir)
  const userOverlay = readJsonOverlay(userPath)
  if (userOverlay) {
    policy = mergePolicy(policy, userOverlay, "user")
  }

  const workDir = cwd ?? process.cwd()
  const repoPath = findRepoPolicyPath(workDir)
  if (repoPath) {
    const repoOverlay = readJsonOverlay(repoPath)
    if (repoOverlay) {
      policy = mergePolicy(policy, repoOverlay, "repo")
    }
  }

  return policy
}
