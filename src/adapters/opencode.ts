// SPDX-License-Identifier: Apache-2.0
import { recordAuditAsync } from "../audit.ts"
import { credentialStoreReason, storeReason } from "../credential-store.ts"
import { checkFile, checkShell, redactOutput, scrubOutputInPlace } from "../engine.ts"
import {
  commonDirFrom,
  insideRepoCheckout as insideRepoCheckoutCore,
  normalizePath,
  pathAllowlisted as pathAllowlistedCore,
  realPath as realPathCore,
  repoScoped as repoScopedCore,
  resolveRepoCommonDir,
} from "../path-guard.ts"
import { loadEffectivePolicy } from "../policy.ts"
import { KEYCHAIN_DUMP_SHAPE, keychainDumpRefusal } from "../redact.ts"
import { isMetadataOnly, pushesToProtectedBranch as pushesToProtectedBranchCore } from "../shell-guard.ts"
import { splitSegments, stripProseHeredocs, tokenizeShell } from "../shell-parser.ts"
import type { SafetyPolicy } from "../types.ts"

const FILE_TOOLS = new Set(["read", "edit", "write", "patch"])
const SHELL_TOOLS = new Set(["shell", "bash"])

export interface OpenCodeContext {
  shell: {
    hook: (name: string, callback: (input: { command: string }) => Promise<void>) => Promise<unknown>
  }
  tool: {
    hook: (name: string, callback: (input: any) => Promise<void>) => Promise<unknown>
  }
}

export function createOpenCodePlugin(overridePolicy?: SafetyPolicy) {
  return {
    id: "pandaops.safety",
    async setup(ctx: OpenCodeContext) {
      await ctx.shell.hook("create.before", async (event) => {
        const policy = overridePolicy ?? loadEffectivePolicy(process.cwd())
        const match = checkShell(event.command, { cwd: process.cwd(), policy })
        if (!match || match.effect !== "deny") return
        await recordAuditAsync(
          {
            harness: "opencode",
            event: "shell.create.before",
            decision: match.effect,
            ruleId: match.ruleId,
            reason: match.reason,
            inputLength: event.command.length,
          },
          policy,
        )
        throw new Error(`[pandaops.safety] ${match.reason}`)
      })

      await ctx.tool.hook("execute.before", async (event) => {
        const input = (event.input ?? {}) as Record<string, unknown>
        if (SHELL_TOOLS.has(event.tool)) {
          const command = String(input.command ?? "")
          if (!command) return
          const policy = overridePolicy ?? loadEffectivePolicy(process.cwd())
          const match = checkShell(command, { cwd: process.cwd(), policy })
          if (!match || match.effect !== "deny") return
          await recordAuditAsync(
            {
              harness: "opencode",
              event: "tool.execute.before",
              decision: match.effect,
              ruleId: match.ruleId,
              reason: match.reason,
              inputLength: command.length,
            },
            policy,
          )
          throw new Error(`[pandaops.safety] ${match.reason}`)
        }
        if (!FILE_TOOLS.has(event.tool)) return
        const candidate = String(input.filePath ?? input.path ?? input.target ?? "")
        if (!candidate) return
        const action = event.tool === "read" ? "read" : "edit"
        const policy = overridePolicy ?? loadEffectivePolicy(process.cwd())
        const match = checkFile(action, candidate, { cwd: process.cwd(), policy })
        if (!match || match.effect !== "deny") return
        await recordAuditAsync(
          {
            harness: "opencode",
            event: "tool.execute.before",
            decision: match.effect,
            ruleId: match.ruleId,
            reason: match.reason,
            inputLength: candidate.length,
          },
          policy,
        )
        throw new Error(`[pandaops.safety] ${match.reason}`)
      })

      await ctx.tool.hook("execute.after", async (event) => {
        if (event.status !== "completed") return
        const policy = overridePolicy ?? loadEffectivePolicy(process.cwd())
        if (event.result && typeof event.result === "object") {
          scrubOutputInPlace(event.result, policy)
        } else {
          event.result = redactOutput(event.result, policy)
        }
      })
    },
  }
}

// Legacy compatibility exports for repo security gates (e.g. test_allowlist_anchoring.py).
function compatRoot(): string {
  return process.env.PANDAOPS_REPO_ROOT || process.cwd()
}

const _compatPolicy = loadEffectivePolicy(compatRoot())

export const REPO_COMMON_DIR = resolveRepoCommonDir(compatRoot())
export const SECRET_PATH_ALLOWLIST = _compatPolicy.paths.repoAllowlist
export const HARD_DENY_PATTERNS = _compatPolicy.paths.hardDenyPatterns.map((r) => ({
  pattern: new RegExp(r.pattern, r.flags ?? ""),
  reason: r.reason,
}))
export const SECRET_PATTERNS = _compatPolicy.paths.secretNamePatterns.map(
  (r) => new RegExp(r.pattern, r.flags ?? ""),
)
export const DENY_PATTERNS = _compatPolicy.shell.denyPatterns.map((r) => ({
  pattern: new RegExp(r.pattern, r.flags ?? ""),
  reason: r.reason,
}))
export const SECRET_OUTPUT_PATTERNS = _compatPolicy.redaction.patterns.map(
  (p) => new RegExp(p.pattern, p.flags?.includes("g") ? p.flags : `${p.flags ?? ""}g`),
)
export const KEYCHAIN_DUMP_REFUSAL = keychainDumpRefusal(_compatPolicy)
export { KEYCHAIN_DUMP_SHAPE }

export function pathAllowlisted(candidate: string): boolean {
  return pathAllowlistedCore(candidate, SECRET_PATH_ALLOWLIST, compatRoot())
}

export function hardDenied(candidate: string): string | undefined {
  const normalized = normalizePath(candidate)
  return HARD_DENY_PATTERNS.find(({ pattern }) => pattern.test(normalized))?.reason
}

export function insideRepoCheckout(candidate: string): boolean {
  return insideRepoCheckoutCore(candidate, compatRoot())
}

export function realPath(candidate: string, cwd = compatRoot()): string {
  return realPathCore(candidate, cwd)
}

export function repoScoped(fragment: string, cwd = compatRoot()): string {
  return repoScopedCore(fragment, cwd)
}

export function blocked(command: string) {
  return checkShell(command, { cwd: compatRoot(), policy: _compatPolicy })
}

export function redact(value: unknown): unknown {
  return redactOutput(value, _compatPolicy)
}

export function pushesToProtectedBranch(command: string): boolean {
  return pushesToProtectedBranchCore(command, _compatPolicy, compatRoot())
}

export {
  commonDirFrom,
  credentialStoreReason,
  isMetadataOnly,
  splitSegments,
  storeReason,
  stripProseHeredocs,
  tokenizeShell,
}

export default createOpenCodePlugin()
