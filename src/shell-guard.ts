// SPDX-License-Identifier: Apache-2.0
import { realpathSync } from "node:fs"
import { basename } from "node:path"
import { credentialStoreReason, envDumpReason } from "./credential-store.ts"
import { globMatch } from "./path-guard.ts"
import { stripProseCommandArgs, stripProseHeredocs } from "./shell-parser.ts"
import type { RuleMatch, SafetyPolicy } from "./types.ts"

const METADATA_VERBS = new Set(["stat", "chmod", "ls", "dir", "readlink", "realpath"])
const METADATA_WRAPPERS = new Set(["sudo", "command", "env", "nohup", "nice", "time", "builtin"])
const CONTENT_VERBS =
  /\b(?:cat|head|tail|less|more|grep|egrep|fgrep|rg|ag|awk|sed|cut|tr|xxd|od|hexdump|strings|base64|md5|md5sum|sha1sum|sha256sum|shasum|openssl|diff|cmp|file|python3?|perl|node|ruby|php|source|eval|exec|tar|zip|unzip|cp|scp|rsync|curl|wget|nc|ncat|socat|tree|du|find|sqlite3|jq|yq)\b/

export function isMetadataOnly(command: string): boolean {
  if (/\$\(|`/.test(command)) return false
  if (/[<>]/.test(command)) return false
  if (CONTENT_VERBS.test(command)) return false
  const segments = command
    .split(/[;&|\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (segments.length === 0) return false
  return segments.every((segment) => {
    const words = segment.split(/\s+/).filter(Boolean)
    while (words.length > 1 && METADATA_WRAPPERS.has(words[0]!.replace(/^.*\//, ""))) {
      words.shift()
    }
    const verb = words[0]?.replace(/^.*\//, "")
    return verb !== undefined && METADATA_VERBS.has(verb)
  })
}

function isRepoExempt(cwd: string | undefined, exemptRepos: string[]): boolean {
  if (!cwd || exemptRepos.length === 0) return false
  let resolved = cwd
  try {
    resolved = realpathSync(cwd)
  } catch {
    // keep cwd as-is
  }
  return exemptRepos.some((prefix) => resolved === prefix || resolved.startsWith(`${prefix}/`))
}

export function pushesToProtectedBranch(
  command: string,
  policy: SafetyPolicy,
  cwd?: string,
): boolean {
  if (isRepoExempt(cwd, policy.shell.exemptRepos)) return false
  if (policy.shell.allowMainPushEnvOverride && /(?:^|\s)ALLOW_MAIN_PUSH=1(?:\s|$)/.test(command)) {
    return false
  }
  const protectedSet = new Set(policy.shell.protectedBranches)
  const mirrorRe = policy.shell.mirrorRemotePattern
    ? new RegExp(policy.shell.mirrorRemotePattern, "i")
    : undefined

  for (const segment of command.split(/[;&|\n]+/)) {
    const push = segment.match(/\bgit\s+(?:-C\s+\S+\s+)?push\b([\s\S]*)$/i)
    if (!push) continue
    let rest = push[1]!.split(/[<>&]/)[0]!
    rest = rest.replace(/(?:^|\s)--?[A-Za-z][\w-]*(?:=[^\s]+)?/g, " ")
    const tokens = rest.trim().split(/\s+/).filter(Boolean)
    if (tokens.length > 0 && mirrorRe && mirrorRe.test(tokens[0]!)) continue
    for (const token of tokens) {
      const dest = token.includes(":") ? token.slice(token.lastIndexOf(":") + 1) : token
      const bare = dest.replace(/^refs\/heads\//, "").replace(/^refs\/remotes\/[^/]+\//, "").replace(/^\+/, "")
      if (protectedSet.has(bare)) return true
    }
  }
  return false
}

export function forcePushReason(command: string, policy: SafetyPolicy): string | undefined {
  if (policy.shell.forcePushMode === "allow-inline-override" && /(?:^|\s)FORCE_PUSH=YES(?:\s|$)/.test(command)) {
    return undefined
  }
  for (const segment of command.split(/[;&|\n]+/)) {
    const push = segment.match(/\bgit\s+(?:-C\s+\S+\s+)?push\b([\s\S]*)$/i)
    if (!push) continue
    const rest = push[1]!.split(/[<>&]/)[0]!
    if (/(?:^|\s)(?:--force(?:-with-lease|-if-includes)?|-[A-Za-z]*f[A-Za-z]*)(?:\s|$|=)/.test(rest)) {
      return "force push"
    }
    const tokens = rest.trim().split(/\s+/).filter(Boolean)
    if (tokens.some((tok) => !tok.startsWith("-") && (tok.startsWith("+") || tok.includes(":+")))) {
      return "force push refspec"
    }
  }
  return undefined
}

const ARGV_TOKEN_RE = /\b(?:glpat-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b/

function isSelfRefRead(command: string, policy: SafetyPolicy): boolean {
  const allow = policy.shell.argvTokenSelfRefAllowlist ?? []
  if (allow.length === 0) return false
  if (!/^\s*(?:cat|tail|head|less|more|grep|rg|awk|sed|wc|file|stat|view|bat)\b/.test(command)) {
    return false
  }
  return allow.some((pat) => new RegExp(pat, "i").test(command))
}

const DEFAULT_SLEEP_POLL_RE = /\b(?:while|until|for)\b[^\n]*\bsleep\b/i
const PIPELINE_MUTATION_RE = /pipelines?\/[0-9]+\/(?:cancel|retry)\b/gi
const PIPELINE_TRIGGER_RE = /projects\/[^/\s"'?]+\/pipeline(?=\?|\s|$|["'])/gi
const EXPLICIT_POST_RE = /(?:-X\s*POST|--request(?:=|\s+)POST)\b/i

function matchesStandaloneWaiter(command: string, waiter: string): boolean {
  if (/[;&|\n]/.test(command)) return false
  const waiterName = basename(waiter)
  const matched = command.includes(waiter)
    ? waiter
    : waiterName && new RegExp(`(?:^|\\s)${waiterName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:\\s|$)`).test(command)
      ? waiterName
      : ""
  if (!matched) return false
  return !/(?:curl|wget|glab|gitlab|pipeline\s+status)/i.test(command.replaceAll(matched, ""))
}

function pipelinePollReason(command: string, policy: SafetyPolicy): string | undefined {
  if (!policy.shell.pipelinePolling.enabled) return undefined
  const waiter = policy.shell.pipelinePolling.canonicalWaiter
  if (waiter && matchesStandaloneWaiter(command, waiter)) {
    return undefined
  }
  let scrubbed = command.replace(PIPELINE_MUTATION_RE, "<mutation>")
  if (DEFAULT_SLEEP_POLL_RE.test(scrubbed)) {
    return "pipeline polling loop"
  }
  if (EXPLICIT_POST_RE.test(command)) {
    scrubbed = scrubbed.replace(PIPELINE_TRIGGER_RE, "<trigger>")
  }
  for (const pat of policy.shell.pipelinePolling.extraPatterns ?? []) {
    if (new RegExp(pat, "i").test(scrubbed)) {
      return "pipeline polling (use canonical waiter)"
    }
  }
  return undefined
}

export function evaluateShell(
  command: string,
  policy: SafetyPolicy,
  cwd?: string,
): RuleMatch | undefined {
  const cleaned = stripProseHeredocs(command)

  if (pushesToProtectedBranch(cleaned, policy, cwd)) {
    return { effect: "deny", ruleId: "protected-branch-push", reason: "protected branch push" }
  }
  const forceReason = forcePushReason(cleaned, policy)
  if (forceReason) {
    return { effect: "deny", ruleId: "force-push", reason: forceReason }
  }

  // Credential-store and env-dump checks MUST run BEFORE metadata-only exemption.
  const storeReason = credentialStoreReason(cleaned, policy)
  if (storeReason) {
    return { effect: "deny", ruleId: "credential-store", reason: storeReason }
  }
  const dumpReason = envDumpReason(cleaned, policy)
  if (dumpReason) {
    return { effect: "deny", ruleId: "env-dump", reason: dumpReason }
  }

  if (policy.shell.blockArgvTokens && ARGV_TOKEN_RE.test(cleaned) && !isSelfRefRead(cleaned, policy)) {
    return {
      effect: "deny",
      ruleId: "argv-literal-token",
      reason: "literal secret token in command arguments",
    }
  }

  if (isMetadataOnly(cleaned)) {
    return undefined
  }

  const proseStripped = stripProseCommandArgs(cleaned)

  const pollReason = pipelinePollReason(proseStripped, policy)
  if (pollReason) {
    return {
      effect: "deny",
      ruleId: "pipeline-polling",
      reason: pollReason,
      hint: policy.shell.pipelinePolling.canonicalWaiter,
    }
  }

  for (const rule of policy.shell.denyPatterns) {
    const re = new RegExp(rule.pattern, rule.flags ?? "")
    if (re.test(proseStripped)) {
      return {
        effect: "deny",
        ruleId: rule.id,
        reason: rule.reason,
        hint: rule.hint,
      }
    }
  }

  for (const rule of policy.paths.rules) {
    if (rule.action === "shell" && globMatch(proseStripped, rule.resource)) {
      return {
        effect: rule.effect,
        ruleId: `shell-rule:${rule.resource}`,
        reason: rule.reason ?? `shell rule (${rule.resource})`,
      }
    }
  }

  return undefined
}
