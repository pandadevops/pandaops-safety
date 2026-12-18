// SPDX-License-Identifier: Apache-2.0
import {
  collectInvocations,
  splitSegments,
  substitutionBodies,
  tokenizeShell,
  type Invocation,
  type Word,
} from "./shell-parser.ts"
import type { SafetyPolicy } from "./types.ts"

export const CREDENTIAL_STORES = new Set(["security", "pass", "rbw", "op", "bw", "gopass"])
export const STORE_VALUE_VERBS = new Set([
  "get", "cat", "show", "read", "export", "dump", "print", "fetch", "unclip",
])

export const SECURITY_SAFE_SUBCOMMANDS = new Set([
  "help", "list-keychains", "list-keychain", "list-keychain-info",
  "list-keychains-info", "default-keychain", "list-smartcards",
  "list-trusted-certifiers",
  "find-certificate", "find-identity", "verify-cert", "create-keychain",
  "add-generic-password", "add-internet-password", "add-certificate",
  "delete-generic-password", "delete-internet-password", "set-keychain-settings",
])

export const VALUE_EMITTING_FLAGS = /^-[A-Za-z]*[gwG]|^-{1,2}(?:password|print|stdin|data|value)$/i

function securityReason(args: Word[], extraSafe: Set<string>): string | undefined {
  const sub = args[0]
  if (!sub) return undefined
  if (sub.substituted) return "unresolved `security` subcommand via expansion (fail-closed)"
  const name = sub.text

  if (name === "dump-keychain") return "keychain dump — enumerates every stored secret"
  if (name === "export") return "keychain export — writes out stored item material"
  if (name === "cms") {
    if (args.some((a) => /^-[A-Za-z]*[DE]$/.test(a.text) || a.text === "--decode")) {
      return "`security cms` decode — decrypts a message to stdout"
    }
    return undefined
  }
  if (name === "find-generic-password" || name === "find-internet-password" || name === "find-certificate") {
    const emitter = args.find((a) => VALUE_EMITTING_FLAGS.test(a.text))
    if (emitter) return `${name} ${emitter.text} — prints the stored secret`
    return undefined
  }
  if (SECURITY_SAFE_SUBCOMMANDS.has(name) || extraSafe.has(name)) return undefined
  return `security ${name} — not on the value-free allowlist (fail-closed)`
}

export function storeReason(invocation: Invocation, policy?: SafetyPolicy): string | undefined {
  const { binary, args } = invocation
  const extraSafe = new Set(policy?.shell.credentialStores.extraSafeSecuritySubcommands ?? [])
  if (binary === "security") return securityReason(args, extraSafe)
  if (CREDENTIAL_STORES.has(binary)) {
    const verb = args[0]
    if (!verb) return undefined
    if (verb.substituted) return `unresolved ${binary} command via expansion (fail-closed)`
    if (STORE_VALUE_VERBS.has(verb.text)) return `${binary} ${verb.text} — prints secret values`
    return undefined
  }
  if (binary === "git" && args[0]?.text === "credential" && args[1]?.text === "fill") {
    return "git credential fill — prints username and password"
  }
  return undefined
}

export function credentialStoreReason(command: string, policy?: SafetyPolicy, depth = 0): string | undefined {
  if (policy && !policy.shell.credentialStores.enabled) return undefined
  const invocations: Invocation[] = []
  for (const segment of splitSegments(command)) {
    collectInvocations(tokenizeShell(segment), invocations)
  }
  for (const invocation of invocations) {
    const reason = storeReason(invocation, policy)
    if (reason) return reason
  }
  if (depth < 4) {
    for (const body of substitutionBodies(command)) {
      const reason = credentialStoreReason(body, policy, depth + 1)
      if (reason) return reason
    }
  }
  return undefined
}

const XTRACE_RE = /(?:^|[;&|\s])(?:set\s+-x|setopt\s+xtrace|SHELLOPTS=[^\s]*xtrace)\b/
const PHONEBOOK_ENV_RE = /\bphonebook\s+use\s+\S+\s+--\s+(?:env|printenv|set)\b/
const DOCKER_ENV_RE = /\bdocker\s+inspect\b[^\n]*\.Config\.Env\b/i
const PRINTENV_SAFE_KEY_ONLY_RE =
  /^\s*printenv\s*\|\s*(?:awk\s+-F=\s*['"]\{print\s+\$1\}['"]|cut\s+-d=\s*-f1)\s*$/
const PRINTENV_INVOCATION_RE = /(?:^|[;&|\s])printenv\b/
const BARE_ENV_DUMP_RE =
  /(?:^|[;&|\s])env\s*(?:\|\s*(?:grep|rg|awk|sed|sort|head|tail|cat|less|more)\b|$|[;&|\n])/

export function envDumpReason(command: string, policy: SafetyPolicy): string | undefined {
  if (!policy.shell.blockEnvDumps) return undefined
  if (policy.shell.allowLeakOkOverride && /#\s*leak-ok\b/.test(command)) return undefined
  if (XTRACE_RE.test(command)) return "shell xtrace risks credential exposure"
  if (PHONEBOOK_ENV_RE.test(command)) return "`phonebook use <key> -- env` exposes injected secret; use `phonebook list`"
  if (DOCKER_ENV_RE.test(command)) return "docker inspect .Config.Env dumps container secrets"
  if (PRINTENV_INVOCATION_RE.test(command) && !PRINTENV_SAFE_KEY_ONLY_RE.test(command)) {
    return "printenv dump risks credential exposure"
  }
  if (BARE_ENV_DUMP_RE.test(command)) return "bare env/printenv dump risks credential exposure"
  return undefined
}
