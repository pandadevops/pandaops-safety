// SPDX-License-Identifier: Apache-2.0
import type { SafetyPolicy, SecretShapeHit } from "./types.ts"

export const KEYCHAIN_DUMP_SHAPE =
  /(?:^|\n)[ \t]*keychain:[ \t]*"[^"]+"(?:.|\n)*?(?:^|\n)[ \t]*attributes:[ \t]*(?:\r?\n|$)/

export function keychainDumpRefusal(policy: SafetyPolicy): string {
  const hint =
    policy.refusalHint ??
    "Use your secret manager's value-free injection path instead of printing secrets."
  return (
    "[pandaops.safety] keychain dump removed — it enumerates every stored secret, " +
    `and a filtered or piped variant exfiltrates exactly the same. ${hint}`
  )
}

export function detectSecretShapeHits(text: string, policy: SafetyPolicy): SecretShapeHit[] {
  if (!policy.redaction.enabled || !text) return []
  const hits: SecretShapeHit[] = []
  if (policy.redaction.keychainDumpBackstop) {
    const m = KEYCHAIN_DUMP_SHAPE.exec(text)
    if (m) {
      hits.push({ id: "keychain-dump", offset: m.index, length: m[0].length })
    }
  }
  for (const pat of policy.redaction.patterns) {
    const flags = pat.flags?.includes("g") ? pat.flags : `${pat.flags ?? ""}g`
    const re = new RegExp(pat.pattern, flags)
    let match: RegExpExecArray | null
    while ((match = re.exec(text)) !== null) {
      hits.push({ id: pat.id, offset: match.index, length: match[0].length })
      if (match[0].length === 0) re.lastIndex++
    }
  }
  return hits
}

export function redact(value: unknown, policy: SafetyPolicy): unknown {
  if (!policy.redaction.enabled) return value
  if (typeof value === "string") {
    if (policy.redaction.keychainDumpBackstop && KEYCHAIN_DUMP_SHAPE.test(value)) {
      return keychainDumpRefusal(policy)
    }
    let out = value
    for (const pat of policy.redaction.patterns) {
      const flags = pat.flags?.includes("g") ? pat.flags : `${pat.flags ?? ""}g`
      out = out.replace(new RegExp(pat.pattern, flags), "[REDACTED]")
    }
    return out
  }
  if (Array.isArray(value)) return value.map((item) => redact(item, policy))
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, redact(v, policy)]),
    )
  }
  return value
}

export function scrubInPlace(node: unknown, policy: SafetyPolicy): boolean {
  if (!policy.redaction.enabled || !node || typeof node !== "object") return false
  let changed = false
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const item = node[i]
      if (typeof item === "string") {
        const next = redact(item, policy)
        if (next !== item) {
          node[i] = next
          changed = true
        }
      } else if (item && typeof item === "object") {
        if (scrubInPlace(item, policy)) changed = true
      }
    }
    return changed
  }
  const obj = node as Record<string, unknown>
  for (const key of Object.keys(obj)) {
    const val = obj[key]
    if (typeof val === "string") {
      const next = redact(val, policy)
      if (next !== val) {
        obj[key] = next
        changed = true
      }
    } else if (val && typeof val === "object") {
      if (scrubInPlace(val, policy)) changed = true
    }
  }
  return changed
}
