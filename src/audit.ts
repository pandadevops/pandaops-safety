// SPDX-License-Identifier: Apache-2.0
import { appendFileSync, mkdirSync } from "node:fs"
import { appendFile, mkdir } from "node:fs/promises"
import { dirname, join } from "node:path"
import type { SafetyPolicy } from "./types.ts"

export interface AuditRecord {
  harness: string
  event: string
  decision: string
  ruleId?: string
  reason?: string
  inputLength?: number
}

export function resolveAuditLogPath(policy?: SafetyPolicy): string {
  const envPath = process.env.PANDAOPS_SAFETY_AUDIT_LOG
  if (envPath) return envPath
  if (policy?.auditLogPath) return policy.auditLogPath
  const home = process.env.HOME ?? ""
  const stateHome = process.env.XDG_STATE_HOME || join(home, ".local", "state")
  return join(stateHome, "pandaops-safety", "events.jsonl")
}

function formatLine(entry: AuditRecord): string {
  // Strictly value-free: never persist raw commands, file contents, or secret matches.
  return `${JSON.stringify({
    timestamp: new Date().toISOString(),
    harness: entry.harness,
    event: entry.event,
    decision: entry.decision,
    ruleId: entry.ruleId,
    reason: entry.reason,
    inputLength: entry.inputLength,
  })}\n`
}

export async function recordAuditAsync(entry: AuditRecord, policy?: SafetyPolicy): Promise<void> {
  const logPath = resolveAuditLogPath(policy)
  try {
    await mkdir(dirname(logPath), { recursive: true })
    await appendFile(logPath, formatLine(entry))
  } catch {
    // Safety logging must never prevent enforcement or normal operation.
  }
}

export function recordAuditSync(entry: AuditRecord, policy?: SafetyPolicy): void {
  const logPath = resolveAuditLogPath(policy)
  try {
    mkdirSync(dirname(logPath), { recursive: true })
    appendFileSync(logPath, formatLine(entry))
  } catch {
    // Safety logging must never prevent enforcement or normal operation.
  }
}
