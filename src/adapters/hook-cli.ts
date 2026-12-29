// SPDX-License-Identifier: Apache-2.0
import { recordAuditSync } from "../audit.ts"
import { checkTool, scanSecretShapes } from "../engine.ts"
import { loadEffectivePolicy } from "../policy.ts"
import type { SafetyPolicy } from "../types.ts"

export type HookHarness = "agy" | "claude-codex"

const AGY_TOOLS = new Set([
  "run_command",
  "read_file",
  "edit_file",
  "write_file",
  "view_file",
  "grep_search",
  "find_by_name",
  "list_dir",
  "call_mcp_tool",
  "read_resource",
])

function detectHarness(payload: Record<string, unknown>): HookHarness {
  if (payload.toolCall && typeof payload.toolCall === "object") return "agy"
  const name = String(payload.tool_name ?? "")
  if (AGY_TOOLS.has(name)) return "agy"
  return "claude-codex"
}

function detectHarnessFromRaw(rawStdin: string): HookHarness | undefined {
  if (/"toolCall"\s*:/.test(rawStdin)) return "agy"
  if (
    /"(?:run_command|read_file|edit_file|write_file|view_file|grep_search|find_by_name|call_mcp_tool)"/.test(
      rawStdin,
    )
  ) {
    return "agy"
  }
  if (/"(?:Bash|Read|Edit|Write|MultiEdit|Grep|Glob)"/.test(rawStdin) || /"tool_input"\s*:/.test(rawStdin)) {
    return "claude-codex"
  }
  return undefined
}

function formatParseErrorResponse(
  phase: "pre-tool" | "post-tool",
  harness: HookHarness | undefined,
  reason: string,
): string {
  if (phase === "pre-tool") {
    if (harness === "agy") {
      return JSON.stringify({ decision: "deny", reason })
    }
    if (harness === "claude-codex") {
      return JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: reason,
        },
      })
    }
    return JSON.stringify({
      decision: "deny",
      reason,
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    })
  }
  if (harness === "agy") {
    return JSON.stringify({ overwriteResult: reason })
  }
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PostToolUse",
      additionalContext: reason,
    },
  })
}

function extractToolInfo(payload: Record<string, unknown>): {
  toolName: string
  toolInput: Record<string, unknown>
  cwd?: string
} {
  if (payload.toolCall && typeof payload.toolCall === "object") {
    const tc = payload.toolCall as Record<string, unknown>
    return {
      toolName: String(tc.name ?? ""),
      toolInput: ((tc.args ?? {}) as Record<string, unknown>),
      cwd: typeof payload.cwd === "string" && payload.cwd ? payload.cwd : undefined,
    }
  }
  return {
    toolName: String(payload.tool_name ?? ""),
    toolInput: ((payload.tool_input ?? payload.input ?? {}) as Record<string, unknown>),
    cwd: typeof payload.cwd === "string" && payload.cwd ? payload.cwd : undefined,
  }
}

function extractOutputText(payload: Record<string, unknown>): string {
  for (const key of ["tool_response", "tool_output", "output", "result", "stdout", "content"]) {
    const val = payload[key]
    if (typeof val === "string" && val) return val
    if (val && typeof val === "object") {
      const serialized = JSON.stringify(val)
      if (serialized && serialized !== "{}") return serialized
    }
  }
  return ""
}

export function handleHookPayload(
  phase: "pre-tool" | "post-tool",
  rawStdin: string,
  overridePolicy?: SafetyPolicy,
  opts?: { harness?: HookHarness },
): { stdout: string; exitCode: number } {
  const trimmed = rawStdin.trim()
  let parsed: unknown
  let parseFailed = trimmed.length === 0
  if (!parseFailed) {
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      parseFailed = true
    }
  }
  if (parseFailed || typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    const resolvedHarness = opts?.harness ?? detectHarnessFromRaw(rawStdin)
    const reason = "[pandaops.safety] Failed to parse hook payload JSON (fail-closed)"
    try {
      recordAuditSync(
        {
          harness: resolvedHarness ?? "unknown",
          event: phase === "pre-tool" ? "PreToolUse" : "PostToolUse",
          decision: phase === "pre-tool" ? "deny" : "warn",
          ruleId: "hook-payload-parse-error",
          reason: "Failed to parse hook payload JSON",
          inputLength: rawStdin.length,
        },
        overridePolicy ?? loadEffectivePolicy(),
      )
    } catch {
      // Best-effort audit: never allow audit/policy errors to prevent returning the fail-closed envelope.
    }
    return {
      stdout: formatParseErrorResponse(phase, resolvedHarness, reason),
      exitCode: 0,
    }
  }

  const payload = parsed as Record<string, unknown>
  const harness = opts?.harness ?? detectHarness(payload)
  const { toolName, toolInput, cwd } = extractToolInfo(payload)
  const policy = overridePolicy ?? loadEffectivePolicy(cwd)

  if (phase === "pre-tool") {
    const match = checkTool(toolName, toolInput, { cwd, policy })
    if (!match || match.effect === "allow") {
      if (harness === "agy") {
        return { stdout: JSON.stringify({ decision: "allow" }), exitCode: 0 }
      }
      return { stdout: "", exitCode: 0 }
    }

    const hintSuffix = match.hint ? ` (use: ${match.hint})` : ""
    const fullReason =
      match.effect === "ask"
        ? `[pandaops.safety] Requires confirmation: ${match.reason}${hintSuffix}`
        : `[pandaops.safety] ${match.reason}${hintSuffix}`

    recordAuditSync(
      {
        harness,
        event: "PreToolUse",
        decision: match.effect,
        ruleId: match.ruleId,
        reason: match.reason,
        inputLength: JSON.stringify(toolInput).length,
      },
      policy,
    )

    if (harness === "agy") {
      return {
        stdout: JSON.stringify({ decision: match.effect, reason: fullReason }),
        exitCode: 0,
      }
    }

    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: match.effect,
          permissionDecisionReason: fullReason,
        },
      }),
      exitCode: 0,
    }
  }

  // post-tool: value-free shape detection only (never echoes matched secret text)
  const outputText = extractOutputText(payload)
  const hits = scanSecretShapes(outputText, policy)
  if (hits.length === 0) {
    if (harness === "agy") {
      return { stdout: JSON.stringify({}), exitCode: 0 }
    }
    return { stdout: "", exitCode: 0 }
  }

  recordAuditSync(
    {
      harness,
      event: "PostToolUse",
      decision: "warn",
      ruleId: hits.map((h) => h.id).join(","),
      reason: `detected ${hits.length} secret shape(s)`,
      inputLength: outputText.length,
    },
    policy,
  )

  const summary = hits.map((h) => `${h.id}@${h.offset}:${h.length}`).join(", ")
  const msg = `[pandaops.safety] Potential secret shape(s) in tool output (${summary}). Never echo or persist raw credentials.`

  if (harness === "agy") {
    return { stdout: JSON.stringify({ overwriteResult: msg }), exitCode: 0 }
  }

  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PostToolUse",
        additionalContext: msg,
      },
    }),
    exitCode: 0,
  }
}
