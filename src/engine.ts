// SPDX-License-Identifier: Apache-2.0
import { evaluateFile } from "./path-guard.ts"
import { loadEffectivePolicy } from "./policy.ts"
import { detectSecretShapeHits, redact, scrubInPlace } from "./redact.ts"
import { evaluateShell } from "./shell-guard.ts"
import type { EvaluationOptions, RuleMatch, SafetyPolicy, SecretShapeHit } from "./types.ts"

export function checkShell(command: string, opts: EvaluationOptions = {}): RuleMatch | undefined {
  const policy = opts.policy ?? loadEffectivePolicy(opts.cwd)
  return evaluateShell(command, policy, opts.cwd)
}

export function checkFile(
  action: "read" | "edit",
  filePath: string,
  opts: EvaluationOptions = {},
): RuleMatch | undefined {
  const policy = opts.policy ?? loadEffectivePolicy(opts.cwd)
  return evaluateFile(action, filePath, policy, opts.cwd)
}

const READ_TOOLS = new Set([
  "read",
  "read_file",
  "Read",
  "view_file",
  "view_file_outline",
  "view_code_item",
  "NotebookRead",
  "read_resource",
])
const EDIT_TOOLS = new Set([
  "edit",
  "write",
  "patch",
  "edit_file",
  "write_file",
  "Edit",
  "Write",
  "MultiEdit",
  "NotebookEdit",
  "replace_file_content",
  "multi_replace_file_content",
  "write_to_file",
])
const SHELL_TOOLS = new Set(["shell", "bash", "Bash", "run_command", "execute_command", "terminal"])
const SEARCH_PATH_TOOLS = new Set(["Grep", "grep", "grep_search", "list_dir", "LS", "ripgrep"])
const GLOB_TOOLS = new Set(["Glob", "glob", "find_by_name"])

const SEARCH_PATH_KEYS = [
  "path",
  "Path",
  "SearchPath",
  "SearchDirectory",
  "DirectoryPath",
  "filePath",
  "file_path",
  "target",
  "glob",
  "Includes",
]

const MCP_PATH_KEYS = new Set([
  "path",
  "paths",
  "filepath",
  "file_path",
  "filepaths",
  "file_paths",
  "absolutepath",
  "targetfile",
  "target_file",
  "file",
  "files",
  "filename",
  "uri",
  "source",
  "destination",
  "dest",
  "dir",
  "directory",
  "searchpath",
  "searchdirectory",
])

const MCP_SHELL_KEYS = new Set(["command", "commandline", "cmd"])

function normalizePathArg(value: string): string {
  return value.startsWith("file://") ? value.slice("file://".length) : value
}

function pickBestMatch(current: RuleMatch | undefined, candidate: RuleMatch | undefined): RuleMatch | undefined {
  if (!candidate || candidate.effect === "allow") return current
  if (!current) return candidate
  if (current.effect === "deny") return current
  if (candidate.effect === "deny") return candidate
  return current
}

function checkPathValues(
  action: "read" | "edit",
  value: unknown,
  opts: EvaluationOptions,
): RuleMatch | undefined {
  if (typeof value === "string") {
    const normalized = normalizePathArg(value)
    return normalized ? checkFile(action, normalized, opts) : undefined
  }
  if (Array.isArray(value)) {
    let best: RuleMatch | undefined
    for (const item of value) {
      if (typeof item === "string") {
        const normalized = normalizePathArg(item)
        if (normalized) {
          best = pickBestMatch(best, checkFile(action, normalized, opts))
          if (best?.effect === "deny") return best
        }
      }
    }
    return best
  }
  return undefined
}

function scanGenericArgs(
  value: unknown,
  action: "read" | "edit",
  allowShellScan: boolean,
  opts: EvaluationOptions,
  depth = 0,
): RuleMatch | undefined {
  if (depth > 2 || !value || typeof value !== "object") return undefined
  if (Array.isArray(value)) {
    let best: RuleMatch | undefined
    for (const item of value) {
      best = pickBestMatch(best, scanGenericArgs(item, action, allowShellScan, opts, depth + 1))
      if (best?.effect === "deny") return best
    }
    return best
  }

  let best: RuleMatch | undefined
  for (const [key, rawVal] of Object.entries(value as Record<string, unknown>)) {
    const lower = key.toLowerCase()
    if (MCP_PATH_KEYS.has(lower)) {
      best = pickBestMatch(best, checkPathValues(action, rawVal, opts))
      if (best?.effect === "deny") return best
    } else if (allowShellScan && MCP_SHELL_KEYS.has(lower) && typeof rawVal === "string" && rawVal) {
      best = pickBestMatch(best, checkShell(rawVal, opts))
      if (best?.effect === "deny") return best
    } else if (rawVal && typeof rawVal === "object") {
      best = pickBestMatch(best, scanGenericArgs(rawVal, action, allowShellScan, opts, depth + 1))
      if (best?.effect === "deny") return best
    }
  }
  return best
}

export function checkTool(
  toolName: string,
  input: Record<string, unknown>,
  opts: EvaluationOptions = {},
): RuleMatch | undefined {
  if (SHELL_TOOLS.has(toolName)) {
    const cmd = String(input.command ?? input.CommandLine ?? input.cmd ?? "")
    return cmd ? checkShell(cmd, opts) : undefined
  }
  if (READ_TOOLS.has(toolName)) {
    const raw = String(
      input.filePath ??
        input.file_path ??
        input.path ??
        input.Path ??
        input.AbsolutePath ??
        input.File ??
        input.uri ??
        input.Uri ??
        input.target ??
        "",
    )
    const target = normalizePathArg(raw)
    return target ? checkFile("read", target, opts) : undefined
  }
  if (EDIT_TOOLS.has(toolName)) {
    const raw = String(
      input.filePath ??
        input.file_path ??
        input.path ??
        input.Path ??
        input.TargetFile ??
        input.AbsolutePath ??
        input.notebook_path ??
        input.target ??
        "",
    )
    const target = normalizePathArg(raw)
    return target ? checkFile("edit", target, opts) : undefined
  }
  if (SEARCH_PATH_TOOLS.has(toolName) || GLOB_TOOLS.has(toolName)) {
    const keys = GLOB_TOOLS.has(toolName) ? [...SEARCH_PATH_KEYS, "pattern", "Pattern"] : SEARCH_PATH_KEYS
    let best: RuleMatch | undefined
    for (const key of keys) {
      if (input[key] !== undefined) {
        best = pickBestMatch(best, checkPathValues("read", input[key], opts))
        if (best?.effect === "deny") return best
      }
    }
    return best
  }

  const effectiveName =
    toolName === "call_mcp_tool" ? String(input.ToolName ?? input.toolName ?? toolName) : toolName
  const action: "read" | "edit" = /(?:write|edit|patch|delete|remove|save|create|update|put|set)/i.test(effectiveName)
    ? "edit"
    : "read"
  const isMcp = toolName.startsWith("mcp__") || toolName === "call_mcp_tool"
  const allowShellScan = isMcp || /(?:exec|shell|bash|run|terminal)/i.test(effectiveName)

  let best: RuleMatch | undefined
  if (toolName === "call_mcp_tool" && input.Arguments && typeof input.Arguments === "object") {
    best = pickBestMatch(best, scanGenericArgs(input.Arguments, action, allowShellScan, opts, 0))
    if (best?.effect === "deny") return best
  }
  best = pickBestMatch(best, scanGenericArgs(input, action, allowShellScan, opts, 0))
  return best
}

export function redactOutput(result: unknown, policy?: SafetyPolicy): unknown {
  const effective = policy ?? loadEffectivePolicy()
  return redact(result, effective)
}

export function scrubOutputInPlace(result: unknown, policy?: SafetyPolicy): boolean {
  const effective = policy ?? loadEffectivePolicy()
  return scrubInPlace(result, effective)
}

export function scanSecretShapes(text: string, policy?: SafetyPolicy): SecretShapeHit[] {
  const effective = policy ?? loadEffectivePolicy()
  return detectSecretShapeHits(text, effective)
}
