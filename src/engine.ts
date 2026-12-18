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

const READ_TOOLS = new Set(["read", "read_file", "Read"])
const EDIT_TOOLS = new Set(["edit", "write", "patch", "edit_file", "write_file", "Edit", "Write", "MultiEdit", "NotebookEdit"])
const SHELL_TOOLS = new Set(["shell", "bash", "Bash", "run_command"])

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
    const target = String(input.filePath ?? input.file_path ?? input.path ?? input.Path ?? input.target ?? "")
    return target ? checkFile("read", target, opts) : undefined
  }
  if (EDIT_TOOLS.has(toolName)) {
    const target = String(
      input.filePath ?? input.file_path ?? input.path ?? input.Path ?? input.notebook_path ?? input.target ?? "",
    )
    return target ? checkFile("edit", target, opts) : undefined
  }
  return undefined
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
