// SPDX-License-Identifier: Apache-2.0
import { recordAuditAsync } from "../audit.ts"
import { checkFile, checkShell, redactOutput, scrubOutputInPlace } from "../engine.ts"
import { loadEffectivePolicy } from "../policy.ts"
import type { SafetyPolicy } from "../types.ts"

const FILE_TOOLS = new Set(["read", "edit", "write", "patch"])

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
        if (!FILE_TOOLS.has(event.tool)) return
        const input = (event.input ?? {}) as Record<string, unknown>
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

export default createOpenCodePlugin()
