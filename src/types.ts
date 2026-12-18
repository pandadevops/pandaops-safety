// SPDX-License-Identifier: Apache-2.0
export type DecisionEffect = "allow" | "ask" | "deny"

export interface RuleMatch {
  effect: DecisionEffect
  ruleId: string
  reason: string
  hint?: string
}

export interface RegexRule {
  id: string
  pattern: string
  flags?: string
  reason: string
  hint?: string
}

export interface PathRule {
  action: "read" | "edit" | "shell"
  resource: string
  effect: DecisionEffect
  reason?: string
}

export interface RedactionPattern {
  id: string
  pattern: string
  flags?: string
}

export interface SecretShapeHit {
  id: string
  offset: number
  length: number
}

export interface SafetyPolicy {
  schemaVersion: 1
  auditLogPath?: string
  refusalHint?: string
  shell: {
    denyPatterns: RegexRule[]
    protectedBranches: string[]
    exemptRepos: string[]
    mirrorRemotePattern?: string
    allowMainPushEnvOverride?: boolean
    forcePushMode: "deny" | "allow-inline-override"
    blockArgvTokens: boolean
    argvTokenSelfRefAllowlist?: string[]
    blockEnvDumps: boolean
    allowLeakOkOverride?: boolean
    credentialStores: {
      enabled: boolean
      extraSafeSecuritySubcommands?: string[]
    }
    pipelinePolling: {
      enabled: boolean
      canonicalWaiter?: string
      extraPatterns?: string[]
    }
  }
  paths: {
    hardDenyPatterns: RegexRule[]
    secretNamePatterns: RegexRule[]
    repoAllowlist: string[]
    rules: PathRule[]
  }
  redaction: {
    enabled: boolean
    keychainDumpBackstop: boolean
    patterns: RedactionPattern[]
  }
}

export interface PolicyOverlay {
  schemaVersion?: 1
  auditLogPath?: string
  refusalHint?: string
  shell?: {
    denyPatterns?: RegexRule[]
    protectedBranches?: string[]
    exemptRepos?: string[]
    mirrorRemotePattern?: string
    allowMainPushEnvOverride?: boolean
    forcePushMode?: "deny" | "allow-inline-override"
    blockArgvTokens?: boolean
    argvTokenSelfRefAllowlist?: string[]
    blockEnvDumps?: boolean
    allowLeakOkOverride?: boolean
    credentialStores?: {
      enabled?: boolean
      extraSafeSecuritySubcommands?: string[]
    }
    pipelinePolling?: {
      enabled?: boolean
      canonicalWaiter?: string
      extraPatterns?: string[]
    }
  }
  paths?: {
    hardDenyPatterns?: RegexRule[]
    secretNamePatterns?: RegexRule[]
    repoAllowlist?: string[]
    rules?: PathRule[]
  }
  redaction?: {
    enabled?: boolean
    keychainDumpBackstop?: boolean
    patterns?: RedactionPattern[]
  }
}

export interface EvaluationOptions {
  cwd?: string
  policy?: SafetyPolicy
}
