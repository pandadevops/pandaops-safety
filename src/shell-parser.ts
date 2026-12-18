// SPDX-License-Identifier: Apache-2.0

export interface Word {
  text: string
  substituted: boolean
}

export interface Invocation {
  binary: string
  args: Word[]
}

export const COMMAND_WRAPPERS = new Set([
  "sudo", "doas", "env", "command", "nohup", "nice", "time", "builtin",
  "exec", "xargs", "stdbuf", "ionice", "setsid", "script", "watch", "flock",
])

export const SHELL_BINARIES = new Set(["bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh"])
export const EXEC_FLAGS = new Set(["-exec", "-execdir", "-ok", "-okdir"])

// Split into pipeline/sequence segments on unquoted, unescaped `;` `|` `&` and newlines.
export function splitSegments(command: string): string[] {
  const segments: string[] = []
  let current = ""
  let quote: string | undefined
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!
    if (quote) {
      current += c
      if (c === "\\" && quote === '"' && i + 1 < command.length) {
        current += command[++i]!
        continue
      }
      if (c === quote) quote = undefined
      continue
    }
    if (c === "\\" && i + 1 < command.length) {
      current += c + command[++i]!
      continue
    }
    if (c === "'" || c === '"') {
      quote = c
      current += c
      continue
    }
    if (c === ";" || c === "|" || c === "&" || c === "\n") {
      segments.push(current)
      current = ""
      continue
    }
    current += c
  }
  segments.push(current)
  return segments.map((s) => s.trim()).filter(Boolean)
}

// Resolve a segment into shell words with quoting and escapes undone.
export function tokenizeShell(source: string): Word[] {
  const words: Word[] = []
  let current = ""
  let started = false
  let substituted = false
  const flush = (): void => {
    if (!started) return
    words.push({ text: current, substituted })
    current = ""
    started = false
    substituted = false
  }
  for (let i = 0; i < source.length; i++) {
    const c = source[i]!
    if (c === "'") {
      const end = source.indexOf("'", i + 1)
      if (end === -1) {
        current += source.slice(i + 1)
        started = true
        break
      }
      current += source.slice(i + 1, end)
      started = true
      i = end
      continue
    }
    if (c === '"') {
      i++
      while (i < source.length && source[i] !== '"') {
        const d = source[i]!
        if (d === "\\" && i + 1 < source.length && '$`"\\\n'.includes(source[i + 1]!)) {
          current += source[i + 1]
          i += 2
          continue
        }
        if (d === "$" || d === "`") substituted = true
        current += d
        i++
      }
      started = true
      continue
    }
    if (c === "\\") {
      if (i + 1 < source.length) {
        current += source[i + 1]
        started = true
        i++
      }
      continue
    }
    if (/\s/.test(c)) {
      flush()
      continue
    }
    if (c === "$" || c === "`") substituted = true
    current += c
    started = true
  }
  flush()
  return words
}

export function binaryName(word: string): string {
  return word.replace(/^.*\//, "")
}

export function optionReadings(words: Word[]): Word[][] {
  const results: Word[][] = []
  const walk = (rest: Word[], budget: number): void => {
    results.push(rest)
    if (budget <= 0) return
    const idx = rest.findIndex((w) => w.text.length > 1 && w.text.startsWith("-") && !w.text.startsWith("--"))
    if (idx === -1) return
    walk(rest.slice(0, idx).concat(rest.slice(idx + 1)), budget - 1)
    if (idx + 1 < rest.length) {
      walk(rest.slice(0, idx).concat(rest.slice(idx + 2)), budget - 1)
    }
  }
  walk(words, 6)
  return results
}

export function substitutionBodies(command: string): string[] {
  const bodies: string[] = []
  for (let i = 0; i < command.length; i++) {
    if (command[i] === "`") {
      const end = command.indexOf("`", i + 1)
      if (end !== -1) {
        bodies.push(command.slice(i + 1, end))
        i = end
        continue
      }
    }
    if (command[i] === "(" && i > 0 && "$<>".includes(command[i - 1]!)) {
      let depth = 0
      for (let j = i; j < command.length; j++) {
        if (command[j] === "(") depth++
        else if (command[j] === ")") {
          depth--
          if (depth === 0) {
            bodies.push(command.slice(i + 1, j))
            i = j
            break
          }
        }
      }
    }
  }
  return bodies
}

export function collectInvocations(words: Word[], out: Invocation[], depth = 0): void {
  if (depth > 8) return
  let start = 0
  while (start < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[start]!.text)) {
    const value = words[start]!.text.slice(words[start]!.text.indexOf("=") + 1)
    if (value && !/[$`]/.test(value)) collectInvocations(tokenizeShell(value), out, depth + 1)
    start++
  }
  const rest = words.slice(start)
  if (rest.length === 0) return

  const head = binaryName(rest[0]!.text)
  if (COMMAND_WRAPPERS.has(head)) {
    if (head === "xargs") {
      collectInvocations(rest.slice(1), out, depth + 1)
      return
    }
    for (const tail of optionReadings(rest.slice(1))) {
      collectInvocations(tail, out, depth + 1)
    }
    return
  }

  const cmd = rest.findIndex((w) => !w.text.startsWith("-") || w.text.length < 2)
  const at = cmd === -1 ? 0 : cmd
  const binary = binaryName(rest[at]!.text)
  const args = rest.slice(at + 1)
  out.push({ binary, args })

  if (SHELL_BINARIES.has(binary)) {
    const c = args.findIndex((a) => a.text === "-c")
    if (c !== -1 && args[c + 1]) {
      for (const segment of splitSegments(args[c + 1]!.text)) {
        collectInvocations(tokenizeShell(segment), out, depth + 1)
      }
    }
  }
  if (binary === "find") {
    const e = args.findIndex((a) => EXEC_FLAGS.has(a.text))
    if (e !== -1) {
      const tail = args.slice(e + 1).filter((a) => a.text !== ";" && !a.text.startsWith("-"))
      collectInvocations(tail, out, depth + 1)
    }
  }
}

export function stripProseHeredocs(command: string): string {
  return command.replace(
    /<<-?\s*(['"]?)([A-Za-z_]\w*)\1[^\n]*\n[\s\S]*?\n\2\b/g,
    (match, _quote: string, _tag: string, offset: number) => {
      const before = command.slice(0, offset).trimEnd()
      if (/(?:ba|z)?sh\s*$/.test(before)) return match
      return match.slice(0, match.indexOf("\n"))
    },
  )
}
