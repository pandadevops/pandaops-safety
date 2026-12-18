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

const PROSE_BD_SUBCOMMANDS = new Set([
  "comments",
  "comment",
  "create",
  "update",
  "close",
  "note",
  "reopen",
  "defer",
])
const PROSE_GIT_SUBCOMMANDS = new Set(["commit", "tag", "notes"])
const PROSE_FORGE_ACTIONS = new Set(["create", "update", "edit", "note", "comment", "close"])
const PROSE_FILE_PATH_FLAGS = new Set([
  "-F",
  "-f",
  "-t",
  "--file",
  "--body-file",
  "--template",
  "--notes-file",
  "--message-file",
  "--description-file",
])
const GIT_GLOBAL_VALUE_FLAGS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"])

interface RawSpanToken {
  raw: string
  text: string
  start: number
  end: number
}

function splitSegmentsWithDelimiters(command: string): Array<{ segment: string; delimiter: string }> {
  const parts: Array<{ segment: string; delimiter: string }> = []
  let start = 0
  let quote: string | undefined
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!
    if (quote) {
      if (c === "\\" && quote === '"' && i + 1 < command.length) {
        i++
        continue
      }
      if (c === quote) quote = undefined
      continue
    }
    if (c === "\\" && i + 1 < command.length) {
      i++
      continue
    }
    if (c === "'" || c === '"') {
      quote = c
      continue
    }
    if (c === ";" || c === "|" || c === "&" || c === "\n") {
      let delimLen = 1
      if ((c === "&" || c === "|") && command[i + 1] === c) delimLen = 2
      parts.push({
        segment: command.slice(start, i),
        delimiter: command.slice(i, i + delimLen),
      })
      i += delimLen - 1
      start = i + 1
    }
  }
  parts.push({ segment: command.slice(start), delimiter: "" })
  return parts
}

function hasUnquotedRedirect(segment: string): boolean {
  let quote: string | undefined
  for (let i = 0; i < segment.length; i++) {
    const c = segment[i]!
    if (quote) {
      if (c === "\\" && quote === '"' && i + 1 < segment.length) {
        i++
        continue
      }
      if (c === quote) quote = undefined
      continue
    }
    if (c === "\\" && i + 1 < segment.length) {
      i++
      continue
    }
    if (c === "'" || c === '"') {
      quote = c
      continue
    }
    if (c === "<" || c === ">") return true
  }
  return false
}

function scanSpanTokens(segment: string): RawSpanToken[] {
  const tokens: RawSpanToken[] = []
  let i = 0
  while (i < segment.length) {
    while (i < segment.length && /\s/.test(segment[i]!)) i++
    if (i >= segment.length) break
    const start = i
    let text = ""
    let quote: string | undefined
    while (i < segment.length) {
      const c = segment[i]!
      if (quote) {
        if (c === "\\" && quote === '"' && i + 1 < segment.length) {
          text += segment[i + 1]!
          i += 2
          continue
        }
        if (c === quote) {
          quote = undefined
          i++
          continue
        }
        text += c
        i++
        continue
      }
      if (c === "\\" && i + 1 < segment.length) {
        text += segment[i + 1]!
        i += 2
        continue
      }
      if (c === "'" || c === '"') {
        quote = c
        i++
        continue
      }
      if (/\s/.test(c)) break
      text += c
      i++
    }
    tokens.push({ raw: segment.slice(start, i), text, start, end: i })
  }
  return tokens
}

function proseArgStartIndex(tokens: RawSpanToken[]): number | undefined {
  let idx = 0
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]!.text)) {
    const val = tokens[idx]!.text.slice(tokens[idx]!.text.indexOf("=") + 1)
    if (/[$`]/.test(val)) return undefined
    idx++
  }
  if (idx >= tokens.length) return undefined
  const bin = binaryName(tokens[idx]!.text)

  if (bin === "bd") {
    for (let j = idx + 1; j < tokens.length; j++) {
      const t = tokens[j]!.text
      if (t.startsWith("-")) continue
      return PROSE_BD_SUBCOMMANDS.has(t) ? j + 1 : undefined
    }
    return undefined
  }

  if (bin === "git") {
    let j = idx + 1
    while (j < tokens.length) {
      const t = tokens[j]!.text
      if (GIT_GLOBAL_VALUE_FLAGS.has(t)) {
        j += 2
        continue
      }
      if (t.startsWith("-")) {
        j++
        continue
      }
      return PROSE_GIT_SUBCOMMANDS.has(t) ? j + 1 : undefined
    }
    return undefined
  }

  if (bin === "glab" || bin === "gh") {
    let j = idx + 1
    while (j < tokens.length && tokens[j]!.text.startsWith("-")) j++
    if (j >= tokens.length) return undefined
    const resource = tokens[j]!.text
    const validResource =
      (bin === "glab" && (resource === "mr" || resource === "issue")) ||
      (bin === "gh" && (resource === "pr" || resource === "issue"))
    if (!validResource) return undefined
    j++
    while (j < tokens.length && tokens[j]!.text.startsWith("-")) j++
    if (j >= tokens.length) return undefined
    const action = tokens[j]!.text
    if (bin === "glab" && action === "edit") return undefined
    if (bin === "gh" && action === "update") return undefined
    return PROSE_FORGE_ACTIONS.has(action) ? j + 1 : undefined
  }

  return undefined
}

function stripQuotedLiteralsInToken(raw: string): string {
  let out = ""
  let i = 0
  while (i < raw.length) {
    const c = raw[i]!
    if (c === "\\" && i + 1 < raw.length) {
      out += raw.slice(i, i + 2)
      i += 2
      continue
    }
    if (c === "'") {
      const end = raw.indexOf("'", i + 1)
      if (end === -1) {
        out += raw.slice(i)
        break
      }
      out += "''"
      i = end + 1
      continue
    }
    if (c === '"') {
      let j = i + 1
      let hasSub = false
      let closed = false
      while (j < raw.length) {
        const d = raw[j]!
        if (d === "\\" && j + 1 < raw.length) {
          j += 2
          continue
        }
        if (d === "$" || d === "`") hasSub = true
        if (d === '"') {
          closed = true
          break
        }
        j++
      }
      if (!closed || hasSub) {
        out += raw.slice(i, closed ? j + 1 : raw.length)
        i = closed ? j + 1 : raw.length
      } else {
        out += '""'
        i = j + 1
      }
      continue
    }
    out += c
    i++
  }
  return out
}

export function stripProseCommandArgs(command: string): string {
  return splitSegmentsWithDelimiters(command)
    .map(({ segment, delimiter }) => {
      if (hasUnquotedRedirect(segment)) return segment + delimiter
      const tokens = scanSpanTokens(segment)
      const argStart = proseArgStartIndex(tokens)
      if (argStart === undefined) return segment + delimiter

      let result = ""
      let cursor = 0
      let prevFlag = ""
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i]!
        result += segment.slice(cursor, tok.start)
        const eqIdx = tok.text.indexOf("=")
        const flagPrefix = eqIdx > 0 ? tok.text.slice(0, eqIdx) : ""
        const isFileArg =
          PROSE_FILE_PATH_FLAGS.has(prevFlag) ||
          (flagPrefix !== "" && PROSE_FILE_PATH_FLAGS.has(flagPrefix))

        if (i >= argStart && !isFileArg) {
          result += stripQuotedLiteralsInToken(tok.raw)
        } else {
          result += tok.raw
        }
        prevFlag = tok.text.startsWith("-") ? tok.text : ""
        cursor = tok.end
      }
      result += segment.slice(cursor)
      return result + delimiter
    })
    .join("")
}
