#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Smoke-test the packed tarball installed under node_modules/@pandadevops/safety
// to guard against ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING on Node 22.18+/24.
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { pathToFileURL } from "node:url"

const repoRoot = resolve(import.meta.dirname, "..")
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"))
const expectedVersion = pkg.version
const tmp = mkdtempSync(join(tmpdir(), "pandaops-safety-pack-"))

try {
  const packOut = execFileSync("npm", ["pack", "--json", "--pack-destination", tmp], {
    cwd: repoRoot,
    encoding: "utf8",
  })
  const parsedPack = JSON.parse(packOut)
  const packInfo = Array.isArray(parsedPack) ? parsedPack[0] : (parsedPack?.[pkg.name] ?? parsedPack)
  const filename = packInfo?.filename
  if (!filename) {
    throw new Error(`Unexpected npm pack --json output: ${packOut}`)
  }
  const tarball = join(tmp, filename)
  const installDir = join(tmp, "node_modules", "@pandadevops", "safety")
  mkdirSync(installDir, { recursive: true })
  execFileSync("tar", ["-xzf", tarball, "-C", installDir, "--strip-components=1"], {
    stdio: "inherit",
  })

  const binPath = join(installDir, "bin", "pandaops-safety.mjs")
  const doctorOut = execFileSync(process.execPath, [binPath, "doctor", "--json"], {
    encoding: "utf8",
  })
  const doctor = JSON.parse(doctorOut)
  if (!doctor.ok || doctor.version !== expectedVersion) {
    throw new Error(`Unexpected doctor output: ${doctorOut}`)
  }

  const verOut = execFileSync(process.execPath, [binPath, "--version"], {
    encoding: "utf8",
  }).trim()
  if (verOut !== expectedVersion) {
    throw new Error(`Expected version ${expectedVersion}, got ${verOut}`)
  }

  const adapterUrl = pathToFileURL(join(installDir, "dist", "adapters", "opencode.js")).href
  execFileSync(
    process.execPath,
    [
      "-e",
      "import(process.argv[1]).then(m => { if (!m.default || typeof m.default !== 'object' || typeof m.createOpenCodePlugin !== 'function') process.exit(1) })",
      adapterUrl,
    ],
    { stdio: "inherit" },
  )

  console.log(`smoke-pack OK: @pandadevops/safety@${expectedVersion} under node_modules`)
} finally {
  rmSync(tmp, { recursive: true, force: true })
}
