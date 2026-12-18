import { afterEach, describe, it } from "node:test"
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { checkFile, loadDefaultPolicy, mergePolicy } from "../src/index.ts"

const tempDirs: string[] = []
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "pandaops-safety-anchor-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

function git(cwd: string, ...args: string[]) {
  execFileSync("git", args, { cwd, stdio: "pipe" })
}

describe("git common-dir repo anchoring", () => {
  it("allows allowlisted paths in main checkout and linked worktree, denies /tmp decoys and foreign nested clones", () => {
    const base = makeTmp()
    const repo = join(base, "repo")
    const worktree = join(base, "repo-wt")
    const decoy = join(base, "decoy")
    const foreign = join(repo, "vendor", "foreign-clone")

    mkdirSync(repo, { recursive: true })
    git(repo, "init", "-b", "feat/init")
    git(repo, "config", "user.email", "test@example.com")
    git(repo, "config", "user.name", "Test")
    writeFileSync(join(repo, "credentials-index.yaml"), "entries: []\n")
    git(repo, "add", "credentials-index.yaml")
    git(repo, "commit", "-m", "init")
    git(repo, "worktree", "add", worktree, "-b", "feat/wt")

    mkdirSync(decoy, { recursive: true })
    writeFileSync(join(decoy, "credentials-index.yaml"), "decoy: true\n")

    mkdirSync(foreign, { recursive: true })
    git(foreign, "init", "-b", "main")
    writeFileSync(join(foreign, "credentials-index.yaml"), "foreign: true\n")

    const policy = mergePolicy(
      loadDefaultPolicy(),
      { paths: { repoAllowlist: ["credentials-index.yaml"] } },
      "user",
    )

    assert.equal(checkFile("read", join(repo, "credentials-index.yaml"), { cwd: repo, policy }), undefined)
    assert.equal(checkFile("read", join(worktree, "credentials-index.yaml"), { cwd: repo, policy }), undefined)
    assert.equal(checkFile("read", join(decoy, "credentials-index.yaml"), { cwd: repo, policy })?.effect, "deny")
    assert.equal(checkFile("read", join(foreign, "credentials-index.yaml"), { cwd: repo, policy })?.effect, "deny")
  })
})
