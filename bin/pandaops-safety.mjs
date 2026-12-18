#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import { runCli } from "../src/cli.ts"

process.exitCode = runCli(process.argv.slice(2))
