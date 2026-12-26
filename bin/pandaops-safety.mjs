#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import { runCli } from "../dist/cli.js"

process.exitCode = runCli(process.argv.slice(2))
