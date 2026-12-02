# @sphior/scan

Deterministic security scanner for source code — **hardcoded secrets** and
**insecure patterns (CWE)** — with no AI, no network and no source upload.

Detection is 100% deterministic (regex + entropy + AST/taint analysis), so the same code always
produces the same findings. The scan makes no network requests at all: your source never leaves
the machine it runs on, and it works offline.

```bash
npx @sphior/scan run ./src
```

## Install

```bash
# one-off
npx @sphior/scan run ./src

# or install globally
npm install -g @sphior/scan
sphior-scan run ./src
```

Requires Node.js 18 or newer.

## Usage

```
sphior-scan run <dir|file> [options]

Options:
  --sarif <file>         write SARIF 2.1.0 (GitHub code scanning, most CI tools)
  --json <file>          write the findings as JSON
  --fix-context <file>   write one entry per place to fix, for an AI assistant to act on
  --suppressed <file>    write the findings accepted via .sphiorignore or inline comments
  --fail-on <severity>   exit 1 at or above this severity
                         (critical | high | medium | low | info)
  --no-ignore-file       do not read .sphiorignore
```

With none of `--sarif`, `--json` or `--fix-context`, results go to stdout: a table in a
terminal, SARIF when piped. A one-line summary (with engine and ruleset versions) always goes
to stderr.

```bash
sphior-scan run ./src --fail-on high
```

Pass a single file to scan just that file — handy in editor or agent hooks that run after every
save. `.sphiorignore` is read from the current directory and paths are reported relative to it,
the same as a directory scan from there.

```bash
sphior-scan run src/api/users.ts --fail-on high
```

Exit codes: `0` when nothing reached `--fail-on` (or no threshold was given), `1` when something
did, `2` when nothing was scanned — the path does not exist, or an option is unknown or has
an invalid value — so a typo in CI never passes as a clean scan. Options accept `--option value`
and `--option=value`.

In a terminal, each finding in the table is followed by one line on how to fix it, and severities
are shown in color. Set `NO_COLOR=1` to turn color off; piped output never has color.

### Fix with your AI assistant

```
sphior-scan fix [dir|file] [options]

Options:
  --min <severity>       include findings at or above this severity (default: high)
  --with <assistant>     claude | codex | gemini | cursor-agent (default: the first found on PATH)
  --print                print the instructions instead of starting an assistant
  --no-ignore-file       do not read .sphiorignore
```

`fix` scans (the current directory if you leave it out), keeps the findings at `--min` or above,
and starts your AI coding CLI — Claude Code, Codex, Gemini CLI or Cursor — with one instruction
per place to fix: the file, line, CWE, why it matters and how to fix it. Your assistant writes the
fix; `sphior-scan` itself never changes your code, and the instructions never contain your source
or the value of a secret. When no assistant is found, or the output is not a terminal, the
instructions are printed so you can paste them anywhere.

```bash
npx @sphior/scan fix
npx @sphior/scan fix ./src --min medium --with codex
```

### Excluding paths and accepting findings

`.sphiorignore` at the scanned root, one entry per line — `<glob> [rule_id] [# reason]`:

```gitignore
generated/**                                # no rule id: the files are not read
test/fixtures/**   secret.*                 # rule id: scanned, then accepted with a reason
```

Inline, with any line-comment syntax:

```js
eval(template); // sphior-ignore: constant input from build time
// sphior-ignore-next-line secret.private_key: documentation string
```

Accepted findings are left out of SARIF (GitHub code scanning ignores SARIF suppressions) and
written to `--suppressed` with their reason.

### GitHub Actions

```yaml
- run: npx @sphior/scan run . --sarif results.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

## What it detects

| Category | How |
|---|---|
| Hardcoded secrets | Provider-specific patterns + entropy analysis. Well-known documentation placeholders are excluded, so example keys don't create noise. |
| Insecure patterns (CWE) | AST-based, including taint tracking from untrusted sources to dangerous sinks (SQL injection, XSS, command injection and similar). |

Dependency (SCA) scanning is **not** part of this CLI. The engine accepts SCA input, but the
`run` command only analyses source files. Dependency vulnerabilities are surfaced by SPHIOR CODE
on GitHub, which resolves lockfiles against the OSV database.

Findings carry a rule id, severity, CWE where applicable, and the exact file and line.

## Language server

The package also ships a Language Server Protocol server, so editors can show findings
inline while you type:

```bash
node node_modules/@sphior/scan/dist/server.cjs --stdio
```

The SPHIOR CODE extensions for VS Code and JetBrains connect to this server. Everything is
analysed locally — nothing is sent anywhere.

## Privacy

The scanner reads your files and reports what it found. It makes no network requests: no source
upload, no telemetry, no language model, no account. It runs correctly with networking disabled.

## Links

- Product: <https://sphior.com/code>
- Source and full documentation: <https://github.com/Toraastrta/sphior-code>
- Issues: <https://github.com/Toraastrta/sphior-code/issues>

## License

MIT — see [LICENSE](./LICENSE).
