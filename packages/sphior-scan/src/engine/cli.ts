/**
 * cli.ts — `sphior-scan run <dir|file>`（GitHub Action の実体・self-host 基盤）
 *
 * ディレクトリ（またはファイル 1 つ）を収集 → runScan → SARIF 出力 → `--fail-on` で終了コード。
 * ファイル 1 つは、書くたびの検査（AI のエージェント・エディタのフック）用（2026-11-15）。
 * process に直接依存しない `runCli()`（テスト可能）と、薄い bin ラッパを分離。
 */

import { existsSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import type { Severity } from "./types";
import { runScan, type RunScanResult } from "./run";
import { collectSingleFile, collectSourceFiles, readSphiorignore, type CollectedFile } from "./collect";
import { makePathExcluder, countWithoutJustification, EMPTY_CONFIG, SPHIORIGNORE_FILE } from "./suppress";
import { canonicalJson } from "./canonical";
import { buildFixContexts } from "./mcp/fix-context";
import { buildFixPrompt, normalizeAgent, FIX_AGENTS, type FixAgent } from "./fix-prompt";
import type { CanonicalFinding } from "./types";

const SEV_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface CliContext {
  cwd?: string;
  writeFile?: (path: string, data: string) => void;
  log?: (msg: string) => void;
  /**
   * 診断の出力先（stderr 相当）。既定は log。
   * stdout へ SARIF を流す場合、サマリや警告を混ぜると `| jq` が壊れるため分ける。
   */
  logErr?: (msg: string) => void;
  /**
   * stdout が端末か。true なら人が読む形で出し、false（パイプ/リダイレクト）なら
   * 従来どおり SARIF を流す（`sphior-scan run . | jq` を壊さない）。
   * process 非依存を保つため bin 側から渡す。
   */
  isTty?: boolean;
  /**
   * 人が読む表示（表・サマリ・ヒント）に ANSI の色を付けるか。既定は付けない。
   * NO_COLOR / FORCE_COLOR / TERM=dumb / stderr が端末かの判定は process に
   * 依存するため bin 側で決めて渡す。SARIF / JSON の出力には一切影響しない。
   */
  color?: boolean;
}

/** ANSI の装飾。色が無効なら素の文字列を返す（桁揃えは装飾の前に済ませること）。 */
type Paint = (style: keyof typeof ANSI, s: string) => string;
const ANSI = {
  bold: "1",
  dim: "2",
  critical: "1;91", // 太字の明るい赤
  high: "38;5;208", // 橙
  medium: "33", // 黄
  low: "36", // 青緑
  info: "2",
  flag: "36",
} as const;
function makePaint(enabled: boolean): Paint {
  return (style, s) => (enabled ? `\u001b[${ANSI[style]}m${s}\u001b[0m` : s);
}

export interface CliResult {
  exitCode: number;
  result?: RunScanResult;
  sarifJson?: string;
  error?: string;
  /**
   * `fix` の時だけ。AI へ渡す指示文と渡し方。AI の CLI を探して起動するのは
   * process に依存するため bin 側が行う（ここは指示文を作るまで）。
   * 直す対象が 0 件なら undefined。
   */
  fix?: {
    prompt: string;
    count: number;
    minSeverity: Severity;
    /** `--with` で指定された AI。未指定なら bin 側が見つかった順に選ぶ。 */
    agent?: FixAgent;
    /** `--print`: AI を起動せず、指示文を標準出力に出すだけ。 */
    printOnly: boolean;
  };
}

/** 値を取るフラグ。値が無ければ引数不正。 */
const VALUE_FLAGS = new Set(["sarif", "json", "fix-context", "suppressed", "fail-on", "min", "with"]);
/** 値を取らないフラグ。 */
const BOOLEAN_FLAGS = new Set(["no-ignore-file", "print"]);
/** コマンドごとに受け付けるフラグ（共通の解釈器で読んだ後に絞る）。 */
const FLAGS_BY_CMD: Record<"run" | "fix", Set<string>> = {
  run: new Set(["sarif", "json", "fix-context", "suppressed", "fail-on", "no-ignore-file"]),
  fix: new Set(["min", "with", "print", "no-ignore-file"]),
};
const USAGE_RUN = "usage: sphior-scan run <dir|file> [--sarif out.sarif] [--json out.json] [--fix-context out.json] [--suppressed out.json] [--fail-on high] [--no-ignore-file]";
const USAGE_FIX = `       sphior-scan fix [dir|file] [--min high] [--with ${FIX_AGENTS.join("|")}] [--print] [--no-ignore-file]`;

type ParsedFlags = { ok: true; flags: Record<string, string> } | { ok: false; error: string };

/**
 * フラグを厳密に解釈する。
 *
 * 以前は未知のフラグ・`--fail-on` の不正値（`bogus`・値なし）を黙って捨てていた。
 * CI で `--fail-on` を打ち間違えると閾値が無効になり、重大な所見があっても
 * exit 0 で「合格」になる（ゲートが黙って外れる）。これは「0 件走査を緑にしない」
 * （下の dir_not_found）と同じ種類の事故なので、解釈できない引数は exit 2 にする。
 *
 * 受け付ける形: `--flag value` と `--flag=value`。`--fail-on` の値は大文字小文字を問わない
 * （`HIGH` は意図が明らかなので正規化して受ける）。
 */
function parseFlags(rest: string[]): ParsedFlags {
  const flags: Record<string, string> = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!a.startsWith("--")) return { ok: false, error: `unexpected argument: ${a}` };
    const eq = a.indexOf("=");
    const key = eq >= 0 ? a.slice(2, eq) : a.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      if (eq >= 0) return { ok: false, error: `--${key} takes no value` };
      flags[key] = "true";
      continue;
    }
    if (!VALUE_FLAGS.has(key)) return { ok: false, error: `unknown option: --${key}` };
    let val: string | undefined;
    if (eq >= 0) val = a.slice(eq + 1);
    else if (rest[i + 1] !== undefined && !rest[i + 1].startsWith("--")) val = rest[++i];
    if (!val) return { ok: false, error: `--${key} needs a value` };
    if (key === "fail-on" || key === "min") {
      val = val.toLowerCase();
      if (!(val in SEV_ORDER)) return { ok: false, error: `--${key} must be one of: critical, high, medium, low, info (got "${val}")` };
    }
    if (key === "with") {
      const agent = normalizeAgent(val);
      if (!agent) return { ok: false, error: `--with must be one of: ${FIX_AGENTS.join(", ")} (got "${val}")` };
      val = agent;
    }
    flags[key] = val;
  }
  return { ok: true, flags };
}

/** テスト可能な CLI 本体。exitCode を返す（process.exit は bin 側）。 */
export function runCli(argv: string[], ctx: CliContext = {}): CliResult {
  const log = ctx.log ?? (() => {});
  const logErr = ctx.logErr ?? log;
  const paint = makePaint(ctx.color === true);
  const writeFile = ctx.writeFile ?? ((p, d) => writeFileSync(p, d));
  const [cmd, ...args] = argv;
  // `fix` は対象を省略できる（既定は作業ディレクトリ）。`run` は従来どおり必須。
  const dir = cmd === "fix" && (args[0] === undefined || args[0].startsWith("--")) ? "." : args[0];
  const rest = cmd === "fix" && dir === "." && args[0] !== "." ? args : args.slice(1);

  if ((cmd !== "run" && cmd !== "fix") || !dir) {
    logErr(USAGE_RUN);
    logErr(USAGE_FIX);
    return { exitCode: 2, error: "bad_args" };
  }

  const parsedRaw = parseFlags(rest);
  // 他方のコマンドのフラグは黙って無視せず不正にする（`fix --fail-on` 等が効いたと誤解させない）
  const misplaced = parsedRaw.ok ? Object.keys(parsedRaw.flags).find((k) => !FLAGS_BY_CMD[cmd].has(k)) : undefined;
  const parsed: ParsedFlags = misplaced ? { ok: false, error: `--${misplaced} is not an option of \`${cmd}\`` } : parsedRaw;
  if (!parsed.ok) {
    // 解釈できない引数で走査を進めると、意図した閾値・出力が効かないまま結果が出る。
    logErr(`error: ${parsed.error}`);
    logErr("  Nothing was scanned. Fix the command so the result means what you intended.");
    return { exitCode: 2, error: "bad_args" };
  }
  const flags = parsed.flags;

  // 走査対象が存在しないのに「0 findings・exit 0」を返すと、CI のパス打ち間違いが
  // 永久に緑になる。「0 件検出」と「0 件走査」は別物として扱う
  // （証跡側で collection_failure / heartbeat を分けているのと同じ原則）。
  // 相対パスは作業ディレクトリ基準で解決する（ctx.cwd 未指定ならプロセスの cwd＝従来どおり）
  const base = resolve(ctx.cwd ?? ".");
  const target = resolve(base, dir);
  const stat = existsSync(target) ? statSync(target) : null;
  if (!stat || (!stat.isDirectory() && !stat.isFile())) {
    logErr(`error: path not found: ${dir}`);
    logErr("  Nothing was scanned, so this is not a clean result. Check the path.");
    return { exitCode: 2, error: "dir_not_found" };
  }
  const singleFile = stat.isFile();

  // ファイル 1 つの時は、作業ディレクトリ（プロジェクトの直下）を基準にする。
  // `.sphiorignore` をそこから読み、所見のパスもそこからの相対で出す（フォルダで走査した時と同じ表記）。
  // 作業ディレクトリの外のファイルなら、そのファイルのフォルダを基準にする。
  const relToBase = relative(base, target);
  const root = !singleFile ? target : relToBase.startsWith("..") || isAbsolute(relToBase) ? dirname(target) : base;

  // `.sphiorignore`: パス除外は収集時に、ルール限定の抑制は runScan 側に渡す。
  // 「見なかった」と「見たが受け入れた」を分けて数えるため、除外はここで数える。
  const ignoreCfg = flags["no-ignore-file"] ? EMPTY_CONFIG : readSphiorignore(root);
  const isExcluded = makePathExcluder(ignoreCfg);
  let excludedCount = 0;
  const exclude = (relPath: string) => {
    if (!isExcluded(relPath)) return false;
    excludedCount++;
    return true;
  };

  for (const p of ignoreCfg.problems) {
    logErr(`warning: ${SPHIORIGNORE_FILE}:${p.line}: ${p.reason} — ignored this line (“${p.text}”)`);
  }

  let files: CollectedFile[];
  if (singleFile) {
    const one = collectSingleFile(root, target, { exclude });
    files = "file" in one ? [one.file] : [];
    // 除外は件数として下のサマリに出る。それ以外の「読まなかった理由」はここで言う
    if ("skipped" in one && one.skipped !== "excluded") {
      logErr(`warning: ${dir} was not scanned (${one.skipped.replace("_", " ")}).`);
    }
  } else {
    files = collectSourceFiles(target, { exclude });
  }
  const result = runScan({ files, suppress: ignoreCfg });
  const sarifJson = canonicalJson(result.sarif);

  if (cmd === "fix") {
    return finishFix({ result, files, dir, flags, logErr, paint, isTty: ctx.isTty === true });
  }

  if (flags.sarif) writeFile(flags.sarif, sarifJson);
  // `--json` の形は変えない（公開 CLI の出力なので配列のまま）。抑制分は別フラグで出す
  // （SARIF には載せない理由は run.ts の注記参照）。
  if (flags.json) writeFile(flags.json, canonicalJson(result.findings));
  if (flags.suppressed) writeFile(flags.suppressed, canonicalJson(result.suppressed));
  // §0.6: 自前 AI を使わず、決定論 fix-context を出力 → 顧客の AI が MCP/ファイル経由で消費し修正。
  if (flags["fix-context"]) writeFile(flags["fix-context"], canonicalJson(buildFixContexts(result.findings)));

  // 出力先フラグが無い場合: 端末なら人が読む形、パイプなら SARIF（既存の | jq を維持）。
  if (!flags.sarif && !flags.json && !flags["fix-context"]) {
    if (ctx.isTty) {
      // 表示は重大度の重い順（result.findings 自体は並べ替えない — 正規の順序は
      // kind→location で決まっており、証跡の決定論に関わるため）。
      printFindingsTable(result.findings, logErr, paint);
    } else {
      log(sarifJson);
    }
  }

  // 走査対象が 1 件も無いのは「安全」ではなく「見ていない」。黙って 0 件と言わない。
  if (files.length === 0) {
    logErr(`warning: no scannable files found in ${dir} (0 files scanned).`);
  }

  const counts = result.findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});
  // 「見なかった(excluded)」と「見たが受け入れた(suppressed)」を件数として明示する。
  // どちらも 0 件扱いに丸めない（丸めると「きれいでした」が何も意味しなくなる）。
  const scope =
    (excludedCount > 0 ? ` ${excludedCount} files excluded` : "") +
    (result.suppressed.length > 0 ? `${excludedCount > 0 ? "," : ""} ${result.suppressed.length} suppressed` : "");
  // 0 件の重大度は色を付けない（目が向くのは実在する件数だけにする）
  const sevCount = (sev: "critical" | "high" | "medium" | "low"): string => {
    const n = counts[sev] ?? 0;
    return n > 0 ? paint(sev, `${sev}=${n}`) : `${sev}=${n}`;
  };
  logErr(
    `${paint("bold", "SPHIOR CODE:")} ${paint("bold", `${result.findings.length} findings`)} ` +
      `(${sevCount("critical")} ${sevCount("high")} ${sevCount("medium")} ${sevCount("low")}) ` +
      `${files.length} files scanned${scope ? ` •${scope}` : ""} ` +
      paint("dim", `engine=${result.engine_version} ruleset=${result.ruleset_version}`),
  );

  // 理由の無い抑制は静かに溜まる。責めずに数だけ出す（後から棚卸しできるように）
  const unexplained = countWithoutJustification(result.suppressed);
  if (unexplained > 0) {
    logErr(`  note: ${unexplained} of the suppressions carry no reason. Add \`: why\` to the comment, or \`# why\` to the ${SPHIORIGNORE_FILE} line, so an auditor can read it later.`);
  }

  // 端末実行では「次に何ができるか」を示す（SARIF を読ませるより先に用途を伝える）。
  if (ctx.isTty && !flags.sarif && !flags.json && !flags["fix-context"]) {
    logErr("");
    const hint = (flag: string, what: string): void => logErr(`  ${paint("flag", flag.padEnd(22))}  ${paint("dim", what)}`);
    // 入っている AI にそのまま直させる入口を最初に見せる（ファイルへの書き出しより手数が少ない）
    if (result.findings.length > 0) hint("npx @sphior/scan fix", "hand these to Claude Code, Codex, Gemini CLI or Cursor to fix");
    hint("--fix-context fc.json", "hand findings to an AI agent to fix");
    hint("--sarif out.sarif", "for GitHub code scanning / CI dashboards");
    hint("--fail-on high", "exit 1 if anything at or above this severity (CI)");
    hint(SPHIORIGNORE_FILE, "exclude paths, or accept a rule with a reason");
  }

  let exitCode = 0;
  // parseFlags で妥当な重大度に正規化済み（不正値はここまで来ない）。
  const failOn = flags["fail-on"] as Severity | undefined;
  if (failOn) {
    const threshold = SEV_ORDER[failOn];
    if (result.findings.some((f) => SEV_ORDER[f.severity] >= threshold)) exitCode = 1;
  }
  return { exitCode, result, sarifJson };
}

/**
 * 人が読む所見の表。重大度の重い順に、各行の下へ直し方を 1 行添える。
 * 表示だけ並べ替える（findings 自体の正規の順序は証跡の決定論に関わるため触らない）。
 */
function printFindingsTable(findings: CanonicalFinding[], logErr: (m: string) => void, paint: Paint): void {
  const rows = [...findings]
    .sort((a, b) => SEV_ORDER[b.severity] - SEV_ORDER[a.severity])
    .map((f) => ({
      sev: f.severity,
      loc: `${f.location.path}:${f.location.start_line}`,
      title: f.title,
      cwe: f.cwe,
      fix: shortFix(f),
    }));
  // 桁は実内容から決める（固定幅だと短いパスで間延びする）
  const locW = Math.max(0, ...rows.map((r) => r.loc.length));
  // 直し方は所見名の桁に揃える（重大度 8 桁＋空白 1＋位置の桁＋空白 2）
  const fixIndent = " ".repeat(2 + 8 + 1 + locW + 2);
  // 桁は素の文字数で揃えてから色を付ける（ANSI の制御文字を幅に数えない）
  for (const r of rows) {
    logErr(`  ${paint(r.sev, r.sev.padEnd(8))} ${r.loc.padEnd(locW)}  ${r.title}${r.cwe ? paint("dim", ` (${r.cwe})`) : ""}`);
    if (r.fix) logErr(`${fixIndent}${paint("dim", `\u2192 ${r.fix}`)}`);
  }
  if (rows.length > 0) logErr("");
}

/** 表に添える直し方の 1 行。規則ごとの決定論の文を使い、無ければ種別の定型文。 */
function shortFix(f: CanonicalFinding): string | undefined {
  if (f.remediation) return f.remediation;
  if (f.kind === "sast_secret") return "Remove it from the source, then revoke and rotate the credential.";
  if (f.kind === "sca") return `Upgrade ${f.provider ?? "the dependency"} to a version that fixes the advisory.`;
  return undefined;
}

/**
 * `fix`: 下限以上の所見を集め、AI へ渡す指示文を作る。起動は bin 側。
 * 何も起動しない段階なので、ここで失敗扱い（exit 1）にはしない。
 */
function finishFix(args: {
  result: RunScanResult;
  files: CollectedFile[];
  dir: string;
  flags: Record<string, string>;
  logErr: (m: string) => void;
  paint: Paint;
  isTty: boolean;
}): CliResult {
  const { result, files, dir, flags, logErr, paint } = args;
  // 走査対象が 1 件も無いのは「直す物が無い」ではなく「見ていない」。
  if (files.length === 0) {
    logErr(`error: no scannable files found in ${dir} (0 files scanned).`);
    logErr("  Nothing was handed to an AI. Check the path.");
    return { exitCode: 2, error: "no_files", result };
  }
  const minSeverity = (flags.min as Severity | undefined) ?? "high";
  const selected = result.findings.filter((f) => SEV_ORDER[f.severity] >= SEV_ORDER[minSeverity]);
  const below = result.findings.length - selected.length;

  if (selected.length === 0) {
    logErr(`${paint("bold", "SPHIOR CODE:")} nothing to fix at ${minSeverity} or above in ${files.length} files.`);
    if (below > 0) logErr(`  ${below} lower-severity findings remain. Run with --min low to include them.`);
    return { exitCode: 0, result };
  }

  if (args.isTty) printFindingsTable(selected, logErr, paint);
  // 同じ行への多重検出は 1 か所にまとめて渡す（AI が同じ箇所を二度直さないように）。
  // 件数は AI に渡す単位（か所）で数え、指示文の件数と食い違わせない。
  const contexts = buildFixContexts(selected);
  const prompt = buildFixPrompt({ contexts, minSeverity, target: dir });
  const notes = [
    contexts.length !== selected.length ? `${selected.length} findings, some on the same line` : "",
    below > 0 ? `${below} lower-severity not included` : "",
  ].filter(Boolean);
  logErr(
    `${paint("bold", "SPHIOR CODE:")} ${paint("bold", `${contexts.length} to fix`)} at ${minSeverity} or above` +
      (notes.length > 0 ? paint("dim", ` (${notes.join("; ")})`) : ""),
  );
  return {
    exitCode: 0,
    result,
    fix: {
      prompt,
      count: contexts.length,
      minSeverity,
      agent: flags.with as FixAgent | undefined,
      printOnly: flags.print === "true",
    },
  };
}
