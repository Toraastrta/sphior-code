/**
 * ai-handoff.ts — `sphior-scan fix` の後半。利用者の端末に入っている AI の CLI
 * （Claude Code / Codex / Gemini CLI / Cursor）を探し、指示文を渡して対話の形で起動する。
 *
 * 安全の前提:
 *  - SPHIOR はファイルを書き換えない。変更は起動した AI が、利用者がその AI に設定した承認の仕方で行う
 *    （自動承認の利用者もいるため「必ず確認が出る」とは言わない）。
 *  - シェルを通さずに実行する（指示文は引数 1 つとして渡し、シェルに解釈させない）。
 *  - Windows の .cmd / .bat はシェル無しで起動できない（Node の仕様）。その時は起動せず、
 *    指示文を出して貼り付けてもらう。
 */

import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { delimiter, join } from "node:path";
import { FIX_AGENTS, agentLabel, type FixAgent, type CliResult } from "./engine/index";

type FixPlan = NonNullable<CliResult["fix"]>;

/** AI ごとの「指示文を最初の入力にして対話を始める」引数。 */
function agentArgs(agent: FixAgent, prompt: string): string[] {
  switch (agent) {
    case "gemini":
      return ["-i", prompt]; // -i: 指示文を実行した後も対話を続ける
    default:
      return [prompt]; // claude / codex / cursor-agent は位置引数で対話を始める
  }
}

/** PATH から実行できるファイルを探す（シェルの `which` と同じ順）。 */
function findOnPath(name: string): string | undefined {
  const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  const exts = process.platform === "win32"
    ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";").map((e) => e.toLowerCase())
    : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const p = join(dir, name + ext);
      try {
        if (!statSync(p).isFile()) continue;
        accessSync(p, constants.X_OK);
        return p;
      } catch {
        // 無い・実行できない → 次の候補
      }
    }
  }
  return undefined;
}

/** 指示文を標準出力へ。説明は標準エラーへ（`> prompt.txt` や `| pbcopy` を壊さない）。 */
function printPrompt(prompt: string, why: string): number {
  process.stderr.write(`${why}\n\n`);
  process.stdout.write(`${prompt}\n`);
  return 0;
}

/** 終了コードを返す（AI を起動した時は、その AI の終了コード）。 */
export function handOff(plan: FixPlan): Promise<number> {
  if (plan.printOnly) return Promise.resolve(printPrompt(plan.prompt, "Paste the instructions below into your AI coding assistant:"));
  // 対話の AI は端末が要る。パイプやリダイレクトの中では起動しない
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    return Promise.resolve(printPrompt(plan.prompt, "Not running in a terminal, so no AI was started. Paste the instructions below into your AI coding assistant:"));
  }

  const candidates: readonly FixAgent[] = plan.agent ? [plan.agent] : FIX_AGENTS;
  let agent: FixAgent | undefined;
  let path: string | undefined;
  for (const c of candidates) {
    path = findOnPath(c);
    if (path) { agent = c; break; }
  }

  if (!agent || !path) {
    if (plan.agent) {
      process.stderr.write(`error: ${plan.agent} was not found on PATH. Install it, or run without --with to use another assistant.\n`);
      return Promise.resolve(2);
    }
    return Promise.resolve(printPrompt(
      plan.prompt,
      `No AI coding CLI found on PATH (${FIX_AGENTS.join(", ")}). Paste the instructions below into your assistant:`,
    ));
  }

  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(path)) {
    return Promise.resolve(printPrompt(plan.prompt, `Found ${agentLabel(agent)}, but it cannot be started directly on Windows. Paste the instructions below into it:`));
  }

  process.stderr.write(`\nHanding ${plan.count === 1 ? "1 issue" : `${plan.count} issues`} to ${agentLabel(agent)}. Its usual approval settings apply; review the changes before you merge them.\n\n`);
  return new Promise((resolveExit) => {
    // AI 側が Ctrl+C を扱う（1 回目は入力の取り消し等）。こちらは一緒に終了しない
    const ignore = (): void => {};
    process.on("SIGINT", ignore);
    const child = spawn(path, agentArgs(agent, plan.prompt), { stdio: "inherit" });
    child.on("error", (err) => {
      process.off("SIGINT", ignore);
      resolveExit(printPrompt(plan.prompt, `Could not start ${agentLabel(agent)} (${err.message}). Paste the instructions below into it:`));
    });
    child.on("exit", (code, signal) => {
      process.off("SIGINT", ignore);
      resolveExit(code ?? (signal ? 1 : 0));
    });
  });
}
