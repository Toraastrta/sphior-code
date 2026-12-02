/**
 * fix-prompt.ts — `sphior-scan fix` が利用者の AI（Claude Code / Codex / Gemini CLI / Cursor）へ
 * 渡す指示文を、決定論の FixContext から組み立てる。
 *
 * 原則（fix-context.ts と同じ）:
 *  - ソースコード本体は含めない。AI は自分のワークスペースでファイルを開いて読む。
 *  - 生の秘密値は含めない（FixContext はマスク済みのプレビューしか持たない）。
 *  - 同じ入力からは同じ文を出す（AI 生成ではない・再現できる）。
 *  - 所見を消すための抑制（.sphiorignore やコメント）を AI にさせない。受け入れは人の判断。
 */

import type { Severity } from "./types";
import { LOCATION_STEP_PREFIX, type FixContext } from "./mcp/fix-context";

/** 指示文に載せる件数の上限。多すぎると AI が途中で取りこぼすので、残りは再実行で拾う。 */
export const FIX_PROMPT_MAX_FINDINGS = 25;

/** `sphior-scan fix` が呼び出せる AI の CLI（探す順）。 */
export const FIX_AGENTS = ["claude", "codex", "gemini", "cursor-agent"] as const;
export type FixAgent = (typeof FIX_AGENTS)[number];

/** `--with` の値を正規化する（`cursor` は `cursor-agent` の別名）。不明なら undefined。 */
export function normalizeAgent(name: string): FixAgent | undefined {
  const n = name.trim().toLowerCase();
  if (n === "cursor") return "cursor-agent";
  return (FIX_AGENTS as readonly string[]).includes(n) ? (n as FixAgent) : undefined;
}

/** 利用者に見せる AI の名前。 */
export function agentLabel(agent: FixAgent): string {
  switch (agent) {
    case "claude":
      return "Claude Code";
    case "codex":
      return "Codex";
    case "gemini":
      return "Gemini CLI";
    case "cursor-agent":
      return "Cursor";
  }
}

export interface FixPromptInput {
  /** 重い順に並んだ FixContext（buildFixContexts の出力をそのまま渡す）。 */
  contexts: FixContext[];
  /** 対象にした下限の重大度（文面に出す）。 */
  minSeverity: Severity;
  /** 確認の再走査で使うパス（利用者が指定した表記のまま）。 */
  target: string;
}

/** AI へ渡す指示文。contexts が空なら空文字を返す（呼び出し側で「直す物が無い」と扱う）。 */
export function buildFixPrompt({ contexts, minSeverity, target }: FixPromptInput): string {
  if (contexts.length === 0) return "";
  const shown = contexts.slice(0, FIX_PROMPT_MAX_FINDINGS);
  const rest = contexts.length - shown.length;
  const rescan = `npx @sphior/scan run ${target === "." ? "." : quoteArg(target)}`;

  const lines: string[] = [
    `SPHIOR CODE found ${countLabel(contexts.length)} at ${minSeverity} severity or above in this project. Fix them.`,
    "",
    "For each one, open the file and read the actual code yourself (it is not included here), then apply the fix.",
    "Keep the rest of the behavior unchanged. Do not hide a finding by deleting the code path, adding a suppression comment or editing .sphiorignore: accepting a finding is a decision for a person.",
    `When you are done, run \`${rescan}\` to confirm they are gone. Then summarize what you changed and anything that still needs a human decision.`,
    "",
  ];

  shown.forEach((c, i) => {
    const loc = `${c.location.path}:${c.location.start_line}`;
    lines.push(`${i + 1}. [${c.severity}] ${loc} — ${c.title}${c.cwe ? ` (${c.cwe})` : ""}`);
    if (c.masked_preview) lines.push(`   Value (masked): ${c.masked_preview}`);
    lines.push(`   Why: ${c.why}`);
    // 「この位置を見よ」の手順は見出しの位置と重複するので除く
    const steps = c.remediation_steps.filter((s) => !s.startsWith(LOCATION_STEP_PREFIX));
    if (steps.length > 0) lines.push(`   Fix: ${steps.join(" ")}`);
    for (const a of c.also) {
      lines.push(`   Same location, also fix: ${a.title}${a.cwe ? ` (${a.cwe})` : ""}`);
    }
    lines.push("");
  });

  if (rest > 0) {
    lines.push(`${countLabel(rest)} more at this level are not listed here. Fix the ones above first; the re-scan will show the rest.`);
    lines.push("");
  }
  lines.push("A person must review these changes before they are merged.");
  return lines.join("\n");
}

function countLabel(n: number): string {
  return n === 1 ? "1 security issue" : `${n} security issues`;
}

/** 空白や引用符を含むパスを、利用者がそのまま貼れる形にする。 */
function quoteArg(s: string): string {
  return /^[\w./@:+-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}
