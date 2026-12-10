// Text and JSON reports. Everything that came from the input is escaped
// before it reaches a terminal: control characters, bidi controls, and any
// other character outside printable ASCII, so that what is shown is what was
// parsed.

import { type Analysis, type Finding, SEVERITIES, type Severity } from "./findings.ts";
import { type Reading, targetText } from "./readings.ts";

export function escape(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    out += c >= 0x20 && c <= 0x7e ? ch : `\\u{${c.toString(16).toUpperCase()}}`;
  }
  return out;
}

function readingLine(r: Reading): string {
  const name = r.parser.padEnd(8);
  if (!r.accepted) return `  ${name} rejects it: ${escape(r.error ?? "")}`;
  const parts: string[] = [];
  parts.push(`host ${r.host === null ? "(none)" : escape(r.host)}`);
  if (r.port !== null) parts.push(`port ${r.port}`);
  if (r.username !== null && r.username !== "") parts.push(`user ${escape(r.username)}`);
  parts.push(`path ${escape(r.path ?? "")}`);
  const to = r.target === null ? "connects nowhere" : `connects to ${escape(targetText(r.target))}`;
  return `  ${name} ${parts.join(", ")}; ${to}`;
}

function findingLine(f: Finding): string {
  return `  ${f.id} ${f.severity.padEnd(6)} ${escape(f.message)}`;
}

export function text(analyses: readonly Analysis[]): string {
  const lines: string[] = [];
  const all: Finding[] = [];
  analyses.forEach((a, i) => {
    if (i > 0) lines.push("");
    lines.push(escape(a.input));
    for (const r of a.readings) lines.push(readingLine(r));
    for (const f of a.findings) lines.push(findingLine(f));
    all.push(...a.findings);
  });
  lines.push("");
  if (all.length === 0) lines.push("no findings");
  else {
    const counts = SEVERITIES.map((s) => [s, all.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0);
    lines.push(`${all.length} finding(s): ${counts.map(([s, n]) => `${n} ${s}`).join(", ")}`);
  }
  return lines.join("\n") + "\n";
}

// JSON with every non-ASCII character escaped, so that it is safe to print.
export function json(analyses: readonly Analysis[]): string {
  return JSON.stringify(analyses, null, 2).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`) + "\n";
}

export function atOrAbove(findings: readonly Finding[], level: Severity | "none"): boolean {
  if (level === "none") return false;
  const limit = SEVERITIES.indexOf(level);
  return findings.some((f) => SEVERITIES.indexOf(f.severity) <= limit);
}
