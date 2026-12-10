// What the readings of one URL add up to.

import { PARSERS, readAll, type ParserName, type Reading, type Target, targetText } from "./readings.ts";

export type Severity = "high" | "medium" | "low" | "info";
export const SEVERITIES: readonly Severity[] = ["high", "medium", "low", "info"];

export interface Finding {
  id: string;
  severity: Severity;
  message: string;
  parsers: ParserName[];
}

export interface Analysis {
  input: string;
  readings: Reading[];
  findings: Finding[];
}

export const MAX_INPUT = 8192;

const strip = (h: string): string => h.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
const targetKey = (t: Target | null): string => strip(targetText(t));


const q = (s: string | null): string => `"${s ?? ""}"`;

function names(ps: readonly ParserName[]): string {
  return ps.join(", ");
}

// Groups readings by a key, keeping parser order, dropping undefined keys.
function group(readings: readonly Reading[], key: (r: Reading) => string | undefined): Map<string, ParserName[]> {
  const out = new Map<string, ParserName[]>();
  for (const r of readings) {
    const k = key(r);
    if (k === undefined) continue;
    out.set(k, [...(out.get(k) ?? []), r.parser]);
  }
  return out;
}

export interface Options {
  allow?: readonly string[];
}

export function allowed(host: string, allow: readonly string[]): boolean {
  const h = strip(host);
  return allow.some((entry) => {
    const e = strip(entry.trim());
    if (e.startsWith("*.")) return h.endsWith(e.slice(1));
    return h === e;
  });
}

export function findings(input: string, readings: readonly Reading[], opts: Options = {}): Finding[] {
  const out: Finding[] = [];
  const add = (id: string, severity: Severity, message: string, parsers: ParserName[]): void => {
    out.push({ id, severity, message, parsers });
  };
  const accepted = readings.filter((r) => r.accepted);
  const withTarget = accepted.filter((r): r is Reading & { target: Target } => r.target !== null);

  const targets = group(withTarget, (r) => targetKey(r.target));
  if (targets.size > 1) {
    const parts = [...targets].map(([t, ps]) => `${t} (${names(ps)})`);
    add("US101", "high", `the parsers connect to different hosts: ${parts.join(", ")}`, withTarget.map((r) => r.parser));
  }

  if (opts.allow && opts.allow.length > 0) {
    const allow = opts.allow;
    const passing = accepted.filter((r) => r.host !== null && r.host !== "" && allowed(r.host, allow));
    const escaping = withTarget.filter((r) => !allowed(targetText(r.target), allow));
    if (passing.length > 0 && escaping.length > 0) {
      const where = [...group(escaping, (r) => targetKey(r.target))].map(([t, ps]) => `${t} (${names(ps)})`);
      add(
        "US102", "high",
        `the host passes the allow-list for ${names(passing.map((r) => r.parser))}, but ${where.join(", ")} is not on it`,
        [...passing, ...escaping].map((r) => r.parser).filter((p, i, a) => a.indexOf(p) === i),
      );
    }
  }

  // An internal address, grouped by address. It is "hidden" when the URL does
  // not spell it the usual way, which is what defeats a blocklist that
  // compares text: 0x7f.1, 2130706433, an IPv4 address inside IPv6.
  const internal = group(withTarget, (r) => (r.target?.class ? targetKey(r.target) : undefined));
  for (const [key, ps] of internal) {
    const t = withTarget.find((r) => r.parser === ps[0])?.target as Target;
    const what = t.class?.what ?? "";
    // A zone is left out of the comparison: US112 reports it.
    const hidden = t.kind === "address" && (/IPv6 address$/.test(what) || !input.toLowerCase().includes(key.replace(/%.*/, "")));
    if (hidden) {
      // The hosts these parsers return, once each, ignoring case and brackets.
      const spellings = new Map<string, string>();
      for (const r of withTarget) {
        const h = r.host ?? "";
        if (ps.includes(r.parser) && strip(h) !== key && !spellings.has(strip(h))) spellings.set(strip(h), q(h));
      }
      const from = spellings.size > 0
        ? `from a host written as ${[...spellings.values()].join(" or ")}, which a check that compares text would not recognise`
        : `though the URL never spells it ${key}, so a check that compares text would not recognise it`;
      add("US103", "high", `${names(ps)} connect${ps.length === 1 ? "s" : ""} to ${key}, ${what}, ${from}`, ps);
    } else add("US104", "medium", `${names(ps)} connect${ps.length === 1 ? "s" : ""} to ${key}, ${what}`, ps);
  }

  const ports = group(withTarget, (r) => (r.port === null ? undefined : String(r.port)));
  if (ports.size > 1) {
    add("US105", "medium", `the parsers use different ports: ${[...ports].map(([p, ps]) => `${p} (${names(ps)})`).join(", ")}`, withTarget.map((r) => r.parser));
  }

  const rejected = readings.filter((r) => !r.accepted);
  if (accepted.length > 0 && rejected.length > 0) {
    add("US106", "low", `${names(rejected.map((r) => r.parser))} reject${rejected.length === 1 ? "s" : ""} the URL; ${names(accepted.map((r) => r.parser))} accept${accepted.length === 1 ? "s" : ""} it`, rejected.map((r) => r.parser));
  }

  const paths = group(withTarget, (r) => (r.path === null ? undefined : r.path === "" ? "/" : r.path));
  if (paths.size > 1) {
    add("US107", "low", `the parsers see different paths: ${[...paths].map(([p, ps]) => `${q(p)} (${names(ps)})`).join(", ")}`, withTarget.map((r) => r.parser));
  }

  const users = accepted.filter((r) => r.username !== null && r.username !== "");
  if (users.length > 0) {
    add("US108", "info", `${names(users.map((r) => r.parser))} find${users.length === 1 ? "s" : ""} userinfo in the URL (${[...new Set(users.map((r) => q(r.username)))].join(", ")}); a reader who takes the text before "@" for the host is misled`, users.map((r) => r.parser));
  }

   
  if (/[\t\n\r]/.test(input) || /^[\x00-\x20]|[\x00-\x20]$/.test(input)) {
    add("US109", "info", "the URL holds tabs, line breaks, or leading or trailing control characters or spaces, which WHATWG and Python remove before parsing and the others do not", []);
  }
  if (input.includes("\\")) {
    add("US110", "info", "the URL holds a backslash, which WHATWG reads as \"/\" in http(s), ws(s), ftp and file URLs and the others do not", []);
  }
   
  const nonAscii = withTarget.filter((r) => /[^\x00-\x7f]/.test(r.host ?? ""));
  const mapped = withTarget.find((r) => r.parser === "whatwg" && /[^\x00-\x7f]/.test(input) && r.host !== null);
  if (nonAscii.length > 0 || (mapped && /(^|\.)xn--/.test(mapped.host ?? ""))) {
    add("US111", "info", "the host is not ASCII: WHATWG maps it with UTS 46, Python's socket module would encode it with IDNA 2003 (not modelled), and Go and Java pass it on as it is", nonAscii.map((r) => r.parser));
  }
  const zoned = withTarget.filter((r) => r.target.kind === "address" && r.target.address.v === 6 && r.target.address.zone !== "");
  if (zoned.length > 0) {
    add("US112", "info", `${names(zoned.map((r) => r.parser))} read${zoned.length === 1 ? "s" : ""} an IPv6 zone identifier, which picks the network interface`, zoned.map((r) => r.parser));
  }

  const order = (f: Finding): number => SEVERITIES.indexOf(f.severity) * 1000 + Number(f.id.slice(2));
  return out.sort((a, b) => order(a) - order(b));
}

export function analyze(input: string, opts: Options & { parsers?: readonly ParserName[] } = {}): Analysis {
  if (input.length > MAX_INPUT) throw new RangeError(`the URL is longer than ${MAX_INPUT} characters`);
  const readings = readAll(input, opts.parsers ?? PARSERS);
  return { input, readings, findings: findings(input, readings, opts) };
}
