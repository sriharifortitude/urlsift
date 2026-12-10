import { readFileSync } from "node:fs";
import { type Analysis, analyze, MAX_INPUT, SEVERITIES, type Severity } from "./findings.ts";
import { PARSERS, type ParserName } from "./readings.ts";
import { atOrAbove, escape, json, text } from "./report.ts";

export const VERSION = "0.1.0";

const USAGE = `usage: urlsift [options] URL...
       urlsift [options] --file FILE      one URL per line; "-" reads standard input

Shows how WHATWG URL, RFC 3986, Python's urlsplit, Go's net/url and Java's
java.net.URI read each URL, where a client built on each would connect, and
where they disagree. Nothing is resolved or fetched: a host that is not a
literal address is reported as a name.

options:
  --allow HOSTS      comma-separated allow-list (a.com, *.a.com); report readings
                     that pass it while another reading connects elsewhere
  --parsers LIST     comma-separated subset of ${PARSERS.join(",")}
  --json             write JSON instead of text
  --fail-on LEVEL    exit 1 if a finding is at or above LEVEL: high (default),
                     medium, low, info, none
  --version          print the version
`;

interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  readFile: (path: string) => string;
}

const defaultIo: Io = {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
  readFile: (path) => readFileSync(path === "-" ? 0 : path, "utf8"),
};

export function main(argv: readonly string[], io: Io = defaultIo): number {
  const urls: string[] = [];
  let allow: string[] = [];
  let parsers: ParserName[] = [...PARSERS];
  let asJson = false;
  let failOn: Severity | "none" = "high";
  const usage = (msg: string): number => {
    io.stderr(`urlsift: ${msg}\n\n${USAGE}`);
    return 2;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    const value = (): string | undefined => argv[++i];
    if (arg === "--help" || arg === "-h") {
      io.stdout(USAGE);
      return 0;
    } else if (arg === "--version") {
      io.stdout(`urlsift ${VERSION}\n`);
      return 0;
    } else if (arg === "--json") asJson = true;
    else if (arg === "--allow") {
      const v = value();
      if (v === undefined) return usage("--allow needs a list of hosts");
      allow = v.split(",").map((s) => s.trim()).filter((s) => s !== "");
    } else if (arg === "--parsers") {
      const v = value();
      const list = (v ?? "").split(",").map((s) => s.trim());
      const bad = list.filter((p) => !(PARSERS as readonly string[]).includes(p));
      if (v === undefined || bad.length > 0) return usage(`--parsers takes names from ${PARSERS.join(", ")}`);
      parsers = list as ParserName[];
    } else if (arg === "--fail-on") {
      const v = value();
      if (v !== "none" && !(SEVERITIES as readonly string[]).includes(v ?? "")) return usage("--fail-on takes high, medium, low, info or none");
      failOn = v as Severity | "none";
    } else if (arg === "--file") {
      const v = value();
      if (v === undefined) return usage("--file needs a path");
      let content: string;
      try {
        content = io.readFile(v);
      } catch (e) {
        io.stderr(`urlsift: cannot read ${escape(v)}: ${escape(e instanceof Error ? e.message : String(e))}\n`);
        return 2;
      }
      urls.push(...content.split(/\r?\n/).filter((l) => l !== ""));
    } else if (arg === "--") {
      urls.push(...argv.slice(i + 1));
      break;
    }
    else if (arg.startsWith("--")) return usage(`unknown option ${escape(arg)}`);
    else urls.push(arg);
  }
  if (urls.length === 0) return usage("no URL given");

  const analyses: Analysis[] = [];
  for (const url of urls) {
    if (url.length > MAX_INPUT) {
      io.stderr(`urlsift: skipped a URL of ${url.length} characters; the limit is ${MAX_INPUT}\n`);
      continue;
    }
    analyses.push(analyze(url, { allow, parsers }));
  }
  io.stdout(asJson ? json(analyses) : text(analyses));
  return analyses.some((a) => atOrAbove(a.findings, failOn)) ? 1 : 0;
}
