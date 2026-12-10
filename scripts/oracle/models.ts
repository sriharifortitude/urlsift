// What each oracle compares: the real parser's output, in the shape its
// harness writes, and the model's output in the same shape.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { urlsplit } from "../../src/parsers/python.ts";
import { api, parse } from "../../src/whatwg/url.ts";

type Result = Record<string, unknown> | null;

export interface Oracle {
  real(inputs: string[], out: string): { version: string; results: Result[] };
  model(input: string): Result;
  host(r: Result): string | undefined;
  known?(input: string, real: Result, model: Result): string | undefined;
}

function harnessOutput(out: string, name: string): { version: string; results: Result[] } {
  return JSON.parse(readFileSync(join(out, `${name}.json`), "utf8")) as { version: string; results: Result[] };
}

const unbracket = (h: string): string => (h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h);

function whatwgModel(input: string): Result {
  const u = parse(input);
  return u === null ? null : { ...api(u) };
}

function whatwgReal(input: string): Result {
  try {
    const u = new URL(input);
    return { href: u.href, origin: u.origin, protocol: u.protocol, username: u.username, password: u.password, host: u.host, hostname: u.hostname, port: u.port, pathname: u.pathname, search: u.search, hash: u.hash };
  } catch {
    return null;
  }
}

// Where Node's URL (ada) and the URL Standard part ways. The model follows
// the standard; the README describes each.
function nodeDiffers(input: string, real: Result, model: Result): string | undefined {
  if (real !== null && model === null && /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]/.test(input)) {
    return "Node accepts a label that breaks the RFC 5893 bidi rule, which UTS 46 applies to every label of a bidi domain name";
  }
  if (real === null && model !== null && /(^|\.)xn--/.test(String(model.hostname))) {
    return "Node rejects an ASCII xn-- label that is not valid Punycode; the URL Standard now lowercases ASCII hosts without IDNA (toascii.json expects xn--a to parse)";
  }
  if (real !== null && model !== null && model.protocol === "file:" && real.pathname !== model.pathname && /\/[A-Za-z][:|][^/]/.test(String(real.pathname))) {
    const rest = ["origin", "protocol", "username", "password", "host", "hostname", "port", "search", "hash"] as const;
    if (rest.every((k) => real[k] === model[k])) return "Node treats a file: path segment that starts with a letter and a colon as a drive letter when shortening the path";
  }
  return undefined;
}

// Error messages are not compared, only where an error is raised.
function pythonShape(r: Result): Result {
  if (r === null || r.error) return { error: true };
  return { ...r, portError: r.portError !== null };
}

export const MODELS = {
  whatwg: {
    real: (inputs: string[]) => ({ version: `node ${process.version}, ada ${process.versions.ada ?? "?"}`, results: inputs.map(whatwgReal) }),
    model: whatwgModel,
    host: (r: Result) => (r === null || r.hostname === "" ? undefined : unbracket(String(r.hostname))),
    known: nodeDiffers,
  },
  python: {
    real: (_inputs: string[], out: string) => {
      const r = harnessOutput(out, "python");
      return { version: `python ${r.version}`, results: r.results.map(pythonShape) };
    },
    model: (input: string) => pythonShape({ ...urlsplit(input) }),
    host: (r: Result) => (r === null || r.error !== null || r.hostname === null ? undefined : String(r.hostname)),
  },
} satisfies Record<string, Oracle>;

export type ParserName = keyof typeof MODELS;
