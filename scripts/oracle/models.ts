// What each oracle compares: the real parser's output, in the shape its
// harness writes, and the model's output in the same shape.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type Address, dottedQuad, formatAddress, ipv6, pythonAddress } from "../../src/address.ts";
import { decode } from "../../src/idna/punycode.ts";
import { toASCII } from "../../src/idna/uts46.ts";
import { goParse } from "../../src/parsers/go.ts";
import { readAll } from "../../src/readings.ts";
import { javaURI } from "../../src/parsers/java.ts";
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

// Node's host, decoded back to Unicode, fails UTS 46 with CheckBidi and
// passes, unchanged, without it.
function onlyBidi(hostname: string): boolean {
  const unicode = hostname
    .split(".")
    .map((l) => (l.startsWith("xn--") ? String.fromCodePoint(...(decode(l.slice(4)) ?? [])) : l))
    .join(".");
  const opts = { useStd3AsciiRules: false, verifyDnsLength: false };
  return toASCII(unicode, opts) === null && toASCII(unicode, { ...opts, checkBidi: false }) === hostname;
}

// Where Node's URL (ada) and the URL Standard part ways. The model follows
// the standard; the README describes each.
function nodeDiffers(_input: string, real: Result, model: Result): string | undefined {
  if (real !== null && model === null && onlyBidi(real.hostname as string)) {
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

// glibc takes an interface name as the zone of a link-local or node-local
// address when the machine has that interface (__inet6_scopeid_pton), so the
// answer depends on the runner; the check uses the model as if it does not.
function glibcInterfaceZone(_input: string, real: Result, model: Result): string | undefined {
  if (real === null || model === null || real.error || model.error) return undefined;
  if (typeof real.numeric !== "string" || model.numeric !== null) return undefined;
  if (JSON.stringify({ ...real, numeric: null }) !== JSON.stringify({ ...model, numeric: null })) return undefined;
  const host = String(real.hostname);
  const pct = host.indexOf("%");
  const a = pct < 0 ? null : ipv6(host.slice(0, pct));
  if (a === null || a.v !== 6 || /^[0-9]+$/.test(host.slice(pct + 1))) return undefined;
  const p0 = a.pieces[0] ?? 0;
  const local = (p0 & 0xffc0) === 0xfe80 || ((p0 & 0xff00) === 0xff00 && ((p0 & 0xf) === 1 || (p0 & 0xf) === 2));
  return local ? "glibc took an interface name that this machine has as the zone of a link-local address" : undefined;
}

// A literal address as a harness prints it, in one form, without its zone.
function addressText(s: unknown): string | null {
  if (typeof s !== "string") return null;
  const bare = s.replace(/%.*/, "");
  const q = dottedQuad(bare);
  const a: Address | null = q ? { v: 4, bytes: q } : ipv6(bare);
  return a ? formatAddress(a) : `unparsed ${s}`;
}

// Where the model's client connects, as a literal, or null for a name.
function modelLiteral(input: string, parser: "python" | "go" | "java"): string | null {
  const t = readAll(input, [parser])[0]?.target;
  return t?.kind === "address" ? formatAddress({ ...t.address, zone: "" } as Address) : null;
}

// Error messages are not compared, only where an error is raised.
function pythonShape(r: Result): Result {
  if (r === null || r.error) return { error: true };
  const out: Record<string, unknown> = { ...r, portError: r.portError !== null && r.portError !== false };
  if ("numeric" in r) out.numeric = addressText(r.numeric);
  return out;
}

const GO_FIELDS = ["addr", "scheme", "opaque", "user", "username", "password", "passwordSet", "host", "path", "rawPath", "omitHost", "forceQuery", "rawQuery", "fragment", "rawFragment", "hostname", "port"] as const;
const hex = (s: string): string => [...s].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");

// The harness leaves out empty strings and false; both sides are filled in
// to the same set of keys.
function goShape(r: Result): Result {
  if (r === null || (r.error !== null && r.error !== undefined)) return { error: true };
  const out: Record<string, unknown> = Object.fromEntries(GO_FIELDS.map((k) => [k, r[k] ?? (k === "user" || k === "passwordSet" || k === "omitHost" || k === "forceQuery" ? false : "")]));
  out.addr = r.addr ? addressText(r.addr) : null;
  return out;
}

function goModel(input: string): Result {
  const u = goParse(input);
  if (u.error !== null) return { error: true };
  const flat: Record<string, unknown> = { error: null, user: u.user !== null, username: hex(u.user?.username ?? ""), password: hex(u.user?.password ?? ""), passwordSet: u.user?.passwordSet ?? false, omitHost: u.omitHost, forceQuery: u.forceQuery };
  for (const k of ["scheme", "opaque", "host", "path", "rawPath", "rawQuery", "fragment", "rawFragment", "hostname", "port"] as const) flat[k] = hex(u[k]);
  flat.addr = modelLiteral(input, "go");
  return goShape(flat);
}

const fromHex = (h: string): string => new TextDecoder().decode(Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16)));

const errorShape = (r: Result): Result => (r === null || r.error ? { error: true } : r);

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
    model: (input: string) => {
      const r = pythonShape({ ...urlsplit(input) });
      if (!r || r.error || !r.hostname) return r;
      // The harness asks getaddrinfo about the hostname whatever the port.
      const a = pythonAddress(r.hostname as string, false);
      return { ...r, numeric: a ? formatAddress({ ...a, zone: "" } as Address) : null };
    },
    host: (r: Result) => (r === null || r.error !== null || r.hostname === null ? undefined : (r.hostname as string)),
    known: glibcInterfaceZone,
  },
  go: {
    real: (_inputs: string[], out: string) => {
      const r = harnessOutput(out, "go");
      return { version: r.version, results: r.results.map(goShape) };
    },
    model: goModel,
    host: (r: Result) => (r === null || r.error === true || r.hostname === "" ? undefined : fromHex(r.hostname as string).toLowerCase()),
  },
  java: {
    real: (_inputs: string[], out: string) => {
      const r = harnessOutput(out, "java");
      return { version: `java ${r.version}`, results: r.results.map(errorShape) };
    },
    model: (input: string) => {
      const r = errorShape({ ...javaURI(input) });
      if (r === null || r.error) return r;
      const t = readAll(input, ["java"])[0]?.target;
      return { ...r, v4: t?.kind === "address" && t.address.v === 4 ? t.text : null };
    },
    host: (r: Result) => (r === null || r.error === true || r.host === null ? undefined : unbracket(r.host as string).toLowerCase()),
  },
} satisfies Record<string, Oracle>;

export type ParserName = keyof typeof MODELS;
