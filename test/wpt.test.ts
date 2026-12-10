import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseHost, serializeHost } from "../src/whatwg/host.ts";
import { api, parse } from "../src/whatwg/url.ts";

const WPT = join(import.meta.dirname, "..", "testdata", "wpt");

interface UrlCase {
  input: string;
  base: string | null;
  failure?: boolean;
  [key: string]: unknown;
}

function load<T>(file: string): T[] {
  return (JSON.parse(readFileSync(join(WPT, file), "utf8")) as unknown[]).filter((x): x is T => typeof x === "object" && x !== null);
}

const FIELDS = ["href", "origin", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"] as const;

function check(cases: UrlCase[]): string[] {
  const failures: string[] = [];
  for (const c of cases) {
    const base = c.base === null ? null : parse(c.base);
    const url = c.base !== null && base === null ? null : parse(c.input, base);
    const label = `${JSON.stringify(c.input)} against ${JSON.stringify(c.base)}`;
    if (c.failure === true) {
      if (url !== null) failures.push(`${label}: parsed, want failure`);
      continue;
    }
    if (url === null) {
      failures.push(`${label}: failure, want ${String(c.href)}`);
      continue;
    }
    const got = api(url);
    for (const f of FIELDS) {
      if (f === "origin" && !("origin" in c)) continue;
      if (got[f] !== c[f]) failures.push(`${label}: ${f} ${JSON.stringify(got[f])}, want ${JSON.stringify(c[f])}`);
    }
  }
  return failures;
}

describe("web-platform-tests url/resources", () => {
  it("urltestdata.json: every case", () => {
    const cases = load<UrlCase>("urltestdata.json");
    expect(cases.length).toBeGreaterThan(800);
    expect(check(cases)).toEqual([]);
  });

  it("urltestdata-javascript-only.json: every case", () => {
    expect(check(load<UrlCase>("urltestdata-javascript-only.json"))).toEqual([]);
  });

  // IdnaTestV2.json expects these to parse. Each holds a code point that is
  // unassigned in Unicode 17.0 (U+3F8CD, U+3E8AC), which IdnaMappingTable 17.0
  // marks disallowed and the UTS 46 17.0 conformance file marks V7 on the same
  // lines. Node 26's URL rejects them too. The JSON predates Unicode 17.
  const UNASSIGNED_IN_17 = /[\u{3f8cd}\u{3e8ac}]/u;

  // As url/IdnaTestV2.window.js and url/toascii.window.js do it, for URL.
  const excluded: string[] = [];
  function hostCases(file: string): string[] {
    const failures: string[] = [];
    for (const c of load<{ input: string; output: string | null }>(file)) {
      if (c.input === "") continue;
      const url = parse(`https://${c.input}/x`);
      if (c.output !== null && UNASSIGNED_IN_17.test(c.input)) {
        excluded.push(c.input);
        if (url !== null) failures.push(`${JSON.stringify(c.input)}: excluded, but parses`);
        continue;
      }
      const got = url === null ? null : api(url);
      if (c.output === null) {
        if (got !== null) failures.push(`${JSON.stringify(c.input)}: ${got.host}, want failure`);
        continue;
      }
      const want = { host: c.output, hostname: c.output, pathname: "/x", href: `https://${c.output}/x` };
      const seen = got && { host: got.host, hostname: got.hostname, pathname: got.pathname, href: got.href };
      if (JSON.stringify(seen) !== JSON.stringify(want)) failures.push(`${JSON.stringify(c.input)}: ${JSON.stringify(seen)}, want ${JSON.stringify(want)}`);
      const host = parseHost(c.input, false);
      if (host === null || serializeHost(host) !== c.output) failures.push(`${JSON.stringify(c.input)}: the host parser alone disagrees`);
    }
    return failures;
  }

  it("IdnaTestV2.json: every case", () => {
    expect(load("IdnaTestV2.json").length).toBeGreaterThan(2600);
    expect(hostCases("IdnaTestV2.json")).toEqual([]);
    expect(excluded).toHaveLength(7);
  });

  it("toascii.json: every case", () => {
    expect(hostCases("toascii.json")).toEqual([]);
  });
});
