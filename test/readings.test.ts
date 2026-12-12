import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { formatAddress } from "../src/address.ts";
import { HAND_PICKED } from "../scripts/oracle/corpus.ts";
import { MODELS } from "../scripts/oracle/models.ts";
import { readAll, type Reading, targetText } from "../src/readings.ts";

// The fields of each reading, held against what the real parsers answered
// (testdata/oracle-snapshot.json) and, for WHATWG, against Node's URL.

// SAMPLE=N, as in oracle-snapshot.test.ts: hand-picked inputs and every Nth other.
const SAMPLE = Number(process.env.SAMPLE ?? 1);
const sampled = (i: number): boolean => i < HAND_PICKED.length || i % SAMPLE === 0;

type Rec = Record<string, unknown>;
const snap = JSON.parse(readFileSync(join(import.meta.dirname, "..", "testdata", "oracle-snapshot.json"), "utf8")) as {
  inputs: string[];
  results: Record<"python" | "go" | "java", Rec[]>;
};

// A URL without a port goes to its scheme's default port.
const DEFAULT: Record<string, number> = { http: 80, https: 443, ws: 80, wss: 443, ftp: 21 };
const defaultPort = (scheme: string | null | undefined): number | null => {
  const s = (scheme ?? "").toLowerCase();
  return Object.hasOwn(DEFAULT, s) ? (DEFAULT[s] ?? null) : null;
};
const fromHex = (h: unknown): string => new TextDecoder().decode(Uint8Array.from(((h ?? "") as string).match(/../g) ?? [], (x) => parseInt(x, 16)));
const literal = (r: Reading): string | null => (r.target?.kind === "address" ? formatAddress({ ...r.target.address, zone: "" } as never) : null);
const view = (r: Reading): Rec => ({
  accepted: r.accepted, scheme: r.scheme, username: r.username, password: r.password, host: r.host, port: r.port,
  path: r.path, query: r.query, fragment: r.fragment,
});

function check(parser: "python" | "go" | "java", want: (rec: Rec) => { fields: Rec; target: (r: Reading) => string | undefined }, error: RegExp): void {
  const failures: string[] = [];
  let accepted = 0;
  snap.inputs.forEach((input, i) => {
    if (!sampled(i)) return;
    const rec = snap.results[parser][i] ?? { error: true };
    const [r] = readAll(input, [parser]);
    if (!r) throw new Error("no reading");
    if (rec.error) {
      if (r.accepted || !error.test(r.error ?? "") || r.target !== null) failures.push(`${JSON.stringify(input)}: accepted or wrong error ${r.error}`);
      return;
    }
    accepted++;
    const w = want(rec);
    if (JSON.stringify(view(r)) !== JSON.stringify({ accepted: true, ...w.fields })) failures.push(`${JSON.stringify(input)}: ${JSON.stringify(view(r))}, want ${JSON.stringify(w.fields)}`);
    if (r.error !== null) failures.push(`${JSON.stringify(input)}: accepted with an error`);
    const bad = w.target(r);
    if (bad) failures.push(`${JSON.stringify(input)}: ${bad}`);
  });
  expect(accepted).toBeGreaterThan(300 / SAMPLE);
  expect(failures.slice(0, 10)).toEqual([]);
}

describe("readings against recorded real parser output", () => {
  it("python: urlsplit's attributes, and a client only when the port parses", () => {
    check("python", (rec) => ({
      fields: {
        scheme: rec.scheme || null, username: rec.username, password: rec.password, host: rec.hostname,
        port: rec.portError ? null : ((rec.port) ?? defaultPort(rec.scheme as string)),
        path: rec.path, query: rec.query || null, fragment: rec.fragment || null,
      },
      target: (r) => {
        const connects = rec.hostname !== null && !rec.portError;
        return connects === (r.target !== null) ? undefined : `target ${targetText(r.target)}`;
      },
    }), /^urlsplit raises ValueError \(.+\)$/);
  });

  it("go: the URL fields, and an address exactly when netip.ParseAddr takes the host", () => {
    check("go", (rec) => {
      const hostname = fromHex(rec.hostname);
      return {
        fields: {
          scheme: fromHex(rec.scheme) || null, username: rec.user ? fromHex(rec.username) : null,
          password: rec.passwordSet ? fromHex(rec.password) : null, host: hostname || null,
          port: rec.port ? Number(fromHex(rec.port)) : defaultPort(fromHex(rec.scheme)),
          path: fromHex(rec.opaque) || fromHex(rec.path), query: fromHex(rec.rawQuery) || null, fragment: fromHex(rec.fragment) || null,
        },
        target: (r) => {
          if (hostname === "") return r.target === null ? undefined : "target without a host";
          if (rec.addr) return literal(r) === rec.addr ? undefined : `address ${literal(r)}, want ${(rec.addr as string)}`;
          return r.target?.kind === "name" && r.target.name === hostname.toLowerCase() ? undefined : `target ${targetText(r.target)}, want the name`;
        },
      };
    }, /^url\.Parse returns an error \(.+\)$/);
  });

  it("java: the URI's raw parts, and InetAddress's reading of an IPv4 host", () => {
    check("java", (rec) => {
      const ui = rec.rawUserInfo as string | null;
      const c = ui === null ? -1 : ui.indexOf(":");
      const host = rec.host as string | null;
      return {
        fields: {
          scheme: (rec.scheme as string | null)?.toLowerCase() ?? null,
          username: ui === null ? null : c < 0 ? ui : ui.slice(0, c), password: ui === null || c < 0 ? null : ui.slice(c + 1),
          host, port: (rec.port as number) >= 0 ? rec.port : defaultPort(rec.scheme as string | null),
          path: rec.rawPath, query: rec.rawQuery, fragment: rec.rawFragment,
        },
        target: (r) => {
          if (host === null) return r.target === null ? undefined : "target without a host";
          if (rec.v4) return literal(r) === rec.v4 ? undefined : `address ${literal(r)}, want ${(rec.v4 as string)}`;
          if (host.startsWith("[")) return r.target?.kind === "address" && r.target.address.v === 6 ? undefined : "want an IPv6 address";
          return r.target?.kind === "name" && r.target.name === host.toLowerCase() ? undefined : `target ${targetText(r.target)}, want the name`;
        },
      };
    }, /^new URI throws URISyntaxException \(.+\)$/);
  });

  // Node 22's URL implements an older URL Standard and disagrees on 7 recorded inputs: it leaves
  // `^` in a path unencoded (the model writes %5E), and gives an empty path for a non-special URL
  // with a host and the path `/..` (the model gives `/`). The model follows the current standard
  // and the web-platform-tests data, as Node 24 and later do; on Node 22 this comparison is skipped.
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  it.skipIf(nodeMajor < 24)("whatwg: Node's URL, apart from the known differences", () => {
    const failures: string[] = [];
    let accepted = 0;
    for (const [i, input] of snap.inputs.entries()) {
      if (!sampled(i)) continue;
      const real = MODELS.whatwg.real([input]).results[0] ?? null;
      if (MODELS.whatwg.known(input, real, MODELS.whatwg.model(input))) continue;
      const [r] = readAll(input, ["whatwg"]);
      if (!r) throw new Error("no reading");
      if (real === null) {
        if (r.accepted || r.error !== "the URL Standard's parser returns failure") failures.push(`${JSON.stringify(input)}: accepted`);
        continue;
      }
      accepted++;
      const scheme = String(real.protocol).slice(0, -1);
      const search = String(real.search);
      const hash = String(real.hash);
      const want = {
        accepted: true, scheme, username: real.username || null, password: real.password || null, host: real.hostname || null,
        port: real.port ? Number(real.port) : defaultPort(scheme), path: real.pathname,
        query: search === "" ? r.query : search.slice(1), fragment: hash === "" ? r.fragment : hash.slice(1),
      };
      if ((search === "" && r.query !== null && r.query !== "") || (hash === "" && r.fragment !== null && r.fragment !== "")) failures.push(`${JSON.stringify(input)}: query or fragment`);
      if (JSON.stringify(view(r)) !== JSON.stringify(want)) failures.push(`${JSON.stringify(input)}: ${JSON.stringify(view(r))}, want ${JSON.stringify(want)}`);
      const special = Object.hasOwn(DEFAULT, scheme) || scheme === "file";
      const ip = String(real.hostname).startsWith("[") || (special && /^(\d+\.){3}\d+$/.test(String(real.hostname)));
      const wantTarget = real.hostname === "" ? "nowhere" : ip ? "address" : special ? "name" : "nowhere";
      const gotTarget = r.target === null ? "nowhere" : r.target.kind;
      if (gotTarget !== wantTarget) failures.push(`${JSON.stringify(input)}: target ${gotTarget}, want ${wantTarget}`);
      if (r.target?.kind === "name" && r.target.name !== real.hostname) failures.push(`${JSON.stringify(input)}: name ${r.target.name}`);
      if (r.target?.kind === "address" && String(real.hostname).replace(/^\[|\]$/g, "") !== r.target.text) failures.push(`${JSON.stringify(input)}: address ${r.target.text}`);
    }
    expect(accepted).toBeGreaterThan(600 / SAMPLE);
    expect(failures.slice(0, 10)).toEqual([]);
  });
});

describe("RFC 3986 readings", () => {
  const one = (input: string): Reading => {
    const [r] = readAll(input, ["rfc3986"]);
    if (!r) throw new Error("no reading");
    return r;
  };

  it("splits userinfo at the first colon and lowercases the scheme", () => {
    expect(view(one("FOO://u:p:q@Example.COM:8042/over?q#f"))).toEqual({
      accepted: true, scheme: "foo", username: "u", password: "p:q", host: "Example.COM", port: 8042, path: "/over", query: "q", fragment: "f",
    });
    expect(targetText(one("FOO://u:p:q@Example.COM:8042/over?q#f").target)).toBe("example.com");
    expect([one("http://u@a/").username, one("http://u@a/").password]).toEqual(["u", null]);
    expect([one("http://a/").username, one("http://a/").password]).toEqual([null, null]);
  });

  it("connects to literals as addresses and to a percent-decoded name", () => {
    expect(one("http://127.0.0.1/").target).toMatchObject({ kind: "address", text: "127.0.0.1" });
    expect(one("http://[::ffff:127.0.0.1]/").target).toMatchObject({ kind: "address", text: "::ffff:7f00:1" });
    expect(one("HTTP://a%41.com/").target).toMatchObject({ kind: "name", name: "aa.com" });
    expect(one("HTTP://a%41.com/").port).toBe(80);
    expect(one("http://[v7.a]/").target).toBeNull();
    expect(one("http:///x").target).toBeNull();
    expect(one("mailto:x@y").target).toBeNull();
    expect(one("mailto:x@y").host).toBeNull();
  });

  it("names the rule a rejected input breaks", () => {
    expect(one("http://a b/").error).toMatch(/^not an RFC 3986 URI-reference \(.+\)$/);
    expect(one("http://a b/").accepted).toBe(false);
  });
});

describe("targets", () => {
  it("prints nowhere for no target", () => {
    expect(targetText(null)).toBe("nowhere");
  });
});
