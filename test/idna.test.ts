import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { decode, encode } from "../src/idna/punycode.ts";
import { toASCII } from "../src/idna/uts46.ts";

const ROOT = join(import.meta.dirname, "..");
const CONFORMANCE = join(ROOT, "testdata", "unicode", "IdnaTestV2.txt");

// CheckHyphens (V2, V3), UseSTD3ASCIIRules (U1) and VerifyDnsLength (A4_1,
// A4_2) are off in the URL Standard's non-strict domain to ASCII.
const IGNORED = new Set(["V2", "V3", "U1", "A4_1", "A4_2"]);

function unescape(s: string): string {
  return s.replace(/\\u([0-9A-Fa-f]{4})|\\x\{([0-9A-Fa-f]+)\}/g, (_, a: string | undefined, b: string | undefined) =>
    String.fromCodePoint(parseInt(a ?? b ?? "", 16)),
  );
}

interface Case {
  line: number;
  source: string;
  ascii: string | null;
}

function conformanceCases(): Case[] {
  const out: Case[] = [];
  readFileSync(CONFORMANCE, "utf8").split("\n").forEach((raw, i) => {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) return;
    const cols = line.split(";").map((c) => c.trim());
    const col = (n: number, fallback: string): string => {
      const v = cols[n] ?? "";
      if (v === "") return fallback;
      return v === '""' ? "" : unescape(v);
    };
    const source = col(0, "");
    const toUnicode = col(1, source);
    const ascii = col(3, toUnicode);
    const statusText = (cols[4] ?? "") === "" ? (cols[2] ?? "") : (cols[4] ?? "");
    const statuses = statusText.replace(/[[\]]/g, "").split(",").map((s) => s.trim()).filter((s) => s && !IGNORED.has(s));
    out.push({ line: i + 1, source, ascii: statuses.length > 0 ? null : ascii });
  });
  return out;
}

describe("UTS 46 conformance tests (IdnaTestV2.txt, Unicode 17.0.0)", () => {
  const present = existsSync(CONFORMANCE);
  if (!present && process.env.REQUIRE_UNICODE === "1") throw new Error("run scripts/fetch-unicode.sh first");
  it.skipIf(!present)("ToASCII, nontransitional, matches every line", () => {
    const failures: string[] = [];
    const cases = conformanceCases();
    for (const c of cases) {
      const got = toASCII(c.source, { useStd3AsciiRules: false, verifyDnsLength: false });
      if (got !== c.ascii) failures.push(`line ${c.line}: ${JSON.stringify(c.source)} -> ${JSON.stringify(got)}, want ${JSON.stringify(c.ascii)}`);
    }
    expect(cases.length).toBeGreaterThan(6000);
    expect(failures.slice(0, 20)).toEqual([]);
  });
});

describe("punycode", () => {
  it("round-trips the RFC 3492 sample strings", () => {
    const samples: [string, string][] = [
      ["他们为什么不说中文", "ihqwcrb4cv8a8dqg056pqjye"],
      ["Pročprostěnemluvíčesky", "Proprostnemluvesky-uyb24dma41a"],
      ["3年B組金八先生", "3B-ww4c5e180e575a65lsy2b"],
    ];
    for (const [u, p] of samples) {
      const cps = [...u].map((c) => c.codePointAt(0) ?? 0);
      expect(encode(cps)).toBe(p);
      expect(decode(p)).toEqual(cps);
    }
  });

  it("refuses non-ASCII basic code points, bad digits and overflow", () => {
    expect(decode("é-abc")).toBeNull();
    expect(decode("abc-!")).toBeNull();
    expect(decode("99999999999")).toBeNull();
    expect(decode("a-")).toEqual([0x61]);
  });
});

describe("domain to ASCII", () => {
  const plain = { useStd3AsciiRules: false, verifyDnsLength: false };
  it("maps, normalizes and encodes", () => {
    expect(toASCII("Faß.DE", plain)).toBe("xn--fa-hia.de");
    expect(toASCII("ＥＸＡＭＰＬＥ。com", plain)).toBe("example.com");
    expect(toASCII("a­b", plain)).toBe("ab");
  });
  it("applies the bidi rule to every label of a bidi domain name", () => {
    expect(toASCII("aא.com", plain)).toBeNull();
    expect(toASCII("אa.com", plain)).toBeNull();
    expect(toASCII("אב.com", plain)).toBe("xn--4dbc.com");
  });
  it("applies the joiner rules of RFC 5892 appendix A", () => {
    // ZWNJ between dual-joining letters, transparent marks skipped; ZWJ only after a virama.
    expect(toASCII("\u0628\u200c\u0628.com", plain)).toBe("xn--ngba799q.com");
    expect(toASCII("\u0628\u064b\u200c\u0628.com", plain)).toBe("xn--ngba8ho06i.com");
    expect(toASCII("\u0628\u200c\u064b\u0628.com", plain)).toBe("xn--ngba8hn06i.com");
    expect(toASCII("\u0915\u094d\u200d\u0937.com", plain)).toBe("xn--11b2ezcw70k.com");
    expect(toASCII("\u0915\u094d\u200c\u0937.com", plain)).toBe("xn--11b2ezcs70k.com");
    for (const bad of ["\u0628\u200d\u0628.com", "a\u200cb.com", "\u0628\u200c.com", "\u200c\u0628.com"]) expect(toASCII(bad, plain), bad).toBeNull();
  });
  it("applies each bidi rule, and rejects a label that starts with a mark", () => {
    expect(toASCII("\u05d0\u0301.com", plain)).toBe("xn--lsa15l.com");
    expect(toASCII("a\u0301.com", plain)).toBe("xn--1ca.com");
    expect(toASCII("a1.\u05d0.com", plain)).toBe("a1.xn--4db.com");
    expect(toASCII("\u05d01.com", plain)).toBe("xn--1-zhc.com");
    expect(toASCII("\u05d0\u0661\u05d0.com", plain)).toBe("xn--4dba84b.com");
    for (const bad of ["1a.\u05d0.com", "\u05d0\u0661\u05d01.com", "\u0301a.com"]) expect(toASCII(bad, plain), bad).toBeNull();
  });
  it("applies the strict options when asked", () => {
    const strict = { useStd3AsciiRules: true, verifyDnsLength: true };
    expect(toASCII("a_b.com", plain)).toBe("a_b.com");
    expect(toASCII("a_b.com", strict)).toBeNull();
    expect(toASCII("a..com", strict)).toBeNull();
    expect(toASCII("a.com.", strict)).toBe("a.com.");
    expect(toASCII("x".repeat(64) + ".com", strict)).toBeNull();
  });
});
