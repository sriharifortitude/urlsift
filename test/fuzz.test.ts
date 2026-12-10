import { describe, expect, it } from "vitest";
import { analyze, MAX_INPUT } from "../src/findings.ts";
import { text } from "../src/report.ts";
import { parse, serialize } from "../src/whatwg/url.ts";

const ITERATIONS = Number(process.env.FUZZ_ITERATIONS ?? 3000);
const PIECES = [
  "http", "https", "file", "ftp", "foo", ":", "//", "/", "\\", "@", "%", "%2e", "%40", "%zz", "[", "]", "::", "ffff", "1", "0x7f", "077", ".", "..",
  "?", "#", "\t", "\n", " ", "\x00", "\x7f", "。", "．", "ß", "‍", "א", "ا", "̀", "xn--", "a", "-", "😀",
  "\ud800", "localhost", "169.254.169.254", "℀", "﻿", "=", ";",
];

function rng(seed: number): () => number {
  let s = seed;
  return () => {
    s = (s * 1103515245 + 12345) % 2147483648;
    return s / 2147483648;
  };
}

describe("seeded fuzzing", () => {
  it(`${ITERATIONS} generated URLs: no exception, bounded time, idempotent WHATWG serialization`, () => {
    const r = rng(7);
    for (let i = 0; i < ITERATIONS; i++) {
      let s = "";
      const n = 1 + Math.floor(r() * 24);
      for (let k = 0; k < n; k++) s += PIECES[Math.floor(r() * PIECES.length)] ?? "";
      const a = analyze(s);
      expect(text([a])).toMatch(/^[\x20-\x7e\n]*$/);
      const u = parse(s);
      if (u !== null) {
        const href = serialize(u);
        const again = parse(href);
        expect(again && serialize(again), JSON.stringify(s)).toBe(href);
      }
    }
  });

  it("pathological inputs at the length limit finish quickly", () => {
    const fill = (prefix: string, unit: string): string => (prefix + unit.repeat(MAX_INPUT)).slice(0, MAX_INPUT);
    const cases = [
      fill("http://", "%"), fill("http://", "%2"), fill("http://", "@"), fill("http://", "["), fill("http://", "1."),
      fill("http://", "0x"), fill("http://xn--", "a"), fill("http://", "é"), fill("http://", "一丁丂"),
      fill("http://a/", "../"), fill("http://", ":"), fill("http://[", "1:"), fill("", "\t"), fill("http://", "‌"),
      fill("http://", "אa"), fill("http://xn--", "99"),
    ];
    for (const c of cases) {
      const start = performance.now();
      analyze(c);
      expect(performance.now() - start, JSON.stringify(c.slice(0, 20))).toBeLessThan(2000);
    }
  });
});
