import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { decode, encode } from "../src/idna/punycode.ts";

// Node still ships punycode.js 2.1 as the deprecated "punycode" module; it
// serves here as a second implementation of RFC 3492 to compare with.
process.noDeprecation = true;
const ref = createRequire(import.meta.url)("punycode") as { decode(s: string): string; encode(s: string): string };

function rng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s / 0x100000000;
  };
}

const refDecode = (s: string): string | null => {
  try {
    return ref.decode(s);
  } catch {
    return null;
  }
};

describe("Punycode", () => {
  it("decodes and encodes the usual examples", () => {
    const str = (cps: number[] | null): string | null => (cps === null ? null : String.fromCodePoint(...cps));
    expect(str(decode("bcher-kva"))).toBe("bücher");
    expect(str(decode("BCHER-KVA"))).toBe("BüCHER");
    expect(str(decode("mnchen-3ya"))).toBe("münchen");
    expect(str(decode("tda"))).toBe("ü");
    expect(str(decode("abc-"))).toBe("abc");
    expect(str(decode(""))).toBe("");
    expect(decode("-abc")).toBeNull();
    expect(decode("é-tda")).toBeNull();
    expect(decode("99999999999")).toBeNull();
    expect(encode([..."faß"].map((c) => c.codePointAt(0) ?? 0))).toBe("fa-hia");
  });

  it("agrees with punycode.js on 30,000 random inputs each way", () => {
    const r = rng(7);
    const alphabet = "abcxyzABCXYZ0189-";
    const failures: string[] = [];
    // SAMPLE=N runs a 1/N share, for the mutation runs.
    for (let n = 0; n < 30000 / Number(process.env.SAMPLE ?? 1); n++) {
      let s = "";
      const len = 1 + Math.floor(r() * (n % 3 === 0 ? 24 : 8));
      for (let k = 0; k < len; k++) s += alphabet[Math.floor(r() * alphabet.length)];
      const got = decode(s);
      const want = refDecode(s);
      const gotText = got === null ? null : String.fromCodePoint(...got);
      if (gotText !== want) failures.push(`decode ${s}: ${gotText}, want ${want}`);

      const cps: number[] = [];
      const m = Math.floor(r() * 6);
      for (let k = 0; k < m; k++) {
        const pick = r();
        let cp = pick < 0.4 ? 0x61 + Math.floor(r() * 26) : pick < 0.8 ? 0x80 + Math.floor(r() * 0x800) : 0x10000 + Math.floor(r() * 0x100000);
        if (cp >= 0xd800 && cp <= 0xdfff) cp = 0x41;
        cps.push(cp);
      }
      const enc = encode(cps);
      const refEnc = ref.encode(String.fromCodePoint(...cps));
      if (enc !== refEnc) failures.push(`encode ${cps.join(",")}: ${enc}, want ${refEnc}`);
      if (enc !== null && JSON.stringify(decode(enc)) !== JSON.stringify(cps)) failures.push(`round trip ${cps.join(",")}`);
    }
    expect(failures.slice(0, 10)).toEqual([]);
  });
});
