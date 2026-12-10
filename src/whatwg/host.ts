// The URL Standard's host parser (section 3.5) and serializer.

import { toASCII } from "../idna/uts46.ts";
import { asciiLower, codePoints, hexValue, isDigit, isHexDigit, pct, percentDecodeBytes, utf8 } from "../text.ts";

export type Host =
  | { kind: "domain"; value: string }
  | { kind: "ipv4"; value: number }
  | { kind: "ipv6"; value: number[] }
  | { kind: "opaque"; value: string }
  | { kind: "empty"; value: "" };

const FORBIDDEN_HOST = new Set([0x00, 0x09, 0x0a, 0x0d, 0x20, 0x23, 0x2f, 0x3a, 0x3c, 0x3e, 0x3f, 0x40, 0x5b, 0x5c, 0x5d, 0x5e, 0x7c]);

export const isForbiddenHost = (c: number): boolean => FORBIDDEN_HOST.has(c);
export const isForbiddenDomain = (c: number): boolean => FORBIDDEN_HOST.has(c) || c <= 0x1f || c === 0x25 || c === 0x7f;

// Returns the number, or null for failure. Large values are returned
// approximately; every caller only compares them with 2^32 or less.
export function parseIPv4Number(input: string): number | null {
  if (input === "") return null;
  let radix = 10;
  let s = input;
  if (s.length >= 2 && s[0] === "0" && (s[1] === "x" || s[1] === "X")) {
    s = s.slice(2);
    radix = 16;
  } else if (s.length >= 2 && s[0] === "0") {
    s = s.slice(1);
    radix = 8;
  }
  if (s === "") return 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok = radix === 10 ? isDigit(c) : radix === 16 ? isHexDigit(c) : c >= 0x30 && c <= 0x37;
    if (!ok) return null;
  }
  let v = 0;
  for (let i = 0; i < s.length; i++) v = v * radix + hexValue(s.charCodeAt(i));
  return v;
}

export function endsInANumber(input: string): boolean {
  const parts = input.split(".");
  if (parts[parts.length - 1] === "") {
    if (parts.length === 1) return false;
    parts.pop();
  }
  const last = parts[parts.length - 1] ?? "";
  if (last !== "" && /^[0-9]+$/.test(last)) return true;
  return parseIPv4Number(last) !== null;
}

export function parseIPv4(input: string): number | null {
  const parts = input.split(".");
  if (parts[parts.length - 1] === "" && parts.length > 1) parts.pop();
  if (parts.length > 4) return null;
  const numbers: number[] = [];
  for (const part of parts) {
    const n = parseIPv4Number(part);
    if (n === null) return null;
    numbers.push(n);
  }
  const last = numbers.pop() ?? 0;
  if (numbers.some((n) => n > 255)) return null;
  if (last >= 256 ** (4 - numbers.length)) return null;
  let ipv4 = last;
  numbers.forEach((n, i) => {
    ipv4 += n * 256 ** (3 - i);
  });
  return ipv4;
}

export function parseIPv6(input: string): number[] | null {
  const address = [0, 0, 0, 0, 0, 0, 0, 0];
  let pieceIndex = 0;
  let compress: number | null = null;
  const s = codePoints(input);
  let p = 0;
  if (s[0] === 0x3a) {
    if (s[1] !== 0x3a) return null;
    p += 2;
    pieceIndex++;
    compress = pieceIndex;
  }
  while (p < s.length) {
    if (pieceIndex === 8) return null;
    if (s[p] === 0x3a) {
      if (compress !== null) return null;
      p++;
      pieceIndex++;
      compress = pieceIndex;
      continue;
    }
    let value = 0;
    let length = 0;
    while (length < 4 && p < s.length && isHexDigit(s[p] ?? 0)) {
      value = value * 16 + hexValue(s[p] ?? 0);
      p++;
      length++;
    }
    if (s[p] === 0x2e) {
      if (length === 0) return null;
      p -= length;
      if (pieceIndex > 6) return null;
      let numbersSeen = 0;
      while (p < s.length) {
        let ipv4Piece: number | null = null;
        if (numbersSeen > 0) {
          if (s[p] === 0x2e && numbersSeen < 4) p++;
          else return null;
        }
        if (!isDigit(s[p] ?? 0)) return null;
        while (isDigit(s[p] ?? 0)) {
          const number = (s[p] ?? 0) - 0x30;
          if (ipv4Piece === null) ipv4Piece = number;
          else if (ipv4Piece === 0) return null;
          else ipv4Piece = ipv4Piece * 10 + number;
          if (ipv4Piece > 255) return null;
          p++;
        }
        address[pieceIndex] = (address[pieceIndex] ?? 0) * 0x100 + (ipv4Piece ?? 0);
        numbersSeen++;
        if (numbersSeen === 2 || numbersSeen === 4) pieceIndex++;
      }
      if (numbersSeen !== 4) return null;
      break;
    } else if (s[p] === 0x3a) {
      p++;
      if (p >= s.length) return null;
    } else if (p < s.length) return null;
    address[pieceIndex] = value;
    pieceIndex++;
  }
  if (compress !== null) {
    let swaps = pieceIndex - compress;
    pieceIndex = 7;
    while (pieceIndex !== 0 && swaps > 0) {
      const t = address[compress + swaps - 1] ?? 0;
      address[compress + swaps - 1] = address[pieceIndex] ?? 0;
      address[pieceIndex] = t;
      pieceIndex--;
      swaps--;
    }
  } else if (pieceIndex !== 8) return null;
  return address;
}

export function serializeIPv4(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

export function serializeIPv6(pieces: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (pieces[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && pieces[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  let out = "";
  let ignore0 = false;
  for (let i = 0; i < 8; i++) {
    if (ignore0 && pieces[i] === 0) continue;
    ignore0 = false;
    if (i === bestStart) {
      out += i === 0 ? "::" : ":";
      ignore0 = true;
      continue;
    }
    out += (pieces[i] ?? 0).toString(16);
    if (i !== 7) out += ":";
  }
  return out;
}

export function serializeHost(h: Host): string {
  if (h.kind === "ipv4") return serializeIPv4(h.value);
  if (h.kind === "ipv6") return `[${serializeIPv6(h.value)}]`;
  return h.value;
}

const C0_SET = (c: number): boolean => c <= 0x1f || c > 0x7e;

function parseOpaqueHost(input: string): Host | null {
  let out = "";
  for (const cp of codePoints(input)) {
    if (isForbiddenHost(cp)) return null;
    out += C0_SET(cp) ? utf8(cp).map(pct).join("") : String.fromCodePoint(cp);
  }
  return { kind: "opaque", value: out };
}

export function domainToASCII(domain: string, beStrict: boolean): string | null {
  let result: string | null;
  if (!beStrict && /^[\x00-\x7f]*$/.test(domain)) {
    result = asciiLower(domain);
  } else {
    result = toASCII(domain, { useStd3AsciiRules: beStrict, verifyDnsLength: beStrict });
  }
  if (result === null || result === "") return null;
  for (const cp of codePoints(result)) if (isForbiddenDomain(cp)) return null;
  return result;
}

export function parseHost(input: string, isOpaque: boolean): Host | null {
  if (input.startsWith("[")) {
    if (!input.endsWith("]")) return null;
    const v6 = parseIPv6(input.slice(1, -1));
    return v6 === null ? null : { kind: "ipv6", value: v6 };
  }
  if (isOpaque) return parseOpaqueHost(input);
  const domain = new TextDecoder("utf-8", { ignoreBOM: true }).decode(percentDecodeBytes(input));
  const ascii = domainToASCII(domain, false);
  if (ascii === null) return null;
  if (endsInANumber(ascii)) {
    const v4 = parseIPv4(ascii);
    return v4 === null ? null : { kind: "ipv4", value: v4 };
  }
  return { kind: "domain", value: ascii };
}
