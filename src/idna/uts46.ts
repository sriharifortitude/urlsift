// UTS 46 processing and ToASCII with the options the URL Standard's "domain
// to ASCII" uses: CheckHyphens=false, CheckBidi=true, CheckJoiners=true,
// Transitional_Processing=false, IgnoreInvalidPunycode=false, and
// UseSTD3ASCIIRules and VerifyDnsLength both set to beStrict.

import { decode, encode } from "./punycode.ts";
import { BIDI, BIDI_CLASSES, JOINING, JOINING_TYPES, MAPPINGS, STATUS, VIRAMA } from "./tables.ts";

interface RangeTable {
  starts: Int32Array;
  values: Int32Array;
}

function table(encoded: string): RangeTable {
  const pairs = encoded.split(",");
  const starts = new Int32Array(pairs.length);
  const values = new Int32Array(pairs.length);
  let start = 0;
  pairs.forEach((pair, i) => {
    const [delta, value] = pair.split(".");
    start += parseInt(delta ?? "", 36);
    starts[i] = start;
    values[i] = parseInt(value ?? "", 36);
  });
  return { starts, values };
}

function lookup(t: RangeTable, cp: number): number {
  let lo = 0;
  let hi = t.starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((t.starts[mid] ?? 0) <= cp) lo = mid;
    else hi = mid - 1;
  }
  return t.values[lo] ?? 0;
}

const status = table(STATUS);
const mappings = MAPPINGS.split(",").map((m) => m.split(" ").map((c) => parseInt(c, 36)));
const bidi = table(BIDI);
const joining = table(JOINING);
const virama = new Set(VIRAMA.split(",").map((c) => parseInt(c, 36)));

const VALID = 0;
const IGNORED = 1;
const DISALLOWED = 2;

const bidiClass = (cp: number): string => BIDI_CLASSES[lookup(bidi, cp)] ?? "L";
const joiningType = (cp: number): string => JOINING_TYPES[lookup(joining, cp)] ?? "U";

function codePoints(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) out.push(ch.codePointAt(0) ?? 0);
  return out;
}

function str(cps: readonly number[]): string {
  let s = "";
  for (let i = 0; i < cps.length; i += 4096) s += String.fromCodePoint(...cps.slice(i, i + 4096));
  return s;
}

const isMark = (cp: number): boolean => /^\p{M}$/u.test(String.fromCodePoint(cp));

// RFC 5892 appendix A.1 and A.2.
function joinersOk(label: readonly number[]): boolean {
  for (let i = 0; i < label.length; i++) {
    const cp = label[i];
    if (cp !== 0x200c && cp !== 0x200d) continue;
    if (i > 0 && virama.has(label[i - 1] ?? -1)) continue;
    if (cp === 0x200d) return false;
    let j = i - 1;
    while (j >= 0 && joiningType(label[j] ?? 0) === "T") j--;
    const before = j >= 0 ? joiningType(label[j] ?? 0) : "";
    let k = i + 1;
    while (k < label.length && joiningType(label[k] ?? 0) === "T") k++;
    const after = k < label.length ? joiningType(label[k] ?? 0) : "";
    if (!(before === "L" || before === "D") || !(after === "R" || after === "D")) return false;
  }
  return true;
}

const RTL_ALLOWED = new Set(["R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"]);
const LTR_ALLOWED = new Set(["L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"]);

// RFC 5893 section 2, rules 1 to 6.
function bidiOk(label: readonly number[]): boolean {
  const classes = label.map(bidiClass);
  const first = classes[0];
  let end = classes.length - 1;
  while (end >= 0 && classes[end] === "NSM") end--;
  const last = classes[end];
  if (first === "R" || first === "AL") {
    if (!classes.every((c) => RTL_ALLOWED.has(c))) return false;
    if (!(last === "R" || last === "AL" || last === "EN" || last === "AN")) return false;
    return !(classes.includes("EN") && classes.includes("AN"));
  }
  if (first !== "L") return false;
  if (!classes.every((c) => LTR_ALLOWED.has(c))) return false;
  return last === "L" || last === "EN";
}

export interface Options {
  useStd3AsciiRules: boolean;
  verifyDnsLength: boolean;
}

function valid(label: readonly number[], opts: Options): boolean {
  const s = str(label);
  if (s.normalize("NFC") !== s) return false;
  if (s.startsWith("xn--")) return false;
  if (label.includes(0x2e)) return false;
  if (label.length > 0 && isMark(label[0] ?? 0)) return false;
  for (const cp of label) {
    if (lookup(status, cp) !== VALID) return false;
    if (opts.useStd3AsciiRules && cp < 0x80 && !/[a-z0-9-]/.test(String.fromCharCode(cp))) return false;
  }
  return joinersOk(label);
}

// UTS 46 section 4 (Processing), returning the labels and whether an error
// was recorded.
function processDomain(domain: string, opts: Options): { labels: number[][]; error: boolean } {
  const mapped: number[] = [];
  for (const cp of codePoints(domain)) {
    const s = lookup(status, cp);
    if (s === IGNORED) continue;
    if (s === VALID || s === DISALLOWED) mapped.push(cp);
    else mapped.push(...(mappings[s - 3] ?? []));
  }
  const normalized = codePoints(str(mapped).normalize("NFC"));
  const labels: number[][] = [[]];
  for (const cp of normalized) {
    if (cp === 0x2e) labels.push([]);
    else labels[labels.length - 1]?.push(cp);
  }
  let error = false;
  for (let i = 0; i < labels.length; i++) {
    const label = labels[i] ?? [];
    if (label[0] === 0x78 && label[1] === 0x6e && label[2] === 0x2d && label[3] === 0x2d) {
      if (label.some((cp) => cp >= 0x80)) {
        error = true;
        continue;
      }
      const decoded = decode(str(label.slice(4)));
      if (decoded === null) {
        error = true;
        continue;
      }
      labels[i] = decoded;
      if (decoded.length === 0 || decoded.every((cp) => cp < 0x80)) error = true;
      if (!valid(decoded, opts)) error = true;
    } else if (!valid(label, opts)) error = true;
  }
  const isBidiDomain = labels.some((l) => l.some((cp) => ["R", "AL", "AN"].includes(bidiClass(cp))));
  if (isBidiDomain && labels.some((l) => l.length > 0 && !bidiOk(l))) error = true;
  return { labels, error };
}

export function toASCII(domain: string, opts: Options): string | null {
  const { labels, error } = processDomain(domain, opts);
  if (error) return null;
  const out: string[] = [];
  for (const label of labels) {
    if (label.every((cp) => cp < 0x80)) {
      out.push(str(label));
      continue;
    }
    const encoded = encode(label);
    if (encoded === null) return null;
    out.push("xn--" + encoded);
  }
  if (opts.verifyDnsLength) {
    const total = out.join(".");
    const trimmed = total.endsWith(".") ? total.slice(0, -1) : total;
    if (trimmed.length < 1 || trimmed.length > 253) return null;
    if (out.some((l, i) => (l.length === 0 && i !== out.length - 1) || l.length > 63)) return null;
  }
  return out.join(".");
}
