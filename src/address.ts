// Literal IP addresses: how each client stack reads a host string as one,
// and what kind of address it is. Nothing here resolves a name.

export type Address = { v: 4; bytes: number[] } | { v: 6; pieces: number[]; zone: string };

export function formatAddress(a: Address): string {
  if (a.v === 4) return a.bytes.join(".");
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && a.pieces[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j === i ? i + 1 : j;
  }
  const hex = a.pieces.map((p) => p.toString(16));
  const text = best < 0 ? hex.join(":") : `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLen).join(":")}`;
  return a.zone ? `${text}%${a.zone}` : text;
}

function fromNumber(n: number): number[] {
  return [Math.floor(n / 0x1000000) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

// The parts of an a.b.c.d address in its 1 to 4 part forms, the last part
// filling the remaining bytes, as inet_aton and Java both allow.
function fromParts(parts: number[]): number[] | null {
  if (parts.length < 1 || parts.length > 4) return null;
  const last = parts[parts.length - 1] ?? 0;
  const head = parts.slice(0, -1);
  if (head.some((p) => p > 255)) return null;
  if (last >= 256 ** (5 - parts.length)) return null;
  let n = last;
  head.forEach((p, i) => {
    n += p * 256 ** (3 - i);
  });
  return fromNumber(n);
}

// glibc's __inet_aton_exact, which getaddrinfo tries first: 1 to 4 parts,
// each decimal, octal (leading 0) or hexadecimal (0x).
export function inetAton(s: string): number[] | null {
  if (s === "" || s.length > 64) return null;
  const parts: number[] = [];
  for (const part of s.split(".")) {
    let m: RegExpExecArray | null;
    let v: number;
    if ((m = /^0[xX]([0-9a-fA-F]+)$/.exec(part))) v = parseInt(m[1] ?? "", 16);
    else if (/^0[0-7]*$/.test(part)) v = parseInt(part, 8);
    else if (/^[1-9][0-9]*$/.test(part)) v = parseInt(part, 10);
    else return null;
    if (v > 0xffffffff) return null;
    parts.push(v);
  }
  return fromParts(parts);
}

// sun.net.util.IPAddressUtil.textToNumericFormatV4 (JDK 21), which
// InetAddress.getByName uses: 1 to 4 decimal parts, leading zeros read as
// decimal.
export function javaTextToV4(s: string): number[] | null {
  if (s === "" || s.length > 15 || !/^[0-9.]+$/.test(s)) return null;
  const parts = s.split(".");
  if (parts.some((p) => p === "")) return null;
  return fromParts(parts.map((p) => parseInt(p, 10)));
}

// Strict dotted decimal: four parts, no leading zeros (RFC 3986
// IPv4address, Go's netip).
export function dottedQuad(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  if (!parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)) return null;
  return parts.map(Number);
}

// An IPv6 address in text, with an optional zone after "%". Accepts what
// any of the modelled parsers accepts in brackets; the parser itself has
// already decided whether the text is valid.
export function ipv6(text: string): Address | null {
  const pct = text.indexOf("%");
  const zone = pct < 0 ? "" : text.slice(pct + 1);
  let s = pct < 0 ? text : text.slice(0, pct);
  const lastColon = s.lastIndexOf(":");
  const last = s.slice(lastColon + 1);
  if (last.includes(".")) {
    const v4 = last.split(".").length === 4 ? javaTextToV4(last) : null;
    if (v4 === null) return null;
    const hex = (x: number, y: number): string => ((x << 8) | y).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hex(v4[0] ?? 0, v4[1] ?? 0)}:${hex(v4[2] ?? 0, v4[3] ?? 0)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const words = (h: string): number[] | null => {
    if (h === "") return [];
    const out: number[] = [];
    for (const w of h.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(w)) return null;
      out.push(parseInt(w, 16));
    }
    return out;
  };
  const hi = words(halves[0] ?? "");
  const lo = halves.length === 2 ? words(halves[1] ?? "") : [];
  if (hi === null || lo === null) return null;
  const known = hi.length + lo.length;
  if (halves.length === 1 ? known !== 8 : known > 7) return null;
  const pieces = [...hi, ...new Array<number>(8 - known).fill(0), ...lo];
  return { v: 6, pieces, zone };
}

export interface AddressClass {
  kind: "loopback" | "unspecified" | "private" | "link-local" | "metadata" | "shared" | "unique-local" | "multicast" | "reserved";
  what: string;
}

const METADATA_V4 = new Map([
  ["169.254.169.254", "the cloud metadata service (AWS, GCP, Azure, OCI and others)"],
  ["169.254.170.2", "the ECS task metadata endpoint"],
  ["100.100.100.200", "the Alibaba Cloud metadata service"],
]);

function classifyV4(b: number[]): AddressClass | null {
  const [a = 0, c = 0] = b;
  const text = b.join(".");
  const meta = METADATA_V4.get(text);
  if (meta) return { kind: "metadata", what: meta };
  if (a === 127) return { kind: "loopback", what: "loopback (127.0.0.0/8)" };
  if (a === 0) return { kind: "unspecified", what: "0.0.0.0/8, which Linux connects to the local host" };
  if (a === 10 || (a === 172 && c >= 16 && c <= 31) || (a === 192 && c === 168)) return { kind: "private", what: "private (RFC 1918)" };
  if (a === 169 && c === 254) return { kind: "link-local", what: "link-local (169.254.0.0/16)" };
  if (a === 100 && c >= 64 && c <= 127) return { kind: "shared", what: "shared address space (100.64.0.0/10)" };
  if (a >= 224 && a <= 239) return { kind: "multicast", what: "multicast" };
  if (a >= 240) return { kind: "reserved", what: "reserved (240.0.0.0/4, broadcast)" };
  if (a === 198 && (c === 18 || c === 19)) return { kind: "reserved", what: "benchmarking (198.18.0.0/15)" };
  return null;
}

// The IPv4 address an IPv6 address carries, when connecting to it reaches
// that IPv4 address: mapped, compatible, NAT64 and 6to4.
function embeddedV4(p: number[]): { bytes: number[]; how: string } | null {
  const v4 = (hi: number, lo: number): number[] => [hi >> 8, hi & 255, lo >> 8, lo & 255];
  const zeros = (from: number, to: number): boolean => p.slice(from, to).every((x) => x === 0);
  if (zeros(0, 5) && p[5] === 0xffff) return { bytes: v4(p[6] ?? 0, p[7] ?? 0), how: "an IPv4-mapped" };
  if (zeros(0, 6) && ((p[6] ?? 0) !== 0 || (p[7] ?? 0) > 1)) return { bytes: v4(p[6] ?? 0, p[7] ?? 0), how: "an IPv4-compatible" };
  if (p[0] === 0x64 && p[1] === 0xff9b && zeros(2, 6)) return { bytes: v4(p[6] ?? 0, p[7] ?? 0), how: "a NAT64" };
  if (p[0] === 0x2002) return { bytes: v4(p[1] ?? 0, p[2] ?? 0), how: "a 6to4" };
  return null;
}

export function classify(a: Address): AddressClass | null {
  if (a.v === 4) return classifyV4(a.bytes);
  const p = a.pieces;
  const embedded = embeddedV4(p);
  if (embedded) {
    const inner = classifyV4(embedded.bytes);
    return inner && { kind: inner.kind, what: `${inner.what}, as ${embedded.how} IPv6 address` };
  }
  if (p.every((x) => x === 0)) return { kind: "unspecified", what: "the unspecified IPv6 address" };
  if (p.slice(0, 7).every((x) => x === 0) && p[7] === 1) return { kind: "loopback", what: "IPv6 loopback" };
  if (p[0] === 0xfd00 && p[1] === 0x0ec2 && p.slice(2, 7).every((x) => x === 0) && p[7] === 0x254) {
    return { kind: "metadata", what: "the AWS metadata service over IPv6" };
  }
  const first = p[0] ?? 0;
  if ((first & 0xfe00) === 0xfc00) return { kind: "unique-local", what: "unique local (fc00::/7)" };
  if ((first & 0xffc0) === 0xfe80) return { kind: "link-local", what: "IPv6 link-local (fe80::/10)" };
  if ((first & 0xff00) === 0xff00) return { kind: "multicast", what: "IPv6 multicast" };
  return null;
}

const INTERNAL_NAMES = [
  { test: (n: string): boolean => n === "localhost" || n.endsWith(".localhost"), what: "a localhost name, which resolvers and browsers send to loopback" },
  { test: (n: string): boolean => n === "metadata.google.internal" || n === "metadata", what: "the GCP metadata service's name" },
  { test: (n: string): boolean => n === "instance-data" || n === "instance-data.ec2.internal", what: "the EC2 metadata service's name" },
];

export function classifyName(name: string): AddressClass | null {
  const n = name.toLowerCase().replace(/\.$/, "");
  for (const x of INTERNAL_NAMES) {
    if (x.test(n)) return { kind: n.includes("localhost") ? "loopback" : "metadata", what: x.what };
  }
  return null;
}
