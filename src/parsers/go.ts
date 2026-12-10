// Go's net/url.Parse (Go 1.27, src/net/url/url.go) and net/netip.ParseAddr.
// Go strings are bytes, so this works on "byte strings": JavaScript strings
// whose characters are all below 256, one per byte of the UTF-8 input.

export interface GoURL {
  error: string | null;
  scheme: string;
  opaque: string;
  user: { username: string; password: string; passwordSet: boolean } | null;
  host: string;
  path: string;
  rawPath: string;
  omitHost: boolean;
  forceQuery: boolean;
  rawQuery: string;
  fragment: string;
  rawFragment: string;
  hostname: string;
  port: string;
}

export function toBytes(s: string): string {
  let out = "";
  for (const b of new TextEncoder().encode(s)) out += String.fromCharCode(b);
  return out;
}

export function fromBytes(s: string): string {
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

const PATH = 1;
const PATH_SEGMENT = 2;
const HOST = 4;
const ZONE = 8;
const USER_PASSWORD = 16;
const QUERY_COMPONENT = 32;
const FRAGMENT = 64;
type Mode = number;

const isAlnum = (c: number): boolean => (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39);
const ishex = (c: number): boolean => (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
const unhex = (c: number): number => (c <= 0x39 ? c - 0x30 : (c | 0x20) - 0x61 + 10);

export function shouldEscape(c: number, mode: Mode): boolean {
  if (isAlnum(c)) return false;
  if ((mode === HOST || mode === ZONE) && "!$&'()*+,;=:[]<>\"".includes(String.fromCharCode(c))) return false;
  const ch = String.fromCharCode(c);
  if ("-_.~".includes(ch)) return false;
  if ("$&+,/:;=?@".includes(ch)) {
    switch (mode) {
      case PATH:
        return ch === "?";
      case PATH_SEGMENT:
        return ch === "/" || ch === ";" || ch === "," || ch === "?";
      case USER_PASSWORD:
        return ch === "@" || ch === "/" || ch === "?" || ch === ":";
      case QUERY_COMPONENT:
        return true;
      case FRAGMENT:
        return false;
    }
  }
  if (mode === FRAGMENT && "!()*".includes(ch)) return false;
  return true;
}

class GoError extends Error {}

function unescape(s: string, mode: Mode): string {
  let n = 0;
  for (let i = 0; i < s.length; ) {
    const c = s.charCodeAt(i);
    if (c === 0x25) {
      n++;
      if (i + 2 >= s.length || !ishex(s.charCodeAt(i + 1)) || !ishex(s.charCodeAt(i + 2))) throw new GoError("invalid URL escape");
      if (mode === HOST && unhex(s.charCodeAt(i + 1)) < 8 && s.slice(i, i + 3) !== "%25") throw new GoError("invalid URL escape");
      if (mode === ZONE) {
        const v = (unhex(s.charCodeAt(i + 1)) << 4) | unhex(s.charCodeAt(i + 2));
        if (s.slice(i, i + 3) !== "%25" && v !== 0x20 && shouldEscape(v, ZONE)) throw new GoError("invalid URL escape");
      }
      i += 3;
    } else {
      if ((mode === HOST || mode === ZONE) && c < 0x80 && shouldEscape(c, mode)) throw new GoError("invalid character in host name");
      i++;
    }
  }
  if (n === 0) return s;
  let t = "";
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) === 0x25) {
      t += String.fromCharCode((unhex(s.charCodeAt(i + 1)) << 4) | unhex(s.charCodeAt(i + 2)));
      i += 2;
    } else t += s[i];
  }
  return t;
}

const HEX_UPPER = "0123456789ABCDEF";

function escape(s: string, mode: Mode): string {
  let t = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!shouldEscape(c, mode)) t += s[i];
    else if (c === 0x20 && mode === QUERY_COMPONENT) t += "+";
    else t += "%" + (HEX_UPPER[c >> 4] ?? "") + (HEX_UPPER[c & 15] ?? "");
  }
  return t;
}

function getScheme(raw: string): [string, string] {
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if ((c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a)) continue;
    if ((c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2d || c === 0x2e) {
      if (i === 0) return ["", raw];
      continue;
    }
    if (c === 0x3a) {
      if (i === 0) throw new GoError("missing protocol scheme");
      return [raw.slice(0, i), raw.slice(i + 1)];
    }
    return ["", raw];
  }
  return ["", raw];
}

function validOptionalPort(port: string): boolean {
  if (port === "") return true;
  if (port[0] !== ":") return false;
  return /^[0-9]*$/.test(port.slice(1));
}

// netip.parseIPv4Fields: four decimal fields, no leading zeros.
export function goParseIPv4(s: string): number[] | null {
  const fields: number[] = [];
  let val = 0;
  let digLen = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) {
      if (digLen === 1 && val === 0) return null;
      val = val * 10 + c - 0x30;
      digLen++;
      if (val > 255) return null;
    } else if (c === 0x2e) {
      if (i === 0 || i === s.length - 1 || s[i - 1] === ".") return null;
      if (fields.length === 3) return null;
      fields.push(val);
      val = 0;
      digLen = 0;
    } else return null;
  }
  if (fields.length < 3) return null;
  fields.push(val);
  return fields;
}

// netip.ParseAddr: the 16 bytes (IPv4 as 4 bytes) and the zone, or null.
export function goParseAddr(s: string): { bytes: number[]; zone: string } | null {
  for (let i = 0; i < s.length; i++) {
    if (s[i] === ".") {
      const v4 = goParseIPv4(s);
      return v4 && { bytes: v4, zone: "" };
    }
    if (s[i] === ":") return goParseIPv6(s);
    if (s[i] === "%") return null;
  }
  return null;
}

function goParseIPv6(input: string): { bytes: number[]; zone: string } | null {
  let s = input;
  let zone = "";
  const z = s.indexOf("%");
  if (z !== -1) {
    zone = s.slice(z + 1);
    s = s.slice(0, z);
    if (zone === "") return null;
  }
  const ip = new Array<number>(16).fill(0);
  let ellipsis = -1;
  if (s.length >= 2 && s[0] === ":" && s[1] === ":") {
    ellipsis = 0;
    s = s.slice(2);
    if (s.length === 0) return { bytes: ip, zone };
  }
  let i = 0;
  while (i < 16) {
    let off = 0;
    let acc = 0;
    for (; off < s.length; off++) {
      const c = s.charCodeAt(off);
      if (!ishex(c)) break;
      acc = acc * 16 + unhex(c);
      if (off > 3) return null;
      if (acc > 0xffff) return null;
    }
    if (off === 0) return null;
    if (off < s.length && s[off] === ".") {
      if (ellipsis < 0 && i !== 12) return null;
      if (i + 4 > 16) return null;
      const v4 = goParseIPv4(s);
      if (v4 === null) return null;
      ip.splice(i, 4, ...v4);
      s = "";
      i += 4;
      break;
    }
    ip[i] = acc >> 8;
    ip[i + 1] = acc & 0xff;
    i += 2;
    s = s.slice(off);
    if (s.length === 0) break;
    if (s[0] !== ":") return null;
    if (s.length === 1) return null;
    s = s.slice(1);
    if (s[0] === ":") {
      if (ellipsis >= 0) return null;
      ellipsis = i;
      s = s.slice(1);
      if (s.length === 0) break;
    }
  }
  if (s.length !== 0) return null;
  if (i < 16) {
    if (ellipsis < 0) return null;
    const n = 16 - i;
    for (let j = i - 1; j >= ellipsis; j--) ip[j + n] = ip[j] ?? 0;
    for (let j = ellipsis; j < ellipsis + n; j++) ip[j] = 0;
  } else if (ellipsis >= 0) return null;
  return { bytes: ip, zone };
}

function parseHost(scheme: string, host: string): string {
  const open = host.lastIndexOf("[");
  if (open > 0) throw new GoError("invalid IP-literal");
  if (open === 0) {
    const close = host.lastIndexOf("]");
    if (close < 0) throw new GoError("missing ']' in host");
    const colonPort = host.slice(close + 1);
    if (!validOptionalPort(colonPort)) throw new GoError("invalid port after host");
    const unescapedColonPort = unescape(colonPort, HOST);
    const hostname = host.slice(1, close);
    const zoneIdx = hostname.indexOf("%25");
    const unescaped =
      zoneIdx >= 0 ? unescape(hostname.slice(0, zoneIdx), HOST) + unescape(hostname.slice(zoneIdx), ZONE) : unescape(hostname, HOST);
    const addr = goParseAddr(unescaped);
    if (addr === null) throw new GoError("invalid host");
    if (addr.bytes.length === 4) throw new GoError("invalid IP-literal");
    return "[" + unescaped + "]" + unescapedColonPort;
  }
  let i = host.indexOf(":");
  if (i !== -1) {
    const last = host.lastIndexOf(":");
    if (last !== i && scheme !== "http" && scheme !== "https") i = last;
    if (!validOptionalPort(host.slice(i))) throw new GoError("invalid port after host");
  }
  return unescape(host, HOST);
}

const USERINFO_OK = /^[A-Za-z0-9\-._:~!$&'()*+,;=%@]*$/;

function parseAuthority(scheme: string, authority: string): { user: GoURL["user"]; host: string } {
  const i = authority.lastIndexOf("@");
  const host = parseHost(scheme, i < 0 ? authority : authority.slice(i + 1));
  if (i < 0) return { user: null, host };
  const userinfo = authority.slice(0, i);
  // validUserinfo ranges over runes; every allowed rune is ASCII.
  if (!USERINFO_OK.test(userinfo)) throw new GoError("net/url: invalid userinfo");
  if (!userinfo.includes(":")) return { user: { username: unescape(userinfo, USER_PASSWORD), password: "", passwordSet: false }, host };
  const c = userinfo.indexOf(":");
  return {
    user: { username: unescape(userinfo.slice(0, c), USER_PASSWORD), password: unescape(userinfo.slice(c + 1), USER_PASSWORD), passwordSet: true },
    host,
  };
}

function splitHostPort(hostPort: string): [string, string] {
  let host = hostPort;
  let port = "";
  const colon = host.lastIndexOf(":");
  if (colon !== -1 && validOptionalPort(host.slice(colon))) {
    port = host.slice(colon + 1);
    host = host.slice(0, colon);
  }
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  return [host, port];
}

function empty(): GoURL {
  return {
    error: null, scheme: "", opaque: "", user: null, host: "", path: "", rawPath: "", omitHost: false,
    forceQuery: false, rawQuery: "", fragment: "", rawFragment: "", hostname: "", port: "",
  };
}

function parseNoFragment(raw: string): GoURL {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(raw)) throw new GoError("net/url: invalid control character in URL");
  const url = empty();
  if (raw === "*") {
    url.path = "*";
    return url;
  }
  let rest: string;
  [url.scheme, rest] = getScheme(raw);
  url.scheme = url.scheme.toLowerCase();
  if (rest.endsWith("?") && rest.indexOf("?") === rest.length - 1) {
    url.forceQuery = true;
    rest = rest.slice(0, -1);
  } else {
    const q = rest.indexOf("?");
    if (q >= 0) {
      url.rawQuery = rest.slice(q + 1);
      rest = rest.slice(0, q);
    }
  }
  if (!rest.startsWith("/")) {
    if (url.scheme !== "") {
      url.opaque = rest;
      return url;
    }
    const slash = rest.indexOf("/");
    if ((slash < 0 ? rest : rest.slice(0, slash)).includes(":")) throw new GoError("first path segment in URL cannot contain colon");
  }
  if ((url.scheme !== "" || !rest.startsWith("///")) && rest.startsWith("//")) {
    let authority = rest.slice(2);
    rest = "";
    const slash = authority.indexOf("/");
    if (slash >= 0) {
      rest = authority.slice(slash);
      authority = authority.slice(0, slash);
    }
    const a = parseAuthority(url.scheme, authority);
    url.user = a.user;
    url.host = a.host;
  } else if (url.scheme !== "" && rest.startsWith("/")) url.omitHost = true;
  url.path = unescape(rest, PATH);
  url.rawPath = escape(url.path, PATH) === rest ? "" : rest;
  return url;
}

// url.Parse on the UTF-8 bytes of the input, as a byte string.
export function goParseBytes(raw: string): GoURL {
  try {
    const hash = raw.indexOf("#");
    const u = hash < 0 ? raw : raw.slice(0, hash);
    const frag = hash < 0 ? "" : raw.slice(hash + 1);
    const url = parseNoFragment(u);
    if (frag !== "") {
      url.fragment = unescape(frag, FRAGMENT);
      url.rawFragment = escape(url.fragment, FRAGMENT) === frag ? "" : frag;
    }
    [url.hostname, url.port] = splitHostPort(url.host);
    return url;
  } catch (e) {
    if (e instanceof GoError) return { ...empty(), error: e.message };
    throw e;
  }
}

export function goParse(input: string): GoURL {
  return goParseBytes(toBytes(input));
}
