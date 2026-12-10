// How each modelled parser reads one URL, in one shape, and where a client
// built on that parser would connect. Offline: a host that is not an IP
// literal in that client's reading stays a name.

import { type Address, classify, classifyName, dottedQuad, formatAddress, inetAton, ipv6, javaTextToV4, type AddressClass } from "./address.ts";
import { fromBytes, goParse, goParseAddr } from "./parsers/go.ts";
import { javaURI } from "./parsers/java.ts";
import { urlsplit } from "./parsers/python.ts";
import { rfc3986 } from "./parsers/rfc3986.ts";
import { percentDecodeBytes } from "./text.ts";
import { parse as whatwgParse, serializePath, SPECIAL } from "./whatwg/url.ts";

export const PARSERS = ["whatwg", "rfc3986", "python", "go", "java"] as const;
export type ParserName = (typeof PARSERS)[number];

export const PARSER_LABELS: Record<ParserName, string> = {
  whatwg: "WHATWG URL (browsers, Node's URL, Deno, Bun)",
  rfc3986: "RFC 3986, strictly",
  python: "Python urllib.parse.urlsplit",
  go: "Go net/url.Parse",
  java: "Java java.net.URI",
};

export type Target =
  | { kind: "address"; address: Address; text: string; class: AddressClass | null }
  | { kind: "name"; name: string; class: AddressClass | null };

export interface Reading {
  parser: ParserName;
  accepted: boolean;
  error: string | null;
  scheme: string | null;
  username: string | null;
  password: string | null;
  // The host as the parser returns it, null when it finds none.
  host: string | null;
  port: number | null;
  path: string | null;
  query: string | null;
  fragment: string | null;
  // Where a client using this parser connects, or null if it cannot.
  target: Target | null;
}

// A Map, so that a scheme such as "constructor" finds nothing.
const DEFAULT_PORTS = new Map([["http", 80], ["https", 443], ["ws", 80], ["wss", 443], ["ftp", 21]]);
const defaultPort = (scheme: string | null): number | null => DEFAULT_PORTS.get((scheme ?? "").toLowerCase()) ?? null;

function addressTarget(address: Address): Target {
  return { kind: "address", address, text: formatAddress(address), class: classify(address) };
}

function nameTarget(name: string): Target {
  return { kind: "name", name, class: classifyName(name) };
}

const v4 = (bytes: number[] | null): Address | null => (bytes === null ? null : { v: 4, bytes });

function rejected(parser: ParserName, error: string): Reading {
  return {
    parser, accepted: false, error, scheme: null, username: null, password: null, host: null,
    port: null, path: null, query: null, fragment: null, target: null,
  };
}

function readWhatwg(input: string): Reading {
  const u = whatwgParse(input);
  if (u === null) return rejected("whatwg", "the URL Standard's parser returns failure");
  let target: Target | null = null;
  let host: string | null = null;
  if (u.host !== null && u.host.kind !== "empty") {
    const h = u.host;
    if (h.kind === "ipv4") target = addressTarget({ v: 4, bytes: [h.value >>> 24, (h.value >>> 16) & 255, (h.value >>> 8) & 255, h.value & 255] });
    else if (h.kind === "ipv6") target = addressTarget({ v: 6, pieces: h.value, zone: "" });
    else if (Object.hasOwn(SPECIAL, u.scheme)) target = nameTarget(h.value);
    host = h.kind === "ipv4" ? targetText(target) : h.kind === "ipv6" ? `[${targetText(target)}]` : h.value;
  }
  return {
    parser: "whatwg", accepted: true, error: null, scheme: u.scheme, username: u.username || null,
    password: u.password || null, host, port: u.port ?? defaultPort(u.scheme), path: serializePath(u),
    query: u.query, fragment: u.fragment, target,
  };
}

function readRfc3986(input: string): Reading {
  const r = rfc3986(input);
  if (r.error !== null) return rejected("rfc3986", `not an RFC 3986 URI-reference (${r.error})`);
  let target: Target | null = null;
  if (r.host !== null && r.host !== "") {
    if (r.hostKind === "ipv4") target = addressTarget(v4(dottedQuad(r.host)) as Address);
    else if (r.hostKind === "ipv6") target = addressTarget(ipv6(r.host.slice(1, -1)) as Address);
    else if (r.hostKind === "reg-name") target = nameTarget(new TextDecoder().decode(percentDecodeBytes(r.host)).toLowerCase());
  }
  const [username, password] = splitUserinfo(r.userinfo);
  return {
    parser: "rfc3986", accepted: true, error: null, scheme: r.scheme?.toLowerCase() ?? null, username, password,
    host: r.host, port: r.port ? Number(r.port) : defaultPort(r.scheme), path: r.path, query: r.query,
    fragment: r.fragment, target,
  };
}

function splitUserinfo(u: string | null): [string | null, string | null] {
  if (u === null) return [null, null];
  const c = u.indexOf(":");
  return c < 0 ? [u, null] : [u.slice(0, c), u.slice(c + 1)];
}

// Python hands the hostname to socket.getaddrinfo; glibc reads IPv4 the
// inet_aton way. A non-ASCII name would go through Python's IDNA 2003 codec
// first, which is not modelled: the name is shown as it is.
function readPython(input: string): Reading {
  const r = urlsplit(input);
  if (r.error !== null) return rejected("python", `urlsplit raises ValueError (${r.error})`);
  let target: Target | null = null;
  if (r.hostname !== null) {
    const a = v4(inetAton(r.hostname)) ?? (r.hostname.includes(":") ? ipv6(r.hostname) : null);
    target = a ? addressTarget(a) : nameTarget(r.hostname);
  }
  return {
    parser: "python", accepted: true, error: null, scheme: r.scheme || null, username: r.username, password: r.password,
    host: r.hostname, port: r.portError ? null : (r.port ?? defaultPort(r.scheme)), path: r.path,
    query: r.query || null, fragment: r.fragment || null, target: r.portError ? null : target,
  };
}

// Go's dialer takes a literal only if netip.ParseAddr does; anything else
// goes to the resolver as a name.
function readGo(input: string): Reading {
  const r = goParse(input);
  if (r.error !== null) return rejected("go", `url.Parse returns an error (${r.error})`);
  const hostname = fromBytes(r.hostname);
  let target: Target | null = null;
  if (hostname !== "") {
    const a = goParseAddr(r.hostname);
    if (a === null) target = nameTarget(hostname.toLowerCase());
    else if (a.bytes.length === 4) target = addressTarget({ v: 4, bytes: a.bytes });
    else {
      const pieces: number[] = [];
      for (let i = 0; i < 16; i += 2) pieces.push(((a.bytes[i] ?? 0) << 8) | (a.bytes[i + 1] ?? 0));
      target = addressTarget({ v: 6, pieces, zone: a.zone });
    }
  }
  return {
    parser: "go", accepted: true, error: null, scheme: r.scheme ? fromBytes(r.scheme) : null,
    username: r.user ? fromBytes(r.user.username) : null, password: r.user?.passwordSet ? fromBytes(r.user.password) : null,
    host: hostname || null, port: r.port ? Number(r.port) : defaultPort(fromBytes(r.scheme)),
    path: fromBytes(r.opaque || r.path), query: r.rawQuery ? fromBytes(r.rawQuery) : null,
    fragment: r.fragment ? fromBytes(r.fragment) : null, target,
  };
}

// HttpClient refuses a URI whose host is null. InetAddress reads an IPv4
// literal as decimal parts, leading zeros included.
function readJava(input: string): Reading {
  const r = javaURI(input);
  if (r.error !== null) return rejected("java", `new URI throws URISyntaxException (${r.error})`);
  let target: Target | null = null;
  if (r.host !== null) {
    if (r.host.startsWith("[")) target = addressTarget(ipv6(r.host.slice(1, -1)) as Address);
    else {
      const a = v4(javaTextToV4(r.host));
      target = a ? addressTarget(a) : nameTarget(r.host.toLowerCase());
    }
  }
  const [username, password] = splitUserinfo(r.rawUserInfo);
  return {
    parser: "java", accepted: true, error: null, scheme: r.scheme?.toLowerCase() ?? null, username, password,
    host: r.host, port: r.port >= 0 ? r.port : defaultPort(r.scheme), path: r.rawPath, query: r.rawQuery,
    fragment: r.rawFragment, target,
  };
}

const READERS: Record<ParserName, (input: string) => Reading> = {
  whatwg: readWhatwg,
  rfc3986: readRfc3986,
  python: readPython,
  go: readGo,
  java: readJava,
};

export function readAll(input: string, parsers: readonly ParserName[] = PARSERS): Reading[] {
  return parsers.map((p) => READERS[p](input));
}

export function targetText(t: Target | null): string {
  if (t === null) return "nowhere";
  return t.kind === "address" ? t.text : t.name;
}
