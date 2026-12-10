// The URL Standard's basic URL parser (section 4.4), without state override,
// and the URL serializer and API getters.

import { codePoints, isAlpha, isDigit, pct, utf8 } from "../text.ts";
import { type Host, parseHost, serializeHost } from "./host.ts";

export interface UrlRecord {
  scheme: string;
  username: string;
  password: string;
  host: Host | null;
  port: number | null;
  path: string[] | string;
  query: string | null;
  fragment: string | null;
}

export const SPECIAL: Readonly<Record<string, number | null>> = {
  ftp: 21,
  file: null,
  http: 80,
  https: 443,
  ws: 80,
  wss: 443,
};

export const isSpecialScheme = (s: string): boolean => Object.hasOwn(SPECIAL, s);

type EncodeSet = (c: number) => boolean;
const C0: EncodeSet = (c) => c <= 0x1f || c > 0x7e;
const FRAGMENT: EncodeSet = (c) => C0(c) || c === 0x20 || c === 0x22 || c === 0x3c || c === 0x3e || c === 0x60;
const QUERY: EncodeSet = (c) => C0(c) || c === 0x20 || c === 0x22 || c === 0x23 || c === 0x3c || c === 0x3e;
const SPECIAL_QUERY: EncodeSet = (c) => QUERY(c) || c === 0x27;
const PATH: EncodeSet = (c) => QUERY(c) || c === 0x3f || c === 0x5e || c === 0x60 || c === 0x7b || c === 0x7d;
const USERINFO: EncodeSet = (c) =>
  PATH(c) || c === 0x2f || c === 0x3a || c === 0x3b || c === 0x3d || c === 0x40 || (c >= 0x5b && c <= 0x5d) || c === 0x7c;

function encode(cp: number, set: EncodeSet): string {
  return set(cp) ? utf8(cp).map(pct).join("") : String.fromCodePoint(cp);
}

const isWindowsDriveLetter = (s: string): boolean =>
  s.length === 2 && isAlpha(s.charCodeAt(0)) && (s[1] === ":" || s[1] === "|");
const isNormalizedWindowsDriveLetter = (s: string): boolean => isWindowsDriveLetter(s) && s[1] === ":";

function startsWithWindowsDriveLetter(cps: readonly number[], from: number): boolean {
  const n = cps.length - from;
  if (n < 2) return false;
  if (!isAlpha(cps[from] ?? 0) || (cps[from + 1] !== 0x3a && cps[from + 1] !== 0x7c)) return false;
  if (n === 2) return true;
  const c = cps[from + 2];
  return c === 0x2f || c === 0x5c || c === 0x3f || c === 0x23;
}

const isSingleDot = (s: string): boolean => s === "." || s.toLowerCase() === "%2e";
const isDoubleDot = (s: string): boolean => {
  const l = s.toLowerCase();
  return l === ".." || l === ".%2e" || l === "%2e." || l === "%2e%2e";
};

function shortenPath(url: UrlRecord): void {
  const path = url.path as string[];
  if (url.scheme === "file" && path.length === 1 && isNormalizedWindowsDriveLetter(path[0] ?? "")) return;
  path.pop();
}

const S = {
  SchemeStart: 0,
  Scheme: 1,
  NoScheme: 2,
  SpecialRelativeOrAuthority: 3,
  PathOrAuthority: 4,
  Relative: 5,
  RelativeSlash: 6,
  SpecialAuthoritySlashes: 7,
  SpecialAuthorityIgnoreSlashes: 8,
  Authority: 9,
  Host: 10,
  Port: 11,
  File: 12,
  FileSlash: 13,
  FileHost: 14,
  PathStart: 15,
  Path: 16,
  OpaquePath: 17,
  Query: 18,
  Fragment: 19,
} as const;
type State = (typeof S)[keyof typeof S];

function preprocess(input: string): number[] {
  const cps = codePoints(input.toWellFormed());
  let start = 0;
  let end = cps.length;
  while (start < end && (cps[start] ?? 0) <= 0x20) start++;
  while (end > start && (cps[end - 1] ?? 0) <= 0x20) end--;
  const out: number[] = [];
  for (let i = start; i < end; i++) {
    const c = cps[i] ?? 0;
    if (c !== 0x09 && c !== 0x0a && c !== 0x0d) out.push(c);
  }
  return out;
}

export function parse(input: string, base: UrlRecord | null = null): UrlRecord | null {
  const url: UrlRecord = { scheme: "", username: "", password: "", host: null, port: null, path: [], query: null, fragment: null };
  const s = preprocess(input);
  const EOF = -1;
  let state: State = S.SchemeStart;
  let buffer = "";
  let atSignSeen = false;
  let insideBrackets = false;
  let passwordTokenSeen = false;
  const special = (): boolean => isSpecialScheme(url.scheme);
  const remainingStartsWith = (p: number, c: number): boolean => s[p + 1] === c;

  for (let p = 0; p <= s.length; p++) {
    const c = p < s.length ? (s[p] ?? EOF) : EOF;
    switch (state) {
      case S.SchemeStart:
        if (isAlpha(c)) {
          buffer += String.fromCharCode(c).toLowerCase();
          state = S.Scheme;
        } else {
          state = S.NoScheme;
          p--;
        }
        break;

      case S.Scheme:
        if (isAlpha(c) || isDigit(c) || c === 0x2b || c === 0x2d || c === 0x2e) {
          buffer += String.fromCharCode(c).toLowerCase();
        } else if (c === 0x3a) {
          url.scheme = buffer;
          buffer = "";
          if (url.scheme === "file") state = S.File;
          else if (special() && base !== null && base.scheme === url.scheme) state = S.SpecialRelativeOrAuthority;
          else if (special()) state = S.SpecialAuthoritySlashes;
          else if (remainingStartsWith(p, 0x2f)) {
            state = S.PathOrAuthority;
            p++;
          } else {
            url.path = "";
            state = S.OpaquePath;
          }
        } else {
          buffer = "";
          state = S.NoScheme;
          p = -1;
        }
        break;

      case S.NoScheme:
        if (base === null || (typeof base.path === "string" && c !== 0x23)) return null;
        if (typeof base.path === "string" && c === 0x23) {
          url.scheme = base.scheme;
          url.path = base.path;
          url.query = base.query;
          url.fragment = "";
          state = S.Fragment;
        } else if (base.scheme !== "file") {
          state = S.Relative;
          p--;
        } else {
          state = S.File;
          p--;
        }
        break;

      case S.SpecialRelativeOrAuthority:
        if (c === 0x2f && remainingStartsWith(p, 0x2f)) {
          state = S.SpecialAuthorityIgnoreSlashes;
          p++;
        } else {
          state = S.Relative;
          p--;
        }
        break;

      case S.PathOrAuthority:
        if (c === 0x2f) state = S.Authority;
        else {
          state = S.Path;
          p--;
        }
        break;

      case S.Relative: {
        const b = base as UrlRecord;
        url.scheme = b.scheme;
        if (c === 0x2f || (special() && c === 0x5c)) state = S.RelativeSlash;
        else {
          url.username = b.username;
          url.password = b.password;
          url.host = b.host;
          url.port = b.port;
          url.path = [...(b.path as string[])];
          url.query = b.query;
          if (c === 0x3f) {
            url.query = "";
            state = S.Query;
          } else if (c === 0x23) {
            url.fragment = "";
            state = S.Fragment;
          } else if (c !== EOF) {
            url.query = null;
            shortenPath(url);
            state = S.Path;
            p--;
          }
        }
        break;
      }

      case S.RelativeSlash:
        if (special() && (c === 0x2f || c === 0x5c)) state = S.SpecialAuthorityIgnoreSlashes;
        else if (c === 0x2f) state = S.Authority;
        else {
          const b = base as UrlRecord;
          url.username = b.username;
          url.password = b.password;
          url.host = b.host;
          url.port = b.port;
          state = S.Path;
          p--;
        }
        break;

      case S.SpecialAuthoritySlashes:
        state = S.SpecialAuthorityIgnoreSlashes;
        if (c === 0x2f && remainingStartsWith(p, 0x2f)) p++;
        else p--;
        break;

      case S.SpecialAuthorityIgnoreSlashes:
        if (c !== 0x2f && c !== 0x5c) {
          state = S.Authority;
          p--;
        }
        break;

      case S.Authority:
        if (c === 0x40) {
          if (atSignSeen) buffer = "%40" + buffer;
          atSignSeen = true;
          for (const cp of codePoints(buffer)) {
            if (cp === 0x3a && !passwordTokenSeen) {
              passwordTokenSeen = true;
              continue;
            }
            if (passwordTokenSeen) url.password += encode(cp, USERINFO);
            else url.username += encode(cp, USERINFO);
          }
          buffer = "";
        } else if (c === EOF || c === 0x2f || c === 0x3f || c === 0x23 || (special() && c === 0x5c)) {
          if (atSignSeen && buffer === "") return null;
          p -= codePoints(buffer).length + 1;
          buffer = "";
          state = S.Host;
        } else buffer += String.fromCodePoint(c);
        break;

      case S.Host:
        if (c === 0x3a && !insideBrackets) {
          if (buffer === "") return null;
          const host = parseHost(buffer, !special());
          if (host === null) return null;
          url.host = host;
          buffer = "";
          state = S.Port;
        } else if (c === EOF || c === 0x2f || c === 0x3f || c === 0x23 || (special() && c === 0x5c)) {
          p--;
          if (special() && buffer === "") return null;
          if (buffer === "") url.host = { kind: "empty", value: "" };
          else {
            const host = parseHost(buffer, !special());
            if (host === null) return null;
            url.host = host;
          }
          buffer = "";
          state = S.PathStart;
        } else {
          if (c === 0x5b) insideBrackets = true;
          if (c === 0x5d) insideBrackets = false;
          buffer += String.fromCodePoint(c);
        }
        break;

      case S.Port:
        if (isDigit(c)) buffer += String.fromCharCode(c);
        else if (c === EOF || c === 0x2f || c === 0x3f || c === 0x23 || (special() && c === 0x5c)) {
          if (buffer !== "") {
            const digits = buffer.replace(/^0+(?=.)/, "");
            if (digits.length > 5 || Number(digits) > 65535) return null;
            const port = Number(digits);
            url.port = SPECIAL[url.scheme] === port && isSpecialScheme(url.scheme) ? null : port;
            buffer = "";
          }
          state = S.PathStart;
          p--;
        } else return null;
        break;

      case S.File:
        url.scheme = "file";
        url.host = { kind: "empty", value: "" };
        if (c === 0x2f || c === 0x5c) state = S.FileSlash;
        else if (base !== null && base.scheme === "file") {
          url.host = base.host;
          url.path = [...(base.path as string[])];
          url.query = base.query;
          if (c === 0x3f) {
            url.query = "";
            state = S.Query;
          } else if (c === 0x23) {
            url.fragment = "";
            state = S.Fragment;
          } else if (c !== EOF) {
            url.query = null;
            if (!startsWithWindowsDriveLetter(s, p)) shortenPath(url);
            else url.path = [];
            state = S.Path;
            p--;
          }
        } else {
          state = S.Path;
          p--;
        }
        break;

      case S.FileSlash:
        if (c === 0x2f || c === 0x5c) state = S.FileHost;
        else {
          if (base !== null && base.scheme === "file") {
            url.host = base.host;
            const first = (base.path as string[])[0] ?? "";
            if (!startsWithWindowsDriveLetter(s, p) && isNormalizedWindowsDriveLetter(first)) (url.path as string[]).push(first);
          }
          state = S.Path;
          p--;
        }
        break;

      case S.FileHost:
        if (c === EOF || c === 0x2f || c === 0x5c || c === 0x3f || c === 0x23) {
          p--;
          if (isWindowsDriveLetter(buffer)) state = S.Path;
          else if (buffer === "") {
            url.host = { kind: "empty", value: "" };
            state = S.PathStart;
          } else {
            let host = parseHost(buffer, false);
            if (host === null) return null;
            if (host.kind === "domain" && host.value === "localhost") host = { kind: "empty", value: "" };
            url.host = host;
            buffer = "";
            state = S.PathStart;
          }
        } else buffer += String.fromCodePoint(c);
        break;

      case S.PathStart:
        if (special()) {
          state = S.Path;
          if (c !== 0x2f && c !== 0x5c) p--;
        } else if (c === 0x3f) {
          url.query = "";
          state = S.Query;
        } else if (c === 0x23) {
          url.fragment = "";
          state = S.Fragment;
        } else if (c !== EOF) {
          state = S.Path;
          if (c !== 0x2f) p--;
        }
        break;

      case S.Path: {
        const slash = c === 0x2f || (special() && c === 0x5c);
        if (c === EOF || slash || c === 0x3f || c === 0x23) {
          const path = url.path as string[];
          if (isDoubleDot(buffer)) {
            shortenPath(url);
            if (!slash) path.push("");
          } else if (isSingleDot(buffer) && !slash) path.push("");
          else if (!isSingleDot(buffer)) {
            if (url.scheme === "file" && path.length === 0 && isWindowsDriveLetter(buffer)) buffer = buffer[0] + ":";
            path.push(buffer);
          }
          buffer = "";
          if (c === 0x3f) {
            url.query = "";
            state = S.Query;
          }
          if (c === 0x23) {
            url.fragment = "";
            state = S.Fragment;
          }
        } else buffer += encode(c, PATH);
        break;
      }

      case S.OpaquePath:
        if (c === 0x3f) {
          url.query = "";
          state = S.Query;
        } else if (c === 0x23) {
          url.fragment = "";
          state = S.Fragment;
        } else if (c === 0x20) {
          const next = s[p + 1];
          url.path = (url.path as string) + (next === 0x3f || next === 0x23 ? "%20" : " ");
        } else if (c !== EOF) url.path = (url.path as string) + encode(c, C0);
        break;

      case S.Query:
        if (c === 0x23 || c === EOF) {
          const set = special() ? SPECIAL_QUERY : QUERY;
          for (const cp of codePoints(buffer)) url.query += encode(cp, set);
          buffer = "";
          if (c === 0x23) {
            url.fragment = "";
            state = S.Fragment;
          }
        } else buffer += String.fromCodePoint(c);
        break;

      case S.Fragment:
        if (c !== EOF) url.fragment += encode(c, FRAGMENT);
        break;
    }
  }
  return url;
}

export function serializePath(url: UrlRecord): string {
  if (typeof url.path === "string") return url.path;
  return url.path.map((seg) => "/" + seg).join("");
}

export function serialize(url: UrlRecord, excludeFragment = false): string {
  let out = url.scheme + ":";
  if (url.host !== null) {
    out += "//";
    if (url.username !== "" || url.password !== "") {
      out += url.username;
      if (url.password !== "") out += ":" + url.password;
      out += "@";
    }
    out += serializeHost(url.host);
    if (url.port !== null) out += ":" + String(url.port);
  }
  if (url.host === null && typeof url.path !== "string" && url.path.length > 1 && url.path[0] === "") out += "/.";
  out += serializePath(url);
  if (url.query !== null) out += "?" + url.query;
  if (!excludeFragment && url.fragment !== null) out += "#" + url.fragment;
  return out;
}

export function origin(url: UrlRecord): string {
  if (url.scheme === "blob") {
    if (typeof url.path !== "string") return "null";
    const inner = parse(url.path);
    if (inner !== null && (inner.scheme === "http" || inner.scheme === "https")) return origin(inner);
    return "null";
  }
  if (isSpecialScheme(url.scheme) && url.scheme !== "file" && url.host !== null) {
    return `${url.scheme}://${serializeHost(url.host)}${url.port === null ? "" : ":" + String(url.port)}`;
  }
  return "null";
}

export interface UrlApi {
  href: string;
  origin: string;
  protocol: string;
  username: string;
  password: string;
  host: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hash: string;
}

export function api(url: UrlRecord): UrlApi {
  const hostname = url.host === null ? "" : serializeHost(url.host);
  return {
    href: serialize(url),
    origin: origin(url),
    protocol: url.scheme + ":",
    username: url.username,
    password: url.password,
    host: url.host === null ? "" : url.port === null ? hostname : `${hostname}:${url.port}`,
    hostname,
    port: url.port === null ? "" : String(url.port),
    pathname: serializePath(url),
    search: url.query === null || url.query === "" ? "" : "?" + url.query,
    hash: url.fragment === null || url.fragment === "" ? "" : "#" + url.fragment,
  };
}

