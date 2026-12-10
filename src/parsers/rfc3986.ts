// RFC 3986 strictly: the URI-reference grammar of appendix A, split as
// appendix B does. Anything the grammar does not produce is an error, with
// no repair: no stripping, no backslashes, no zone identifiers (those are RFC
// 6874), no IDNA.

export interface Rfc3986 {
  error: string | null;
  scheme: string | null;
  authority: string | null;
  userinfo: string | null;
  host: string | null;
  hostKind: "ipv4" | "ipv6" | "ipvfuture" | "reg-name" | null;
  port: string | null;
  path: string;
  query: string | null;
  fragment: string | null;
}

const UNRESERVED = "A-Za-z0-9\\-._~";
const SUB_DELIMS = "!$&'()*+,;=";
const PCT = "%[0-9A-Fa-f]{2}";
const run = (chars: string): RegExp => new RegExp(`^(?:[${chars}]|${PCT})*$`);

const SCHEME = /^[A-Za-z][A-Za-z0-9+\-.]*$/;
const USERINFO = run(UNRESERVED + SUB_DELIMS + ":");
const REG_NAME = run(UNRESERVED + SUB_DELIMS);
const PATH = run(UNRESERVED + SUB_DELIMS + ":@/");
const QUERY = run(UNRESERVED + SUB_DELIMS + ":@/?");
const PORT = /^[0-9]*$/;
const DEC_OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])";
const IPV4 = new RegExp(`^${DEC_OCTET}(?:\\.${DEC_OCTET}){3}$`);
const IPVFUTURE = new RegExp(`^[vV][0-9A-Fa-f]+\\.[${UNRESERVED}${SUB_DELIMS}:]+$`);

export function isRfc3986IPv6(s: string): boolean {
  const h16 = /^[0-9A-Fa-f]{1,4}$/;
  let text = s;
  let tail = 0;
  const lastColon = text.lastIndexOf(":");
  if (lastColon >= 0 && text.slice(lastColon + 1).includes(".")) {
    if (!IPV4.test(text.slice(lastColon + 1))) return false;
    tail = 2;
    text = text.slice(0, lastColon + 1);
    if (text.endsWith(":") && !text.endsWith("::")) text = text.slice(0, -1);
  }
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const groups = (h: string): string[] | null => (h === "" ? [] : h.split(":"));
  const hi = groups(halves[0] ?? "");
  const lo = halves.length === 2 ? groups(halves[1] ?? "") : [];
  if (hi === null || lo === null || ![...hi, ...lo].every((g) => h16.test(g))) return false;
  const n = hi.length + lo.length + tail;
  return halves.length === 1 ? n === 8 : n <= 7;
}

// Appendix B, without a regular expression: the first ":" before any of
// "/?#" ends the scheme, "//" starts the authority, and so on.
export function rfc3986(input: string): Rfc3986 {
  const out: Rfc3986 = {
    error: null, scheme: null, authority: null, userinfo: null, host: null, hostKind: null,
    port: null, path: "", query: null, fragment: null,
  };
  const fail = (error: string): Rfc3986 => ({ ...out, error });
  let rest = input;
  const hash = rest.indexOf("#");
  if (hash >= 0) {
    out.fragment = rest.slice(hash + 1);
    rest = rest.slice(0, hash);
  }
  const q = rest.indexOf("?");
  if (q >= 0) {
    out.query = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  const colon = rest.indexOf(":");
  const slash = rest.indexOf("/");
  if (colon > 0 && (slash < 0 || colon < slash)) {
    out.scheme = rest.slice(0, colon);
    rest = rest.slice(colon + 1);
  }
  if (rest.startsWith("//")) {
    const end = rest.indexOf("/", 2);
    out.authority = end < 0 ? rest.slice(2) : rest.slice(2, end);
    rest = end < 0 ? "" : rest.slice(end);
  }
  out.path = rest;

  if (out.scheme !== null && !SCHEME.test(out.scheme)) return fail("scheme");
  if (out.fragment !== null && !QUERY.test(out.fragment)) return fail("fragment");
  if (out.query !== null && !QUERY.test(out.query)) return fail("query");
  if (!PATH.test(out.path)) return fail("path");
  if (out.authority === null && out.scheme === null) {
    const first = out.path.split("/")[0] ?? "";
    if (first.includes(":")) return fail("a relative reference's first segment cannot hold a colon");
  }
  if (out.authority !== null) {
    if (out.path !== "" && !out.path.startsWith("/")) return fail("path after an authority");
    let hostport = out.authority;
    const at = hostport.indexOf("@");
    if (at >= 0) {
      out.userinfo = hostport.slice(0, at);
      hostport = hostport.slice(at + 1);
      if (!USERINFO.test(out.userinfo)) return fail("userinfo");
    }
    let host: string;
    if (hostport.startsWith("[")) {
      const close = hostport.indexOf("]");
      if (close < 0) return fail("IP-literal");
      host = hostport.slice(0, close + 1);
      const after = hostport.slice(close + 1);
      if (after !== "" && !after.startsWith(":")) return fail("IP-literal");
      if (after !== "") out.port = after.slice(1);
      const inner = host.slice(1, -1);
      if (isRfc3986IPv6(inner)) out.hostKind = "ipv6";
      else if (IPVFUTURE.test(inner)) out.hostKind = "ipvfuture";
      else return fail("IP-literal");
    } else {
      const c = hostport.indexOf(":");
      host = c < 0 ? hostport : hostport.slice(0, c);
      if (c >= 0) out.port = hostport.slice(c + 1);
      if (IPV4.test(host)) out.hostKind = "ipv4";
      else if (REG_NAME.test(host)) out.hostKind = "reg-name";
      else return fail("host");
    }
    if (out.port !== null && !PORT.test(out.port)) return fail("port");
    out.host = host;
  }
  return out;
}
