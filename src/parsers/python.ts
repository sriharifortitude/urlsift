// Python 3.12's urllib.parse.urlsplit (Lib/urllib/parse.py, 3.12.10), with
// the hostname, port, username and password properties of its result.

export interface PythonSplit {
  error: string | null;
  scheme: string;
  netloc: string;
  path: string;
  query: string;
  fragment: string;
  username: string | null;
  password: string | null;
  hostname: string | null;
  port: number | null;
  portError: string | null;
}

const SCHEME_CHARS = /^[A-Za-z0-9+\-.]*$/;
const HEX = /^[0-9a-fA-F]*$/;

function partition(s: string, sep: string): [string, boolean, string] {
  const i = s.indexOf(sep);
  return i < 0 ? [s, false, ""] : [s.slice(0, i), true, s.slice(i + sep.length)];
}

function rpartition(s: string, sep: string): [string, boolean, string] {
  const i = s.lastIndexOf(sep);
  return i < 0 ? ["", false, s] : [s.slice(0, i), true, s.slice(i + sep.length)];
}

// str.isdigit() and str.isascii() together: ASCII digits only.
const isAsciiDigits = (s: string): boolean => /^[0-9]+$/.test(s);

function ipv4Valid(s: string): boolean {
  if (s.includes("/")) return false;
  const octets = s.split(".");
  if (octets.length !== 4) return false;
  return octets.every((o) => o !== "" && isAsciiDigits(o) && o.length <= 3 && !(o !== "0" && o[0] === "0") && Number(o) <= 255);
}

// ipaddress.IPv6Address(s) succeeds.
export function pythonIPv6Valid(input: string): boolean {
  if (input.includes("/")) return false;
  const [addr, sep, scope] = partition(input, "%");
  if (sep && (scope === "" || scope.includes("%"))) return false;
  if (addr === "") return false;
  const parts = addr.split(":");
  if (parts.length < 3) return false;
  if ((parts[parts.length - 1] ?? "").includes(".")) {
    if (!ipv4Valid(parts.pop() ?? "")) return false;
    parts.push("0", "0");
  }
  if (parts.length > 9) return false;
  let skip: number | null = null;
  for (let i = 1; i < parts.length - 1; i++) {
    if (parts[i] === "") {
      if (skip !== null) return false;
      skip = i;
    }
  }
  let hi: number;
  let lo: number;
  if (skip !== null) {
    hi = skip;
    lo = parts.length - skip - 1;
    if (parts[0] === "" && --hi !== 0) return false;
    if (parts[parts.length - 1] === "" && --lo !== 0) return false;
    if (8 - (hi + lo) < 1) return false;
  } else {
    if (parts.length !== 8 || parts[0] === "" || parts[parts.length - 1] === "") return false;
    hi = parts.length;
    lo = 0;
  }
  const hextets = [...parts.slice(0, hi), ...parts.slice(parts.length - lo)];
  return hextets.every((h) => h !== "" && HEX.test(h) && h.length <= 4);
}

// _check_bracketed_host: an IPvFuture or an IPv6 address, never IPv4.
function bracketedHostValid(hostname: string): boolean {
  if (hostname.startsWith("v")) return /^v[a-fA-F0-9]+\.[^\n]+$/.test(hostname);
  if (ipv4Valid(hostname)) return false;
  return pythonIPv6Valid(hostname);
}

function checkBracketedNetloc(netloc: string): string | null {
  const [, , hostAndPort] = rpartition(netloc, "@");
  const [before, open, bracketed] = partition(hostAndPort, "[");
  let hostname: string;
  if (open) {
    if (before !== "") return "Invalid IPv6 URL";
    const [h, , port] = partition(bracketed, "]");
    if (port !== "" && !port.startsWith(":")) return "Invalid IPv6 URL";
    hostname = h;
  } else hostname = partition(hostAndPort, ":")[0];
  return bracketedHostValid(hostname) ? null : "invalid bracketed host";
}

// _checknetloc: characters that NFKC turns into URL delimiters.
function checkNetloc(netloc: string): string | null {
  // eslint-disable-next-line no-control-regex
  if (netloc === "" || /^[\x00-\x7f]*$/.test(netloc)) return null;
  const n = netloc.replace(/[@:#?]/g, "");
  const nfkc = n.normalize("NFKC");
  if (n === nfkc) return null;
  return /[/?#@:]/.test(nfkc) ? "netloc contains invalid characters under NFKC normalization" : null;
}

function lowerHostname(h: string): string {
  const [host, percent, zone] = partition(h, "%");
  return host.toLowerCase() + (percent ? "%" + zone : "");
}

export function urlsplit(input: string): PythonSplit {
  let url = input.replace(/^[\x00-\x20]+/, "").replace(/[\t\r\n]/g, "");
  let scheme = "";
  let netloc = "";
  let query = "";
  let fragment = "";
  const fail = (error: string): PythonSplit => ({
    error, scheme: "", netloc: "", path: "", query: "", fragment: "",
    username: null, password: null, hostname: null, port: null, portError: null,
  });
  const i = url.indexOf(":");
  if (i > 0 && /^[A-Za-z]/.test(url) && SCHEME_CHARS.test(url.slice(0, i))) {
    scheme = url.slice(0, i).toLowerCase();
    url = url.slice(i + 1);
  }
  if (url.startsWith("//")) {
    let delim = url.length;
    for (const c of "/?#") {
      const w = url.indexOf(c, 2);
      if (w >= 0) delim = Math.min(delim, w);
    }
    netloc = url.slice(2, delim);
    url = url.slice(delim);
    const open = netloc.includes("[");
    const close = netloc.includes("]");
    if (open !== close) return fail("Invalid IPv6 URL");
    if (open && close) {
      const e = checkBracketedNetloc(netloc);
      if (e) return fail(e);
    }
  }
  if (url.includes("#")) [url, , fragment] = partition(url, "#");
  if (url.includes("?")) [url, , query] = partition(url, "?");
  const e = checkNetloc(netloc);
  if (e) return fail(e);

  const [userinfo, haveInfo, hostinfo] = rpartition(netloc, "@");
  let username: string | null = null;
  let password: string | null = null;
  if (haveInfo) {
    const [u, havePassword, p] = partition(userinfo, ":");
    username = u;
    password = havePassword ? p : null;
  }
  const [, haveOpen, bracketed] = partition(hostinfo, "[");
  let host: string;
  let portText: string;
  if (haveOpen) {
    const [h, , rest] = partition(bracketed, "]");
    host = h;
    portText = partition(rest, ":")[2];
  } else [host, , portText] = partition(hostinfo, ":");

  let port: number | null = null;
  let portError: string | null = null;
  if (portText !== "") {
    if (!isAsciiDigits(portText)) portError = "Port could not be cast to integer value";
    else if (Number(portText) > 65535) portError = "Port out of range 0-65535";
    else port = Number(portText);
  }
  return {
    error: null,
    scheme,
    netloc,
    path: url,
    query,
    fragment,
    username,
    password,
    hostname: host === "" ? null : lowerHostname(host),
    port,
    portError,
  };
}
