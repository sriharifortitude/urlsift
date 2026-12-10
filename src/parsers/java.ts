// java.net.URI's parser (JDK 21, java/net/URI.java, class Parser), as used by
// new URI(String). Works on UTF-16 code units, as Java's charAt does.

export interface JavaURI {
  error: string | null;
  scheme: string | null;
  opaque: boolean;
  rawAuthority: string | null;
  rawUserInfo: string | null;
  host: string | null;
  port: number;
  rawPath: string | null;
  rawQuery: string | null;
  rawFragment: string | null;
}

type CharSet = (c: number) => boolean;
const chars = (s: string): CharSet => {
  const set = new Set([...s].map((ch) => ch.charCodeAt(0)));
  return (c) => set.has(c);
};
const union = (...sets: CharSet[]): CharSet => (c) => sets.some((f) => f(c));

const DIGIT: CharSet = (c) => c >= 0x30 && c <= 0x39;
const ALPHA: CharSet = (c) => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const ALPHANUM = union(DIGIT, ALPHA);
const HEX = union(DIGIT, chars("ABCDEFabcdef"));
const UNRESERVED = union(ALPHANUM, chars("-_.!~*'()"));
const RESERVED = chars(";/?:@&=+$,[]");
const DASH = chars("-");
const DOT = chars(".");
const URIC = union(RESERVED, UNRESERVED);
const PCHAR = union(UNRESERVED, chars(":@&=+$,"));
const PATH = union(PCHAR, chars(";/"));
const USERINFO = union(UNRESERVED, chars(";:&=+$,"));
const REG_NAME = union(UNRESERVED, chars("$,;:@&=+"));
const SERVER = union(USERINFO, ALPHANUM, DASH, chars(".:@[]"));
const SERVER_PERCENT = union(SERVER, chars("%"));
const SCHEME = union(ALPHA, DIGIT, chars("+-."));
const SCOPE_ID = union(ALPHANUM, chars("_."));

const match = (c: number, set: CharSet): boolean => c !== 0 && c < 128 && set(c);

// Character.isSpaceChar (Zs, Zl, Zp) and Character.isISOControl.
const isSpaceChar = (c: number): boolean => /\p{Zs}|\p{Zl}|\p{Zp}/u.test(String.fromCharCode(c));
const isISOControl = (c: number): boolean => c <= 0x1f || (c >= 0x7f && c <= 0x9f);

class JavaError extends Error {}

class Parser {
  scheme: string | null = null;
  ssp: string | null = null;
  authority: string | null = null;
  userInfo: string | null = null;
  host: string | null = null;
  port = -1;
  path: string | null = null;
  query: string | null = null;
  fragment: string | null = null;
  private ipv6byteCount = 0;

  private readonly input: string;

  constructor(input: string) {
    this.input = input;
  }

  private fail(reason: string): never {
    throw new JavaError(reason);
  }

  private c(i: number): number {
    return this.input.charCodeAt(i);
  }

  private at(start: number, end: number, ch: string): boolean {
    if (ch.length === 1) return start < end && this.input[start] === ch;
    return ch.length <= end - start && this.input.startsWith(ch, start);
  }

  private scanChar(start: number, end: number, ch: string): number {
    return start < end && this.input[start] === ch ? start + 1 : start;
  }

  private scanStop(start: number, end: number, stop: string, err = ""): number {
    let p = start;
    while (p < end) {
      const ch = this.input[p] ?? "";
      if (err.includes(ch)) return -1;
      if (stop.includes(ch)) break;
      p++;
    }
    return p;
  }

  private scanEscape(p: number, n: number, c: number): number {
    if (c === 0x25) {
      if (p + 3 <= n && match(this.c(p + 1), HEX) && match(this.c(p + 2), HEX)) return p + 3;
      this.fail("Malformed escape pair");
    } else if (c > 128 && !isSpaceChar(c) && !isISOControl(c)) return p + 1;
    return p;
  }

  private scan(start: number, n: number, set: CharSet, escaped: boolean): number {
    let p = start;
    while (p < n) {
      const c = this.c(p);
      if (match(c, set)) {
        p++;
        continue;
      }
      if (escaped) {
        const q = this.scanEscape(p, n, c);
        if (q > p) {
          p = q;
          continue;
        }
      }
      break;
    }
    return p;
  }

  private checkChars(start: number, end: number, set: CharSet, escaped: boolean, what: string): void {
    if (this.scan(start, end, set, escaped) < end) this.fail("Illegal character in " + what);
  }

  parse(): void {
    const n = this.input.length;
    let p = this.scanStop(0, n, ":", "/?#");
    if (p >= 0 && this.at(p, n, ":")) {
      if (p === 0) this.fail("Expected scheme name");
      this.checkChars(0, 1, ALPHA, false, "scheme name");
      this.checkChars(1, p, SCHEME, false, "scheme name");
      this.scheme = this.input.slice(0, p);
      p++;
      if (this.at(p, n, "/")) p = this.parseHierarchical(p, n);
      else {
        const q = this.scanStop(p, n, "#");
        if (q <= p) this.fail("Expected scheme-specific part");
        this.checkChars(p, q, URIC, true, "opaque part");
        this.ssp = this.input.slice(p, q);
        p = q;
      }
    } else p = this.parseHierarchical(0, n);
    if (this.at(p, n, "#")) {
      this.checkChars(p + 1, n, URIC, true, "fragment");
      this.fragment = this.input.slice(p + 1, n);
      p = n;
    }
    if (p < n) this.fail("end of URI");
  }

  private parseHierarchical(start: number, n: number): number {
    let p = start;
    if (this.at(p, n, "/") && this.at(p + 1, n, "/")) {
      p += 2;
      const q = this.scanStop(p, n, "/?#");
      if (q > p) p = this.parseAuthority(p, q);
      else if (q >= n) this.fail("Expected authority");
    }
    let q = this.scanStop(p, n, "?#");
    this.checkChars(p, q, PATH, true, "path");
    this.path = this.input.slice(p, q);
    p = q;
    if (this.at(p, n, "?")) {
      p++;
      q = this.scanStop(p, n, "#");
      this.checkChars(p, q, URIC, true, "query");
      this.query = this.input.slice(p, q);
      p = q;
    }
    return p;
  }

  private parseAuthority(p: number, n: number): number {
    let q = p;
    let ex: JavaError | null = null;
    const serverChars =
      this.scanStop(p, n, "]") > p ? this.scan(p, n, SERVER_PERCENT, true) === n : this.scan(p, n, SERVER, true) === n;
    const qreg = this.scan(p, n, REG_NAME, true);
    const regChars = qreg === n;
    if (regChars && !serverChars) {
      this.authority = this.input.slice(p, n);
      return n;
    }
    const skip = regChars;
    if (serverChars) {
      try {
        q = this.parseServer(p, n, skip);
        if (q < n) {
          if (skip) {
            this.userInfo = null;
            this.host = null;
            this.port = -1;
            q = p;
          } else this.fail("Expected end of authority");
        } else this.authority = this.input.slice(p, n);
      } catch (e) {
        if (!(e instanceof JavaError)) throw e;
        this.userInfo = null;
        this.host = null;
        this.port = -1;
        ex = e;
        q = p;
      }
    }
    if (q < n) {
      if (regChars) this.authority = this.input.slice(p, n);
      else if (ex !== null) throw ex;
      else this.fail("Illegal character in authority");
    }
    return n;
  }

  private parseServer(start: number, n: number, skip: boolean): number {
    let p = start;
    let q = this.scanStop(p, n, "@", "/?#");
    if (q >= p && this.at(q, n, "@")) {
      this.checkChars(p, q, USERINFO, true, "user info");
      this.userInfo = this.input.slice(p, q);
      p = q + 1;
    }
    if (this.at(p, n, "[")) {
      p++;
      q = this.scanStop(p, n, "]", "/?#");
      if (q > p && this.at(q, n, "]")) {
        const r = this.scanStop(p, q, "%");
        if (r > p) {
          this.parseIPv6Reference(p, r);
          if (r + 1 === q) this.fail("scope id expected");
          this.checkChars(r + 1, q, SCOPE_ID, false, "scope id");
        } else this.parseIPv6Reference(p, q);
        this.host = this.input.slice(p - 1, q + 1);
        p = q + 1;
      } else this.fail("Expected closing bracket for IPv6 address");
    } else {
      q = this.parseIPv4Address(p, n);
      if (q <= p) q = this.parseHostname(p, n, skip);
      p = q;
    }
    if (this.at(p, n, ":")) {
      p++;
      q = this.scanStop(p, n, "/");
      if (q > p) {
        this.checkChars(p, q, DIGIT, false, "port number");
        const port = Number(this.input.slice(p, q));
        if (port > 2147483647) this.fail("Malformed port number");
        this.port = port;
        p = q;
      }
    } else if (p < n && skip) return p;
    if (p < n) this.fail("Expected port number");
    return p;
  }

  private scanByte(start: number, n: number): number {
    const p = start;
    const q = this.scan(p, n, DIGIT, false);
    if (q <= p) return q;
    let i = p;
    let j: number;
    while ((j = this.scanChar(i, q, "0")) > i) i = j;
    const significant = q - i;
    if (significant < 3) return q;
    if (significant > 3) return p;
    if (Number(this.input.slice(p, q)) > 255) return p;
    return q;
  }

  private scanIPv4Address(start: number, n: number, strict: boolean): number {
    let p = start;
    let q = start;
    const m = this.scan(p, n, union(DIGIT, DOT), false);
    if (m <= p || (strict && m !== n)) return -1;
    const steps: ("byte" | "dot")[] = ["byte", "dot", "byte", "dot", "byte", "dot", "byte"];
    let complete = true;
    for (const step of steps) {
      q = step === "byte" ? this.scanByte(p, m) : this.scanChar(p, m, ".");
      if (q <= p) {
        complete = false;
        break;
      }
      p = q;
    }
    if (complete && !(q < m)) return q;
    if (strict) this.fail("Malformed IPv4 address");
    return -1;
  }

  private takeIPv4Address(start: number, n: number, expected: string): number {
    const p = this.scanIPv4Address(start, n, true);
    if (p <= start) this.fail("Expected " + expected);
    return p;
  }

  private parseIPv4Address(start: number, n: number): number {
    let p: number;
    try {
      p = this.scanIPv4Address(start, n, false);
    } catch (e) {
      if (e instanceof JavaError) return -1;
      throw e;
    }
    if (p === -1) return p;
    if (p > start && p < n && this.input[p] !== ":") return -1;
    if (p > start) this.host = this.input.slice(start, p);
    return p;
  }

  private parseHostname(start: number, n: number, skip: boolean): number {
    let p = start;
    let q: number;
    let l = -1;
    do {
      q = this.scan(p, n, ALPHANUM, false);
      if (q <= p) break;
      l = p;
      p = q;
      q = this.scan(p, n, union(ALPHANUM, DASH), false);
      if (q > p) {
        if (this.input[q - 1] === "-") this.fail("Illegal character in hostname");
        p = q;
      }
      q = this.scanChar(p, n, ".");
      if (q <= p) break;
      p = q;
    } while (p < n);
    if (p < n && !this.at(p, n, ":")) {
      if (skip) return p;
      this.fail("Illegal character in hostname");
    }
    if (l < 0) this.fail("Expected hostname");
    if (l > start && !match(this.c(l), ALPHA)) this.fail("Illegal character in hostname");
    this.host = this.input.slice(start, p);
    return p;
  }

  private parseIPv6Reference(start: number, n: number): number {
    let p = start;
    let compressed = false;
    const q = this.scanHexSeq(p, n);
    if (q > p) {
      p = q;
      if (this.at(p, n, "::")) {
        compressed = true;
        p = this.scanHexPost(p + 2, n);
      } else if (this.at(p, n, ":")) {
        p = this.takeIPv4Address(p + 1, n, "IPv4 address");
        this.ipv6byteCount += 4;
      }
    } else if (this.at(p, n, "::")) {
      compressed = true;
      p = this.scanHexPost(p + 2, n);
    }
    if (p < n) this.fail("Malformed IPv6 address");
    if (this.ipv6byteCount > 16) this.fail("IPv6 address too long");
    if (!compressed && this.ipv6byteCount < 16) this.fail("IPv6 address too short");
    if (compressed && this.ipv6byteCount === 16) this.fail("Malformed IPv6 address");
    return p;
  }

  private scanHexPost(start: number, n: number): number {
    let p = start;
    if (p === n) return p;
    const q = this.scanHexSeq(p, n);
    if (q > p) {
      p = q;
      if (this.at(p, n, ":")) {
        p++;
        p = this.takeIPv4Address(p, n, "hex digits or IPv4 address");
        this.ipv6byteCount += 4;
      }
    } else {
      p = this.takeIPv4Address(p, n, "hex digits or IPv4 address");
      this.ipv6byteCount += 4;
    }
    return p;
  }

  private scanHexSeq(start: number, n: number): number {
    let p = start;
    let q = this.scan(p, n, HEX, false);
    if (q <= p) return -1;
    if (this.at(q, n, ".")) return -1;
    if (q > p + 4) this.fail("IPv6 hexadecimal digit sequence too long");
    this.ipv6byteCount += 2;
    p = q;
    while (p < n) {
      if (!this.at(p, n, ":")) break;
      if (this.at(p + 1, n, ":")) break;
      p++;
      q = this.scan(p, n, HEX, false);
      if (q <= p) this.fail("Expected digits for an IPv6 address");
      if (this.at(q, n, ".")) {
        p--;
        break;
      }
      if (q > p + 4) this.fail("IPv6 hexadecimal digit sequence too long");
      this.ipv6byteCount += 2;
      p = q;
    }
    return p;
  }
}

export function javaURI(input: string): JavaURI {
  const p = new Parser(input);
  try {
    p.parse();
  } catch (e) {
    if (!(e instanceof JavaError)) throw e;
    return {
      error: e.message, scheme: null, opaque: false, rawAuthority: null, rawUserInfo: null, host: null, port: -1,
      rawPath: null, rawQuery: null, rawFragment: null,
    };
  }
  return {
    error: null,
    scheme: p.scheme,
    opaque: p.path === null,
    rawAuthority: p.authority,
    rawUserInfo: p.userInfo,
    host: p.host,
    port: p.port,
    rawPath: p.path,
    rawQuery: p.query,
    rawFragment: p.fragment,
  };
}
