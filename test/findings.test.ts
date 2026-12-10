import { describe, expect, it } from "vitest";
import { classify, classifyName, dottedQuad, formatAddress, inetAton, ipv6, javaTextToV4 } from "../src/address.ts";
import { allowed, analyze, MAX_INPUT } from "../src/findings.ts";
import { isRfc3986IPv6, rfc3986 } from "../src/parsers/rfc3986.ts";
import { readAll } from "../src/readings.ts";

const ids = (url: string, allow?: string[]): string[] => analyze(url, allow ? { allow } : {}).findings.map((f) => f.id);
const target = (url: string, parser: string): string | undefined => {
  const t = readAll(url).find((r) => r.parser === parser)?.target;
  return t ? (t.kind === "address" ? t.text : t.name) : undefined;
};

describe("findings", () => {
  it("a plain URL has none", () => {
    expect(analyze("https://example.com/a?b#c").findings).toEqual([]);
  });

  it("US101: a backslash before @ splits WHATWG from Python", () => {
    const a = analyze("http://a.com\\@b.com/");
    expect(target(a.input, "whatwg")).toBe("a.com");
    expect(target(a.input, "python")).toBe("b.com");
    const f = a.findings.find((x) => x.id === "US101");
    expect(f?.severity).toBe("high");
    expect(f?.message).toContain("a.com (whatwg)");
    expect(f?.message).toContain("b.com (python)");
    expect(ids(a.input)).toEqual(["US101", "US106", "US107", "US108", "US110"]);
  });

  it("US102: the allow-list passes one reading and another goes elsewhere", () => {
    expect(ids("http://a.com\\@b.com/", ["a.com"])).toContain("US102");
    expect(ids("http://a.com\\@b.com/", ["a.com", "b.com"])).not.toContain("US102");
    expect(ids("http://a.com/", ["a.com"])).not.toContain("US102");
    expect(ids("http://b.com/", ["a.com"])).not.toContain("US102");
  });

  it("US103: an internal address the URL does not spell plainly", () => {
    const a = analyze("http://0x7f.1/");
    expect(target(a.input, "whatwg")).toBe("127.0.0.1");
    expect(target(a.input, "python")).toBe("127.0.0.1");
    expect(target(a.input, "go")).toBe("0x7f.1");
    expect(a.findings.map((f) => f.id)).toEqual(["US101", "US103"]);
    expect(a.findings[1]?.parsers).toEqual(["whatwg", "python"]);
    expect(ids("http://[::ffff:169.254.169.254]/")).toEqual(["US103"]);
    expect(ids("http://2130706433/")).toContain("US103");
  });

  it("US103 or US104 depending on the spelling, never both for one address", () => {
    expect(ids("http://127.0.0.1/")).toEqual(["US104"]);
    expect(ids("http://169.254.169.254/latest/")).toEqual(["US104"]);
    expect(ids("http://localhost/")).toEqual(["US104"]);
    expect(ids("http://[fd00:ec2::254]/")).toEqual(["US104"]);
  });

  it("Java reads 0177.0.0.1 as decimal, the others as octal or not at all", () => {
    const url = "http://0177.0.0.1/";
    expect(target(url, "java")).toBe("177.0.0.1");
    expect(target(url, "python")).toBe("127.0.0.1");
    expect(target(url, "whatwg")).toBe("127.0.0.1");
    expect(target(url, "go")).toBe("0177.0.0.1");
    expect(ids(url)).toContain("US101");
  });

  it("US105: leading zeros and default ports agree, different ports do not", () => {
    expect(ids("http://a.com:080/")).not.toContain("US105");
    expect(ids("http://a.com:80:81/")).not.toContain("US105");
    expect(ids("ftp://a.com\\@xn--fa-hia.de:443/")).toContain("US105");
  });

  it("US109, US110, US111, US112: shapes worth knowing", () => {
    expect(ids("http://a\tb.com/")).toContain("US109");
    expect(ids(" http://a.com/")).toContain("US109");
    expect(ids("http:\\\\a.com\\")).toContain("US110");
    expect(ids("http://faß.de/")).toContain("US111");
    expect(ids("http://[fe80::1%25eth0]/")).toContain("US112");
  });

  it("sorts by severity, then by number", () => {
    const sev = analyze("http://a.com\\@0x7f.1/").findings.map((f) => f.severity);
    expect(sev).toEqual([...sev].sort((x, y) => ["high", "medium", "low", "info"].indexOf(x) - ["high", "medium", "low", "info"].indexOf(y)));
  });

  it("a scheme named like an Object.prototype property has no default port", () => {
    for (const scheme of ["constructor", "toString", "hasOwnProperty", "__proto__"]) {
      for (const r of readAll(`${scheme}://a/`)) expect(r.port === null || typeof r.port === "number", `${scheme} ${r.parser}`).toBe(true);
    }
    expect(readAll("constructor://a/").map((r) => r.port)).toEqual([null, null, null, null, null]);
  });

  it("refuses input over the limit", () => {
    expect(() => analyze("http://a.com/" + "a".repeat(MAX_INPUT))).toThrow(RangeError);
  });
});

describe("allow-list matching", () => {
  it("matches exactly, or below a wildcard", () => {
    expect(allowed("A.com.", ["a.com"])).toBe(true);
    expect(allowed("b.a.com", ["*.a.com"])).toBe(true);
    expect(allowed("a.com", ["*.a.com"])).toBe(false);
    expect(allowed("evila.com", ["*.a.com"])).toBe(false);
    expect(allowed("[::1]", ["::1"])).toBe(true);
  });
});

describe("addresses", () => {
  it("reads IPv4 the way each stack does", () => {
    expect(inetAton("0x7f.1")).toEqual([127, 0, 0, 1]);
    expect(inetAton("0177.0.0.1")).toEqual([127, 0, 0, 1]);
    expect(inetAton("08")).toBeNull();
    expect(inetAton("0x")).toBeNull();
    expect(inetAton("1.2.3.4.5")).toBeNull();
    expect(inetAton("256.1")).toBeNull();
    expect(inetAton("1.16777216")).toBeNull();
    expect(inetAton("1.16777215")).toEqual([1, 255, 255, 255]);
    expect(javaTextToV4("0177.0.0.1")).toEqual([177, 0, 0, 1]);
    expect(javaTextToV4("0x7f.1")).toBeNull();
    expect(javaTextToV4("2130706433")).toEqual([127, 0, 0, 1]);
    expect(javaTextToV4("4294967296")).toBeNull();
    expect(dottedQuad("127.0.0.01")).toBeNull();
    expect(dottedQuad("127.0.0.1")).toEqual([127, 0, 0, 1]);
  });

  it("reads and prints IPv6", () => {
    const fmt = (s: string): string | null => {
      const a = ipv6(s);
      return a && formatAddress(a);
    };
    expect(fmt("0:0:0:0:0:0:0:1")).toBe("::1");
    expect(fmt("::ffff:127.0.0.1")).toBe("::ffff:7f00:1");
    expect(fmt("1:0:0:2:0:0:0:3")).toBe("1:0:0:2::3");
    expect(fmt("fe80::1%eth0")).toBe("fe80::1%eth0");
    expect(fmt("1::2::3")).toBeNull();
    expect(fmt("1:2:3:4:5:6:7:8:9")).toBeNull();
    expect(fmt("::1.2.3")).toBeNull();
  });

  it("classifies", () => {
    const c = (s: string): string | undefined => {
      const q = dottedQuad(s);
      const a = q ? { v: 4 as const, bytes: q } : ipv6(s);
      return a ? classify(a)?.kind : undefined;
    };
    expect(c("127.5.5.5")).toBe("loopback");
    expect(c("0.0.0.0")).toBe("unspecified");
    expect(c("10.1.2.3")).toBe("private");
    expect(c("172.31.0.1")).toBe("private");
    expect(c("172.32.0.1")).toBeUndefined();
    expect(c("192.168.1.1")).toBe("private");
    expect(c("169.254.1.1")).toBe("link-local");
    expect(c("169.254.169.254")).toBe("metadata");
    expect(c("100.64.0.1")).toBe("shared");
    expect(c("100.128.0.1")).toBeUndefined();
    expect(c("224.0.0.1")).toBe("multicast");
    expect(c("255.255.255.255")).toBe("reserved");
    expect(c("198.18.0.1")).toBe("reserved");
    expect(c("8.8.8.8")).toBeUndefined();
    expect(c("::1")).toBe("loopback");
    expect(c("::")).toBe("unspecified");
    expect(c("::ffff:10.0.0.1")).toBe("private");
    expect(c("::10.0.0.1")).toBe("private");
    expect(c("64:ff9b::127.0.0.1")).toBe("loopback");
    expect(c("2002:7f00:1::")).toBe("loopback");
    expect(c("fd00:ec2::254")).toBe("metadata");
    expect(c("fc00::1")).toBe("unique-local");
    expect(c("fe80::1")).toBe("link-local");
    expect(c("ff02::1")).toBe("multicast");
    expect(c("2001:db8::1")).toBeUndefined();
    expect(classifyName("LOCALHOST.")?.kind).toBe("loopback");
    expect(classifyName("x.localhost")?.kind).toBe("loopback");
    expect(classifyName("metadata.google.internal")?.kind).toBe("metadata");
    expect(classifyName("localhost.example")).toBeNull();
  });
});

describe("RFC 3986", () => {
  it("accepts the RFC's own examples", () => {
    for (const u of [
      "ftp://ftp.is.co.za/rfc/rfc1808.txt", "http://www.ietf.org/rfc/rfc2396.txt", "ldap://[2001:db8::7]/c=GB?objectClass?one",
      "mailto:John.Doe@example.com", "news:comp.infosystems.www.servers.unix", "tel:+1-816-555-1212",
      "telnet://192.0.2.16:80/", "urn:oasis:names:specification:docbook:dtd:xml:4.1.2", "foo://example.com:8042/over/there?name=ferret#nose",
    ]) expect(rfc3986(u).error).toBeNull();
    const r = rfc3986("foo://example.com:8042/over/there?name=ferret#nose");
    expect([r.scheme, r.host, r.port, r.path, r.query, r.fragment]).toEqual(["foo", "example.com", "8042", "/over/there", "name=ferret", "nose"]);
  });

  it("refuses what the grammar does not produce", () => {
    for (const u of ["http://a.com\\@b.com/", "http://a b/", "http://a@b@c/", "http://[fe80::1%25eth0]/", "http://a.com:8o/", "http://[1.2.3.4]/", "1a:b", "a:b c", "http://a%zz/", "//a/b:c?#%"]) {
      expect(rfc3986(u).error, u).not.toBeNull();
    }
    expect(rfc3986("a:b").error).toBeNull();
    expect(rfc3986("b:c/d").scheme).toBe("b");
    expect(rfc3986("./b:c").error).toBeNull();
    expect(rfc3986("b/c:d").error).toBeNull();
    expect(rfc3986("http://[v7.a:b]/").hostKind).toBe("ipvfuture");
    expect(rfc3986("http://127.0.0.01/").hostKind).toBe("reg-name");
  });

  it("knows IPv6address", () => {
    for (const a of ["::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4", "1::1.2.3.4", "1:2:3:4:5::1.2.3.4"]) expect(isRfc3986IPv6(a), a).toBe(true);
    for (const a of ["", ":", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "::01.2.3.4", "1:2:3:4:5:6:7::1.2.3.4", ":1::"]) expect(isRfc3986IPv6(a), a).toBe(false);
  });
});
