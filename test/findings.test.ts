import { describe, expect, it } from "vitest";
import { classify, classifyName, dottedQuad, formatAddress, inetAton, ipv6, javaTextToV4 } from "../src/address.ts";
import { HAND_PICKED } from "../scripts/oracle/corpus.ts";
import { allowed, analyze, MAX_INPUT, SEVERITIES } from "../src/findings.ts";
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

describe("finding messages", () => {
  const message = (url: string, id: string, allow?: string[]): string | undefined =>
    analyze(url, allow ? { allow } : {}).findings.find((f) => f.id === id)?.message;

  it("US101, US102: each target once, with the parsers that reach it", () => {
    expect(message("http://0x7f.1/", "US101")).toBe("the parsers connect to different hosts: 127.0.0.1 (whatwg, python), 0x7f.1 (rfc3986, go)");
    expect(message("http://a.com\\@b.com/", "US102", [" a.com ", ""])).toBe("the host passes the allow-list for whatwg, but b.com (python) is not on it");
    const f = analyze("http://a.com\\@b.com/", { allow: ["a.com"] }).findings.find((x) => x.id === "US102");
    expect(f?.parsers).toEqual(["whatwg", "python"]);
    expect(ids("http://a.com\\@b.com/", [])).not.toContain("US102");
    expect(ids("http://a.com\\@b.com/", ["c.com", "a.com"])).toContain("US102");
  });

  it("US103 names the spellings once each, or says the URL never spells the address", () => {
    expect(message("http://0x7f.1/", "US103")).toBe(
      "whatwg, python connect to 127.0.0.1, loopback (127.0.0.0/8), from a host written as \"0x7f.1\", which a check that compares text would not recognise",
    );
    expect(message("http://[::FFFF:127.0.0.1]/", "US103")).toBe(
      "whatwg, rfc3986, python, go, java connect to ::ffff:7f00:1, loopback (127.0.0.0/8), as an IPv4-mapped IPv6 address, from a host written as \"[::FFFF:127.0.0.1]\", which a check that compares text would not recognise",
    );
    expect(message("http://%31%32%37.0.0.1/", "US103")).toBe(
      "whatwg connects to 127.0.0.1, loopback (127.0.0.0/8), though the URL never spells it 127.0.0.1, so a check that compares text would not recognise it",
    );
  });

  it("US104: an address written plainly, a zone aside", () => {
    expect(message("http://127.0.0.1/", "US104")).toBe("whatwg, rfc3986, python, go, java connect to 127.0.0.1, loopback (127.0.0.0/8)");
    expect(message("http://[::1]/", "US104")).toBe("whatwg, rfc3986, python, go, java connect to ::1, IPv6 loopback");
    const zoned = analyze("http://[fe80::1%25eth0]/").findings;
    expect(zoned.map((f) => f.id)).toEqual(["US101", "US104", "US104", "US106", "US112"]);
    expect(zoned[2]?.message).toBe("go connects to fe80::1%eth0, IPv6 link-local (fe80::/10)");
    // glibc takes "25eth0" as an interface name, on a machine that has one by that name.
    expect(zoned[4]?.message).toBe("python, go, java read an IPv6 zone identifier, which picks the network interface");
    expect(message("http://[fe80::1%eth0]/", "US112")).toBe("python, java read an IPv6 zone identifier, which picks the network interface");
    // Not link-local: glibc takes only a decimal zone, so Python resolves this as a name.
    expect(message("http://[::ffff:1.2.3.4%25x]/", "US112")).toBe("go, java read an IPv6 zone identifier, which picks the network interface");
    expect(message("http://[fe80::1%251]/", "US112")).toBe("python, go, java read an IPv6 zone identifier, which picks the network interface");
  });

  it("US105 to US108", () => {
    expect(message("ftp://a.com\\@xn--fa-hia.de:443/", "US105")).toBe("the parsers use different ports: 21 (whatwg), 443 (python)");
    expect(message("http://a\tb.com/", "US106")).toBe("rfc3986, go, java reject the URL; whatwg, python accept it");
    expect(message("http://faß.de/", "US106")).toBe("rfc3986 rejects the URL; whatwg, python, go, java accept it");
    expect(message("http://a.com/a/../b", "US107")).toBe("the parsers see different paths: \"/b\" (whatwg), \"/a/../b\" (rfc3986, python, go, java)");
    expect(ids("http://a.com")).not.toContain("US107");
    expect(message("http://u:p@a.com/", "US108")).toBe(
      "whatwg, rfc3986, python, go, java find userinfo in the URL (\"u\"); a reader who takes the text before \"@\" for the host is misled",
    );
    expect(message("http://a.com\\@b.com/", "US108")).toBe(
      "python finds userinfo in the URL (\"a.com\\\"); a reader who takes the text before \"@\" for the host is misled",
    );
    expect(ids("http://@a.com/")).not.toContain("US108");
  });

  it("US109 to US111", () => {
    expect(message("http://a.com/ ", "US109")).toBe(
      "the URL holds tabs, line breaks, or leading or trailing control characters or spaces, which WHATWG and Python remove before parsing and the others do not",
    );
    expect(ids("http://a.com/a b")).not.toContain("US109");
    expect(ids("http://a.com/\u0001x")).not.toContain("US109");
    expect(message("http:\\\\a.com\\", "US110")).toBe("the URL holds a backslash, which WHATWG reads as \"/\" in http(s), ws(s), ftp and file URLs and the others do not");
    const idn = analyze("http://faß.de/").findings.find((f) => f.id === "US111");
    expect(idn?.message).toBe(
      "the host is not ASCII: WHATWG maps it with UTS 46, Python's socket module encodes it with IDNA 2003, and Go and Java pass it on as it is",
    );
    expect(idn?.parsers).toEqual(["python", "go"]);
    // Mapped to ASCII by WHATWG only, and Java gives no host.
    expect(ids("http://ａ.com/")).toContain("US111");
    expect(ids("http://xn--fa-hia.de/")).toEqual([]);
    expect(ids("http://a.com/é")).not.toContain("US111");
  });

  it("lists the parsers behind each finding", () => {
    const parsers = (url: string): Record<string, string[]> => Object.fromEntries(analyze(url).findings.map((f) => [f.id, f.parsers]));
    expect(parsers("ftp://a.com\\@xn--fa-hia.de:443/")).toEqual({
      US101: ["whatwg", "python"], US105: ["whatwg", "python"], US106: ["rfc3986", "go", "java"], US107: ["whatwg", "python"], US108: ["python"], US110: [],
    });
    expect(parsers("http://a\tb.com/").US109).toEqual([]);
    expect(parsers("http://[fe80::1%25eth0]/").US112).toEqual(["python", "go", "java"]);
    expect(parsers("http://a.com\\@b.com/")).toMatchObject({ US106: ["rfc3986", "go", "java"] });
    expect(analyze("http://a.com\\@b.com/", { allow: ["a.com", "x.com"] }).findings.find((f) => f.id === "US102")?.parsers).toEqual(["whatwg", "python"]);
  });

  it("orders by severity and then number", () => {
    for (const url of HAND_PICKED) {
      const f = analyze(url, { allow: ["a.com"] }).findings;
      const keys = f.map((x) => SEVERITIES.indexOf(x.severity) * 1000 + Number(x.id.slice(2)));
      expect(keys, url).toEqual([...keys].sort((x, y) => x - y));
    }
    expect(ids("http://a.com\\@0x7f.1/")).toEqual(["US101", "US103", "US106", "US107", "US108", "US110"]);
    expect(ids("http://u@127.0.0.1/a/../b")).toEqual(["US104", "US107", "US108"]);
    // WHATWG's plain 127.0.0.1 is found before Python's hidden 10.0.0.1.
    expect(ids("http://127.0.0.1\\@0xa000001/")).toEqual(["US101", "US103", "US104", "US106", "US107", "US108", "US110"]);
  });

  it("names the limit when it refuses an input", () => {
    expect(() => analyze("a".repeat(MAX_INPUT + 1))).toThrow("the URL is longer than 8192 characters");
    expect(() => analyze("a".repeat(MAX_INPUT))).not.toThrow();
  });
});
