import { describe, expect, it } from "vitest";
import { type Address, classify, classifyName, dottedQuad, formatAddress, inetAton, ipv6, javaTextToV4, pythonAddress, pythonIdna } from "../src/address.ts";

// Edges of the literal readers and of each classified range.

const v6 = (s: string): string | null => {
  const a = ipv6(s);
  return a && formatAddress(a);
};
const cls = (s: string): string | null => {
  const q = dottedQuad(s);
  const a: Address | null = q ? { v: 4, bytes: q } : ipv6(s);
  if (a === null) throw new Error(`not an address: ${s}`);
  const c = classify(a);
  return c && `${c.kind}: ${c.what}`;
};

describe("IPv6 text", () => {
  it("compresses the first longest run of two or more zero pieces", () => {
    expect(v6("1:0:2:0:0:3:0:0")).toBe("1:0:2::3:0:0");
    expect(v6("1:0:0:2:0:0:0:0")).toBe("1:0:0:2::");
    expect(v6("0:0:1:0:0:0:2:0")).toBe("0:0:1::2:0");
    expect(v6("1:0:2:0:3:0:4:0")).toBe("1:0:2:0:3:0:4:0");
    expect(v6("1:2:3:4:5:6:7:8")).toBe("1:2:3:4:5:6:7:8");
    expect(v6("::")).toBe("::");
    expect(v6("1::")).toBe("1::");
    expect(v6("ABCD::EF")).toBe("abcd::ef");
  });

  it("reads zones, embedded IPv4 and rejects malformed text", () => {
    expect(ipv6("fe80::1%eth0")).toEqual({ v: 6, pieces: [0xfe80, 0, 0, 0, 0, 0, 0, 1], zone: "eth0" });
    expect(ipv6("%x")).toBeNull();
    expect(ipv6("::1%")).toEqual({ v: 6, pieces: [0, 0, 0, 0, 0, 0, 0, 1], zone: "" });
    expect(v6("::ffff:1.2.3.4")).toBe("::ffff:102:304");
    expect(v6("1:2:3:4:5:6:1.2.3.4")).toBe("1:2:3:4:5:6:102:304");
    expect(v6("::1.2.3.4.5")).toBeNull();
    expect(v6("::1.2.3.256")).toBeNull();
    for (const bad of ["12345::", "g::", "1::2:", ":1::", "1:2:3:4:5:6:7", "1:2:3:4::5:6:7:8", "x1::", "1::x", "::1x"]) expect(v6(bad), bad).toBeNull();
    expect(v6("1:2:3:4::5:6:7")).toBe("1:2:3:4:0:5:6:7");
  });
});

describe("IPv4 text", () => {
  it("inet_aton: 1 to 4 parts in any base, the last filling the rest", () => {
    expect(inetAton("1")).toEqual([0, 0, 0, 1]);
    expect(inetAton("4294967295")).toEqual([255, 255, 255, 255]);
    expect(inetAton("4294967296")).toBeNull();
    expect(inetAton("0xffffffff")).toEqual([255, 255, 255, 255]);
    expect(inetAton("0x100000000")).toBeNull();
    expect(inetAton("0X7F.0.0.1")).toEqual([127, 0, 0, 1]);
    expect(inetAton("1.2.65535")).toEqual([1, 2, 255, 255]);
    expect(inetAton("1.2.65536")).toBeNull();
    expect(inetAton("255.255.255.255")).toEqual([255, 255, 255, 255]);
    expect(inetAton("255.1")).toEqual([255, 0, 0, 1]);
    expect(inetAton("1.2.3.256")).toBeNull();
    expect(inetAton("0")).toEqual([0, 0, 0, 0]);
    expect(inetAton("1.2.3.4.")).toBeNull();
    expect(inetAton("")).toBeNull();
    for (const bad of ["a1", "1a", "0x1g", "x0x1", "07a", "a07", "019", "1 ", "+1", "-1"]) expect(inetAton(bad), bad).toBeNull();
    expect(inetAton("0".repeat(64))).toEqual([0, 0, 0, 0]);
    expect(inetAton("0".repeat(65))).toBeNull();
  });

  it("Java: decimal parts only, leading zeros decimal, at most 15 characters", () => {
    expect(javaTextToV4("010.0.0.1")).toEqual([10, 0, 0, 1]);
    expect(javaTextToV4("127.1")).toEqual([127, 0, 0, 1]);
    expect(javaTextToV4("1.2.3.4.5")).toBeNull();
    expect(javaTextToV4("1..2")).toBeNull();
    expect(javaTextToV4(".1")).toBeNull();
    expect(javaTextToV4("")).toBeNull();
    expect(javaTextToV4("1.2.3.a")).toBeNull();
    expect(javaTextToV4("a1.2.3.4")).toBeNull();
    expect(javaTextToV4("1.2.3.4a")).toBeNull();
    expect(javaTextToV4("100.100.100.200")).toEqual([100, 100, 100, 200]);
    expect(javaTextToV4("0100.100.100.20")).toEqual([100, 100, 100, 20]);
    expect(javaTextToV4("00100.100.100.2")).toEqual([100, 100, 100, 2]);
    expect(javaTextToV4("100.100.100.0200")).toBeNull();
  });

  it("strict dotted quad", () => {
    expect(dottedQuad("0.0.0.0")).toEqual([0, 0, 0, 0]);
    expect(dottedQuad("255.255.255.255")).toEqual([255, 255, 255, 255]);
    expect(dottedQuad("256.0.0.0")).toBeNull();
    expect(dottedQuad("1.2.3")).toBeNull();
    expect(dottedQuad("1.2.3.4.5")).toBeNull();
    expect(dottedQuad("1.2.3.1000")).toBeNull();
    expect(dottedQuad("a1.2.3.4")).toBeNull();
    expect(dottedQuad("1.2.3.4a")).toBeNull();
  });
});

describe("classification", () => {
  it("IPv4 ranges, at their edges", () => {
    expect(cls("0.255.255.255")).toBe("unspecified: 0.0.0.0/8, which Linux connects to the local host");
    expect(cls("1.0.0.0")).toBeNull();
    expect(cls("9.255.255.255")).toBeNull();
    expect(cls("10.0.0.0")).toBe("private: private (RFC 1918)");
    expect(cls("11.0.0.0")).toBeNull();
    expect(cls("126.255.255.255")).toBeNull();
    expect(cls("127.0.0.0")).toBe("loopback: loopback (127.0.0.0/8)");
    expect(cls("128.0.0.0")).toBeNull();
    expect(cls("172.15.255.255")).toBeNull();
    expect(cls("172.16.0.0")).toBe("private: private (RFC 1918)");
    expect(cls("172.31.255.255")).toBe("private: private (RFC 1918)");
    expect(cls("171.16.0.0")).toBeNull();
    expect(cls("192.167.0.0")).toBeNull();
    expect(cls("192.168.0.0")).toBe("private: private (RFC 1918)");
    expect(cls("193.168.0.0")).toBeNull();
    expect(cls("169.253.0.0")).toBeNull();
    expect(cls("168.254.0.0")).toBeNull();
    expect(cls("169.254.0.0")).toBe("link-local: link-local (169.254.0.0/16)");
    expect(cls("169.254.169.254")).toBe("metadata: the cloud metadata service (AWS, GCP, Azure, OCI and others)");
    expect(cls("169.254.170.2")).toBe("metadata: the ECS task metadata endpoint");
    expect(cls("169.254.170.3")).toBe("link-local: link-local (169.254.0.0/16)");
    expect(cls("100.100.100.200")).toBe("metadata: the Alibaba Cloud metadata service");
    expect(cls("100.63.255.255")).toBeNull();
    expect(cls("100.64.0.0")).toBe("shared: shared address space (100.64.0.0/10)");
    expect(cls("100.127.255.255")).toBe("shared: shared address space (100.64.0.0/10)");
    expect(cls("101.64.0.0")).toBeNull();
    expect(cls("223.255.255.255")).toBeNull();
    expect(cls("224.0.0.0")).toBe("multicast: multicast");
    expect(cls("239.255.255.255")).toBe("multicast: multicast");
    expect(cls("240.0.0.0")).toBe("reserved: reserved (240.0.0.0/4, broadcast)");
    expect(cls("198.17.0.0")).toBeNull();
    expect(cls("198.18.0.0")).toBe("reserved: benchmarking (198.18.0.0/15)");
    expect(cls("198.19.255.255")).toBe("reserved: benchmarking (198.18.0.0/15)");
    expect(cls("198.20.0.0")).toBeNull();
    expect(cls("199.18.0.0")).toBeNull();
  });

  it("IPv4 carried in IPv6", () => {
    expect(cls("::ffff:127.0.0.1")).toBe("loopback: loopback (127.0.0.0/8), as an IPv4-mapped IPv6 address");
    expect(cls("::ffff:8.8.8.8")).toBeNull();
    expect(cls("1::ffff:127.0.0.1")).toBeNull();
    expect(cls("::fffe:127.0.0.1")).toBeNull();
    expect(cls("::10.0.0.1")).toBe("private: private (RFC 1918), as an IPv4-compatible IPv6 address");
    expect(cls("::0.0.0.2")).toBe("unspecified: 0.0.0.0/8, which Linux connects to the local host, as an IPv4-compatible IPv6 address");
    expect(cls("::1:0")).toBe("unspecified: 0.0.0.0/8, which Linux connects to the local host, as an IPv4-compatible IPv6 address");
    expect(cls("::1")).toBe("loopback: IPv6 loopback");
    expect(cls("::")).toBe("unspecified: the unspecified IPv6 address");
    expect(cls("1::1")).toBeNull();
    expect(cls("64:ff9b::a9fe:a9fe")).toBe("metadata: the cloud metadata service (AWS, GCP, Azure, OCI and others), as a NAT64 IPv6 address");
    expect(cls("64:ff9a::7f00:1")).toBeNull();
    expect(cls("65:ff9b::7f00:1")).toBeNull();
    expect(cls("64:ff9b:1::7f00:1")).toBeNull();
    expect(cls("2002:a00:1::")).toBe("private: private (RFC 1918), as a 6to4 IPv6 address");
    expect(cls("2002:808:808::")).toBeNull();
    expect(cls("2003:7f00:1::")).toBeNull();
  });

  it("IPv6 ranges", () => {
    expect(cls("fd00:ec2::254")).toBe("metadata: the AWS metadata service over IPv6");
    expect(cls("fd00:ec2::255")).toBe("unique-local: unique local (fc00::/7)");
    expect(cls("fd00:ec2:1::254")).toBe("unique-local: unique local (fc00::/7)");
    expect(cls("fd00:ec3::254")).toBe("unique-local: unique local (fc00::/7)");
    expect(cls("fd01:ec2::254")).toBe("unique-local: unique local (fc00::/7)");
    expect(cls("fbff::1")).toBeNull();
    expect(cls("fdff::1")).toBe("unique-local: unique local (fc00::/7)");
    expect(cls("fe00::1")).toBeNull();
    expect(cls("fe80::1")).toBe("link-local: IPv6 link-local (fe80::/10)");
    expect(cls("febf::1")).toBe("link-local: IPv6 link-local (fe80::/10)");
    expect(cls("fec0::1")).toBeNull();
    expect(cls("ff00::1")).toBe("multicast: IPv6 multicast");
    expect(cls("2001:db8::1")).toBeNull();
  });

  it("names", () => {
    expect(classifyName("localhost")).toEqual({ kind: "loopback", what: "a localhost name, which resolvers and browsers send to loopback" });
    expect(classifyName("a.LOCALHOST.")).toEqual({ kind: "loopback", what: "a localhost name, which resolvers and browsers send to loopback" });
    expect(classifyName("notlocalhost")).toBeNull();
    expect(classifyName("metadata")).toEqual({ kind: "metadata", what: "the GCP metadata service's name" });
    expect(classifyName("metadata.google.internal.")).toEqual({ kind: "metadata", what: "the GCP metadata service's name" });
    expect(classifyName("instance-data")).toEqual({ kind: "metadata", what: "the EC2 metadata service's name" });
    expect(classifyName("instance-data.ec2.internal")).toEqual({ kind: "metadata", what: "the EC2 metadata service's name" });
    expect(classifyName("x.metadata")).toBeNull();
    expect(classifyName("instance-data.example")).toBeNull();
  });
});

// Cases marked "CI" are getaddrinfo answers recorded on CI's Linux runner (Python 3.12.10,
// glibc); the others follow encodings.idna and glibc's __inet6_scopeid_pton.
describe("Python's socket module on glibc", () => {
  const text = (h: string): string | null => {
    const a = pythonAddress(h);
    return a === null ? null : formatAddress(a);
  };
  it("encodes with IDNA 2003 first", () => {
    expect(text("\uff11\uff12\uff17.0.0.1")).toBe("127.0.0.1"); // CI
    expect(text("\uff11\uff12\uff170")).toBe("0.0.4.246"); // CI
    expect(text("\uff11\uff12\uff17.0.0.01")).toBe("127.0.0.1"); // CI
    expect(text("a..b")).toBeNull(); // CI
    expect(pythonIdna("1\u00ad27.0.0.1")).toBe("127.0.0.1");
    expect(pythonIdna("a.b.")).toBe("a.b.");
    expect(pythonIdna("b\u00fccher.de")).toBeNull();
  });
  it("stops at an embedded NUL", () => {
    expect(text("8\u00000")).toBe("0.0.0.8"); // CI
    expect(text("127\u0000.127.0.1")).toBe("0.0.0.127"); // CI
    expect(text("0\u0000xg.1;x")).toBe("0.0.0.0"); // CI
  });
  it("takes an IPv6 scope as a decimal index, or as an interface name if the address is link-local", () => {
    // On a runner without these interfaces:
    expect(pythonAddress("fe80::1%25eth0", false)).toBeNull(); // CI
    expect(pythonAddress("fe80::1%eth0", false)).toBeNull(); // CI
    // Where they exist, glibc connects; the reading assumes so.
    expect(text("fe80::1%eth0")).toBe("fe80::1%eth0");
    expect(text("ff02::1%lo")).toBe("ff02::1%lo");
    expect(text("fe80::1%")).toBeNull();
    expect(text("::ffff:1.2.3.4%25x")).toBeNull(); // CI
    expect(text("2001:db8::1%eth0")).toBeNull();
    expect(text("fe80::1%25")).toBe("fe80::1%25"); // CI: fe80::1
    expect(text("::1%2541")).toBe("::1%2541"); // CI: ::1
    expect(text("::1")).toBe("::1"); // CI
    expect(text("fe80::1%4294967295")).toBe("fe80::1%4294967295");
    expect(pythonAddress("fe80::1%4294967296", false)).toBeNull();
    // A link-local zone is tried as an interface name first, and names can be all digits.
    expect(text("fe80::1%4294967296")).toBe("fe80::1%4294967296");
  });
});
