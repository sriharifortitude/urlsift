import { describe, expect, it } from "vitest";
import { isRfc3986IPv6, rfc3986 } from "../src/parsers/rfc3986.ts";

// Appendix B's split and appendix A's grammar, part by part.

const parts = (u: string): (string | null)[] => {
  const r = rfc3986(u);
  return [r.error, r.scheme, r.userinfo, r.host, r.hostKind, r.port, r.path, r.query, r.fragment];
};

describe("RFC 3986 split", () => {
  it("finds each component, empty and absent ones apart", () => {
    expect(parts("s://u@h:1/p?q#f")).toEqual([null, "s", "u", "h", "reg-name", "1", "/p", "q", "f"]);
    expect(parts("s://@h:/?#")).toEqual([null, "s", "", "h", "reg-name", "", "/", "", ""]);
    expect(parts("s://h")).toEqual([null, "s", null, "h", "reg-name", null, "", null, null]);
    expect(parts("s://")).toEqual([null, "s", null, "", "reg-name", null, "", null, null]);
    expect(parts("//h/p")).toEqual([null, null, null, "h", "reg-name", null, "/p", null, null]);
    expect(parts("s:p")).toEqual([null, "s", null, null, null, null, "p", null, null]);
    expect(parts("s:")).toEqual([null, "s", null, null, null, null, "", null, null]);
    expect(parts("")).toEqual([null, null, null, null, null, null, "", null, null]);
    expect(parts("#f?x")).toEqual([null, null, null, null, null, null, "", null, "f?x"]);
    expect(parts("?q#f")).toEqual([null, null, null, null, null, null, "", "q", "f"]);
    expect(parts("p/s:x")).toEqual([null, null, null, null, null, null, "p/s:x", null, null]);
    expect(parts("/s:x")).toEqual([null, null, null, null, null, null, "/s:x", null, null]);
    expect(parts("s://a@b@c")[0]).toBe("host");
    expect(parts("s://h@:1")).toEqual([null, "s", "h", "", "reg-name", "1", "", null, null]);
  });

  it("reads IP literals and ports", () => {
    expect(parts("s://[::1]:80/")).toEqual([null, "s", null, "[::1]", "ipv6", "80", "/", null, null]);
    expect(parts("s://[::1]")).toEqual([null, "s", null, "[::1]", "ipv6", null, "", null, null]);
    expect(parts("s://[v1.a]:")).toEqual([null, "s", null, "[v1.a]", "ipvfuture", "", "", null, null]);
    expect(parts("s://1.2.3.4:5")).toEqual([null, "s", null, "1.2.3.4", "ipv4", "5", "", null, null]);
    expect(parts("s://1.2.3.4.5")).toEqual([null, "s", null, "1.2.3.4.5", "reg-name", null, "", null, null]);
    expect(parts("s://[::1]x")[0]).toBe("IP-literal");
    expect(parts("s://[::1")[0]).toBe("IP-literal");
    expect(parts("s://[x]")[0]).toBe("IP-literal");
    expect(parts("s://h:x")[0]).toBe("port");
    expect(parts("s://[::1]:x")[0]).toBe("port");
    expect(parts("s://h h")[0]).toBe("host");
  });

  it("names the component that breaks the grammar", () => {
    expect(parts(":x")[0]).toBe("a relative reference's first segment cannot hold a colon");
    expect(parts("1s:x")[0]).toBe("scheme");
    expect(parts("s+-.:x")[0]).toBeNull();
    expect(parts("s_:x")[0]).toBe("scheme");
    expect(parts("s:#a#")[0]).toBe("fragment");
    expect(parts("s:?a b")[0]).toBe("query");
    expect(parts("s:?a?/:@")[0]).toBeNull();
    expect(parts("s:a b")[0]).toBe("path");
    expect(parts("s:%4")[0]).toBe("path");
    expect(parts("s:%41%7e")[0]).toBeNull();
    expect(parts("s://u u@h")[0]).toBe("userinfo");
    expect(parts("s://u:%20!@h")[0]).toBeNull();
    expect(rfc3986("s://u u@h").host).toBeNull();
  });

  it("IPv6address, with and without an IPv4 tail", () => {
    for (const a of ["1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::8", "1:2:3:4:5::8", "1::1.2.3.4", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8", "abcd:EF01::"]) expect(isRfc3986IPv6(a), a).toBe(true);
    for (const a of ["1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:1.2.3.4", "::1.2.3", "::1.2.3.04", "1.2.3.4", ":1.2.3.4", "1:2:3:4:5:6:7:", "g::", "::12345", "1:::2"]) expect(isRfc3986IPv6(a), a).toBe(false);
  });
});
