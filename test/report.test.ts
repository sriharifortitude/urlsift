import { describe, expect, it } from "vitest";
import { analyze } from "../src/findings.ts";
import { atOrAbove, escape, json, text } from "../src/report.ts";

describe("text report", () => {
  it("prints each reading, then the findings, then a count", () => {
    expect(text([analyze("http://u@a.com:8080/p", { parsers: ["whatwg", "rfc3986"] })])).toBe(
      [
        "http://u@a.com:8080/p",
        "  whatwg   host a.com, port 8080, user u, path /p; connects to a.com",
        "  rfc3986  host a.com, port 8080, user u, path /p; connects to a.com",
        "  US108 info   whatwg, rfc3986 find userinfo in the URL (\"u\"); a reader who takes the text before \"@\" for the host is misled",
        "",
        "1 finding(s): 1 info",
        "",
      ].join("\n"),
    );
  });

  it("shows rejections, missing hosts and ports, and readings that connect nowhere", () => {
    expect(text([analyze("mailto:x@y.com", { parsers: ["whatwg", "go"] }), analyze("http://a b/", { parsers: ["go"] })])).toBe(
      [
        "mailto:x@y.com",
        "  whatwg   host (none), path x@y.com; connects nowhere",
        "  go       host (none), path x@y.com; connects nowhere",
        "",
        "http://a b/",
        "  go       rejects it: url.Parse returns an error (invalid character in host name)",
        "",
        "no findings",
        "",
      ].join("\n"),
    );
  });

  it("leaves out an empty username, and shows a port of 0", () => {
    const out = text([analyze("http://@a.com:0/", { parsers: ["python", "java"] })]);
    expect(out).toContain("  python   host a.com, port 0, path /; connects to a.com\n");
    expect(out).toContain("  java     host a.com, port 0, path /; connects to a.com\n");
  });

  it("counts by severity, highest first", () => {
    expect(text([analyze("http://a.com\\@0x7f.1/")]).split("\n").at(-2)).toBe("6 finding(s): 2 high, 2 low, 2 info");
  });

  it("escapes everything outside printable ASCII", () => {
    expect(escape(" ~")).toBe(" ~");
    expect(escape("\u001f\u007fé‮\u{1f600}")).toBe("\\u{1F}\\u{7F}\\u{E9}\\u{202E}\\u{1F600}");
  });
});

describe("JSON report", () => {
  it("escapes DEL and every non-ASCII character, and still parses back", () => {
    const out = json([analyze("http://a.com/\u007fé\u{1f600}", { parsers: ["whatwg"] })]);
    expect(out).toContain("\\u007f\\u00e9\\ud83d\\ude00");
    expect(out.endsWith("}\n]\n")).toBe(true);
    expect((JSON.parse(out) as { input: string }[])[0]?.input).toBe("http://a.com/\u007fé\u{1f600}");
  });
});

describe("thresholds", () => {
  const f = analyze("http://127.0.0.1/").findings;
  it("is at or above a level, or never with none", () => {
    expect(f.map((x) => x.severity)).toEqual(["medium"]);
    expect(atOrAbove(f, "high")).toBe(false);
    expect(atOrAbove(f, "medium")).toBe(true);
    expect(atOrAbove(f, "info")).toBe(true);
    expect(atOrAbove(f, "none")).toBe(false);
    expect(atOrAbove([], "info")).toBe(false);
  });
});
