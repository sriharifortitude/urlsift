import { describe, expect, it } from "vitest";
import { main } from "../src/cli.ts";

function run(args: string[], files: Record<string, string> = {}): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const code = main(args, {
    stdout: (s) => (out += s),
    stderr: (s) => (err += s),
    readFile: (p) => {
      const f = files[p];
      if (f === undefined) throw new Error("ENOENT");
      return f;
    },
  });
  return { code, out, err };
}

describe("command line", () => {
  it("exits 0 with no findings and 1 with a high one", () => {
    expect(run(["https://example.com/"]).code).toBe(0);
    expect(run(["https://example.com/"]).out).toContain("no findings");
    const r = run(["http://0x7f.1/"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("US103 high");
    expect(r.out).toMatch(/2 finding\(s\): 2 high\n$/);
  });

  it("--fail-on moves the threshold", () => {
    expect(run(["--fail-on", "none", "http://0x7f.1/"]).code).toBe(0);
    expect(run(["http://127.0.0.1/"]).code).toBe(0);
    expect(run(["--fail-on", "medium", "http://127.0.0.1/"]).code).toBe(1);
    expect(run(["--fail-on", "info", "http://u@a.com/"]).code).toBe(1);
    expect(run(["--fail-on", "low", "http://u@a.com/"]).code).toBe(0);
  });

  it("reads a file, skipping blank lines, and --allow", () => {
    const r = run(["--allow", "a.com", "--file", "list.txt"], { "list.txt": "http://a.com/\r\n\r\nhttp://a.com\\@b.com/\n" });
    expect(r.out.split("\n").filter((l) => l.startsWith("http")).length).toBe(2);
    expect(r.out.split("\n\n")).toHaveLength(3);
    expect(r.out).toContain("US102 high");
  });

  it("--parsers limits the readings", () => {
    const r = run(["--parsers", "go,java", "http://a.com/"]);
    expect(r.out).toContain("  go ");
    expect(r.out).not.toContain("  whatwg ");
  });

  it("--json is valid JSON with no raw non-ASCII", () => {
    const r = run(["--json", "http://‮evilß.com/\u001b[31m"]);
    expect(r.out).toMatch(/^[\x20-\x7e\n]*$/);
    const parsed = JSON.parse(r.out) as { input: string; readings: unknown[] }[];
    expect(parsed[0]?.input).toBe("http://‮evilß.com/\u001b[31m");
    expect(parsed[0]?.readings).toHaveLength(5);
  });

  it("escapes control, bidi and other non-ASCII characters in text", () => {
    const r = run(["http://a.com/\u001b[2J‮\u0007"]);
    expect(r.out).toMatch(/^[\x20-\x7e\n]*$/);
    expect(r.out).toContain("\\u{1B}[2J\\u{202E}\\u{7}");
  });

  it("usage errors exit 2", () => {
    expect(run([]).code).toBe(2);
    expect(run(["--bogus"]).code).toBe(2);
    expect(run(["--parsers", "perl", "x"]).code).toBe(2);
    expect(run(["--fail-on", "urgent", "x"]).code).toBe(2);
    expect(run(["--file", "missing"]).code).toBe(2);
    expect(run(["--allow"]).code).toBe(2);
    expect(run(["--help"]).code).toBe(0);
    expect(run(["--version"]).out).toBe("urlsift 0.1.0\n");
  });

  it("skips a URL over the length limit and says so", () => {
    const r = run(["http://a.com/" + "x".repeat(9000), "http://a.com/"]);
    expect(r.err).toContain("limit is 8192");
    expect(r.out.match(/^http/gm)).toHaveLength(1);
  });

  it("usage errors say what is wrong, then print the usage", () => {
    const cases: [string[], string][] = [
      [[], "no URL given"],
      [["--bogus"], "unknown option --bogus"],
      [["--parsers", "perl", "x"], "--parsers takes names from whatwg, rfc3986, python, go, java"],
      [["--parsers"], "--parsers takes names from whatwg, rfc3986, python, go, java"],
      [["--fail-on", "urgent", "x"], "--fail-on takes high, medium, low, info or none"],
      [["--fail-on"], "--fail-on takes high, medium, low, info or none"],
      [["--file"], "--file needs a path"],
      [["--allow"], "--allow needs a list of hosts"],
    ];
    for (const [args, msg] of cases) {
      const r = run(args);
      expect(r.code, args.join(" ")).toBe(2);
      expect(r.out).toBe("");
      expect(r.err, args.join(" ")).toMatch(new RegExp(`^urlsift: ${msg.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")}\n\nusage: urlsift \\[options\\] URL\\.\\.\\.\n`));
      expect(r.err).toContain("--parsers LIST     comma-separated subset of whatwg,rfc3986,python,go,java\n");
    }
    const help = run(["--help"]);
    expect(help.out).toMatch(/^usage: urlsift \[options\] URL\.\.\.\n/);
    expect(run(["-h"]).out).toBe(help.out);
    expect(help.err).toBe("");
  });

  it("says which file it cannot read", () => {
    const r = run(["--file", "missing\u001b"]);
    expect(r.err).toBe("urlsift: cannot read missing\\u{1B}: ENOENT\n");
  });

  it("reads an allow-list with spaces and empty entries, and a file with CRLF or LF lines", () => {
    const r = run(["--allow", " , a.com ,", "--file", "l"], { l: "http://a.com\\@b.com/\r\nhttp://c.com/\n\nhttp://d.com/" });
    expect(r.out.match(/^http\S*$/gm)).toEqual(["http://a.com\\@b.com/", "http://c.com/", "http://d.com/"]);
    expect(r.out).toContain("US102 high   the host passes the allow-list for whatwg, but b.com (python) is not on it");
    expect(run(["--allow", ",", "http://a.com\\@b.com/"]).out).not.toContain("US102");
  });

  it("--parsers trims names; arguments after the file are URLs too", () => {
    expect(run(["--parsers", " go , java", "http://a.com/"]).out).toBe("http://a.com/\n  go       host a.com, port 80, path /; connects to a.com\n  java     host a.com, port 80, path /; connects to a.com\n\nno findings\n");
    expect(run(["--file", "l", "http://b.com/"], { l: "http://a.com/" }).out.match(/^http\S*$/gm)).toEqual(["http://a.com/", "http://b.com/"]);
    expect(run(["--", "-x", "--y"]).out.match(/^-\S*$/gm)).toEqual(["-x", "--y"]);
  });

  it("exits 1 if any URL has a finding at the threshold", () => {
    expect(run(["https://example.com/", "http://0x7f.1/"]).code).toBe(1);
    expect(run(["http://0x7f.1/", "https://example.com/"]).code).toBe(1);
  });

  it("takes a URL of exactly the limit", () => {
    const url = "http://a.com/" + "x".repeat(8192 - 13);
    expect(url.length).toBe(8192);
    expect(run([url]).err).toBe("");
  });

  it("takes everything after -- as URLs", () => {
    expect(run(["--", "--json"]).out).toContain("--json\n");
  });
});
