import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "../src/cli.ts";

// The demo block in README.md is what the command line prints. CI also
// checks it against the built CLI with scripts/check-readme.sh; this runs the
// same commands through main(), so a change to a report line fails here.

const readme = readFileSync(join(import.meta.dirname, "..", "README.md"), "utf8").replace(/\r\n/g, "\n");
const block = /<!-- demo:start -->\n```\n([\s\S]*?)\n```\n<!-- demo:end -->/.exec(readme)?.[1] ?? "";
const runs = block.split(/^(?=\$ urlsift)/m).map((chunk) => {
  const [command = "", ...rest] = chunk.split("\n");
  const args = [...command.slice("$ urlsift".length).matchAll(/'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? "");
  return { command, args, out: rest.join("\n").replace(/\n+$/, "") };
});

describe("README demo", () => {
  it("has three commands", () => {
    expect(runs.map((r) => r.command)).toHaveLength(3);
  });

  for (const r of runs) {
    it(r.command, () => {
      let out = "";
      const code = main(r.args, { stdout: (s) => (out += s), stderr: () => undefined, readFile: () => "" });
      expect(out.replace(/\n+$/, "")).toBe(r.out);
      expect(code).toBe(1);
    });
  }
});
