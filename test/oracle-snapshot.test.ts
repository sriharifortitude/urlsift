import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { HAND_PICKED } from "../scripts/oracle/corpus.ts";
import { MODELS } from "../scripts/oracle/models.ts";

// SAMPLE=N keeps the hand-picked inputs and every Nth other one: the mutation
// runs use it, since each mutant runs these tests again. CI runs them whole.
const SAMPLE = Number(process.env.SAMPLE ?? 1);
const sampled = (i: number): boolean => i < HAND_PICKED.length || i % SAMPLE === 0;

// What the real parsers answered for 2,000 corpus inputs, recorded by
// scripts/oracle/run.ts snapshot. CI asks the real parsers about all 100,000.
const snap = JSON.parse(readFileSync(join(import.meta.dirname, "..", "testdata", "oracle-snapshot.json"), "utf8")) as {
  versions: Record<string, string>;
  inputs: string[];
  results: Record<"python" | "go" | "java", (Record<string, unknown> | null)[]>;
};

describe("models against recorded real parser output", () => {
  for (const parser of ["python", "go", "java"] as const) {
    it(`${parser} (${snap.versions[parser]}): every recorded input`, () => {
      const failures: string[] = [];
      snap.inputs.forEach((input, i) => {
        if (!sampled(i)) return;
        const want = snap.results[parser][i] ?? null;
        const got = MODELS[parser].model(input);
        if (want && got && !("numeric" in want)) delete got.numeric;
        if (JSON.stringify(want) !== JSON.stringify(got)) failures.push(`${JSON.stringify(input)}: ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
      });
      expect(snap.inputs.length).toBe(2000);
      expect(failures.slice(0, 10)).toEqual([]);
    });
  }
});
