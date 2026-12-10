// Differential oracles: each parser model against the real parser.
//
//   node scripts/oracle/run.ts corpus OUT [COUNT] [SEED]   write OUT/inputs.json
//   node scripts/oracle/run.ts check PARSER OUT            compare OUT/PARSER.json with the model
//   node scripts/oracle/run.ts cross OUT                   where the real parsers disagree
//   node scripts/oracle/run.ts findings OUT                how often each finding fires
//   node scripts/oracle/run.ts snapshot OUT [COUNT]        keep real answers in testdata
//
// The real parsers are run over OUT/inputs.json by the harness next to this
// file (python_urlsplit.py, go/main.go, java/UriOracle.java), one process per
// parser. "check whatwg" needs no file: it compares with Node's own URL.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyze } from "../../src/findings.ts";
import { corpus, HAND_PICKED } from "./corpus.ts";
import { MODELS, type Oracle, type ParserName } from "./models.ts";

const [mode, a, b, c] = process.argv.slice(2);

function readJson<T>(file: string): T {
  return JSON.parse(readFileSync(file, "utf8")) as T;
}

function show(s: string): string {
  return JSON.stringify(s).replace(/[\u0080-￿]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function check(parser: ParserName, out: string): number {
  const inputs = readJson<string[]>(join(out, "inputs.json"));
  const model: Oracle = MODELS[parser];
  const real = model.real(inputs, out);
  let agree = 0;
  let known = 0;
  const diffs: string[] = [];
  const knownSeen = new Map<string, number>();
  inputs.forEach((input, i) => {
    const want = real.results[i] ?? null;
    const got = model.model(input);
    // getaddrinfo is only asked on Linux, where it is glibc's.
    if (want && got && !("numeric" in want)) delete got.numeric;
    const wantJson = JSON.stringify(want);
    const gotJson = JSON.stringify(got);
    if (wantJson === gotJson) {
      agree++;
      return;
    }
    const reason = model.known?.(input, want, got);
    if (reason) {
      known++;
      knownSeen.set(reason, (knownSeen.get(reason) ?? 0) + 1);
      return;
    }
    diffs.push(`${show(input)}\n    real  ${wantJson}\n    model ${gotJson}`);
  });
  console.log(`${parser} (${real.version}): ${inputs.length} inputs, ${agree} identical, ${known} known differences, ${diffs.length} unexplained`);
  for (const [reason, n] of knownSeen) console.log(`  known: ${n} x ${reason}`);
  for (const line of diffs.slice(0, 25)) console.log("  " + line);
  writeFileSync(join(out, `${parser}.check.txt`), diffs.join("\n") + "\n");
  return diffs.length === 0 ? 0 : 1;
}

function cross(out: string): number {
  const inputs = readJson<string[]>(join(out, "inputs.json"));
  const names = Object.keys(MODELS) as ParserName[];
  const hosts = names.map((n) => MODELS[n].real(inputs, out).results.map((r) => MODELS[n].host(r)));
  let accepted = 0;
  let disagree = 0;
  const pairs = new Map<string, number>();
  inputs.forEach((_, i) => {
    const seen = names.map((n, k) => [n, hosts[k]?.[i]] as const).filter((x): x is readonly [ParserName, string] => typeof x[1] === "string");
    if (seen.length < 2) return;
    accepted++;
    const distinct = new Set(seen.map(([, h]) => h));
    if (distinct.size > 1) disagree++;
    for (let x = 0; x < seen.length; x++) {
      for (let y = x + 1; y < seen.length; y++) {
        const [nx, hx] = seen[x] ?? ["", ""];
        const [ny, hy] = seen[y] ?? ["", ""];
        if (hx !== hy) pairs.set(`${nx}/${ny}`, (pairs.get(`${nx}/${ny}`) ?? 0) + 1);
      }
    }
  });
  console.log(`${inputs.length} inputs; ${accepted} accepted with a host by at least two real parsers; on ${disagree} of those they name different hosts`);
  for (const [pair, n] of [...pairs].sort((x, y) => y[1] - x[1])) console.log(`  ${pair}: ${n}`);
  return 0;
}

// How often each finding fires over the corpus, from the models (which the
// checks above hold to the real parsers).
function findingCounts(out: string): number {
  const inputs = readJson<string[]>(join(out, "inputs.json"));
  const counts = new Map<string, number>();
  for (const input of inputs) {
    for (const id of new Set(analyze(input).findings.map((f) => f.id))) counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  console.log(`${inputs.length} inputs; inputs with each finding:`);
  for (const [id, n] of [...counts].sort()) console.log(`  ${id}: ${n}`);
  return 0;
}

// Keeps the real parsers' answers for part of the corpus in testdata, so that
// the unit tests (and the mutation tests built on them) hold the models to
// the real parsers without the runtimes. Inputs that at least one real parser
// accepts come first, since they say more.
function snapshot(out: string, count: number): number {
  const inputs = readJson<string[]>(join(out, "inputs.json"));
  const parsers = ["python", "go", "java"] as const;
  const real = Object.fromEntries(parsers.map((p) => [p, MODELS[p].real(inputs, out)]));
  // The hand-picked inputs, then those Java accepts, then Go, then Python:
  // Java and Go reject most generated URLs, and a rejection exercises little.
  const accepts = (p: (typeof parsers)[number], i: number): boolean => !real[p]?.results[i]?.error;
  const rank = (i: number): number => (i < HAND_PICKED.length ? 0 : accepts("java", i) ? 1 : accepts("go", i) ? 2 : accepts("python", i) ? 3 : 4);
  const order = [...inputs.keys()].sort((x, y) => rank(x) - rank(y) || x - y).slice(0, count).sort((x, y) => x - y);
  const snap = {
    note: "Real parser output for part of the scripts/oracle corpus; written by run.ts snapshot. Do not edit.",
    versions: Object.fromEntries(parsers.map((p) => [p, real[p]?.version])),
    inputs: order.map((i) => inputs[i]),
    results: Object.fromEntries(parsers.map((p) => [p, order.map((i) => real[p]?.results[i] ?? null)])),
  };
  writeFileSync(join("testdata", "oracle-snapshot.json"), JSON.stringify(snap) + "\n");
  console.log(`testdata/oracle-snapshot.json: ${order.length} inputs`);
  return 0;
}

function main(): number {
  if (mode === "corpus" && a) {
    mkdirSync(a, { recursive: true });
    const inputs = corpus(Number(b ?? 20000), Number(c ?? 1));
    writeFileSync(join(a, "inputs.json"), JSON.stringify(inputs));
    console.log(`${inputs.length} inputs written to ${join(a, "inputs.json")}`);
    return 0;
  }
  if (mode === "check" && a && b && a in MODELS) return check(a as ParserName, b);
  if (mode === "cross" && a) return cross(a);
  if (mode === "findings" && a) return findingCounts(a);
  if (mode === "snapshot" && a) return snapshot(a, Number(b ?? 2000));
  console.error("usage: run.ts corpus OUT [COUNT] [SEED] | check PARSER OUT | cross OUT | findings OUT | snapshot OUT [COUNT]");
  return 2;
}

process.exitCode = main();
