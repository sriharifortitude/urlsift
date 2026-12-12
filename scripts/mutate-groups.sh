#!/bin/bash
# Mutation testing in six groups of files, one Stryker run each, so that a
# crashed test-runner process costs one group and not the whole run. Static
# mutants are left out (see README), and SAMPLE=5 thins the tests over the
# recorded parser answers. Writes reports/mutation/g1.json to g6.json, then
# prints the totals.
#
#   bash scripts/mutate-groups.sh
set -u
cd "$(dirname "$0")/.."
mkdir -p reports/mutation out
groups=(
  "src/findings.ts,src/readings.ts,src/report.ts,src/cli.ts,src/text.ts"
  "src/address.ts,src/parsers/rfc3986.ts,src/parsers/python.ts"
  "src/parsers/go.ts"
  "src/parsers/java.ts"
  "src/whatwg/host.ts,src/whatwg/url.ts"
  "src/idna/punycode.ts,src/idna/uts46.ts"
)
for i in "${!groups[@]}"; do
  g=$((i + 1))
  [ -f "reports/mutation/g$g.json" ] && { echo "g$g already done"; continue; }
  node -e '
    const fs = require("fs");
    const [files, g] = process.argv.slice(1);
    const c = JSON.parse(fs.readFileSync("stryker.config.json", "utf8"));
    Object.assign(c, {
      mutate: files.split(","), jsonReporter: { fileName: `reports/mutation/g${g}.json` },
      incremental: false, ignoreStatic: true, concurrency: 6, tempDirName: `.stryker-tmp-g${g}`,
    });
    delete c.incrementalFile;
    fs.writeFileSync(`out/stryker-g${g}.json`, JSON.stringify(c, null, 2));
  ' "${groups[$i]}" "$g"
  for attempt in 1 2; do
    echo "g$g attempt $attempt"
    SAMPLE=5 FUZZ_ITERATIONS=300 npx stryker run "out/stryker-g$g.json" > "out/stryker-g$g.log" 2>&1
    rm -rf ".stryker-tmp-g$g"
    [ -f "reports/mutation/g$g.json" ] && break
  done
done
node -e '
  const fs = require("fs");
  const t = {};
  for (const f of fs.readdirSync("reports/mutation").filter((f) => /^g\d+\.json$/.test(f))) {
    for (const file of Object.values(JSON.parse(fs.readFileSync(`reports/mutation/${f}`, "utf8")).files)) {
      for (const m of file.mutants) t[m.status] = (t[m.status] ?? 0) + 1;
    }
  }
  const detected = (t.Killed ?? 0) + (t.Timeout ?? 0);
  const valid = detected + (t.Survived ?? 0) + (t.NoCoverage ?? 0);
  console.log(JSON.stringify(t), `score ${((100 * detected) / valid).toFixed(2)}%`);
'
