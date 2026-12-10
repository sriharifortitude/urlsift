#!/bin/sh
# Fails if the demo block in README.md is not exactly what scripts/demo.sh
# prints now.
set -eu
cd "$(dirname "$0")/.."
want=$(mktemp)
have=$(mktemp)
trap 'rm -f "$want" "$have"' EXIT
sh scripts/demo.sh --print > "$want"
awk '/<!-- demo:end -->/ { exit } p { print } /<!-- demo:start -->/ { p = 1 }' README.md > "$have"
if ! cmp -s "$want" "$have"; then
  echo "README.md's demo block is not what the CLI prints; run sh scripts/demo.sh" >&2
  diff "$have" "$want" >&2 || true
  exit 1
fi
echo "README.md's demo block matches the CLI"
