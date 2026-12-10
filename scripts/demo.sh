#!/bin/sh
# Regenerates the block between <!-- demo:start --> and <!-- demo:end --> in
# README.md from what the built CLI prints. Run npm run build first.
#
#   sh scripts/demo.sh           rewrite README.md
#   sh scripts/demo.sh --print   print the block only
set -eu
cd "$(dirname "$0")/.."
# Git Bash on Windows would otherwise rewrite the backslashes in the arguments.
export MSYS2_ARG_CONV_EXCL="*"

run() {
  printf '$ urlsift'
  for a in "$@"; do
    case "$a" in
      -*) printf ' %s' "$a" ;;
      *) printf " '%s'" "$a" ;;
    esac
  done
  printf '\n'
  node dist/bin.js "$@" || true
}

block() {
  echo '```'
  run --allow api.example.com 'https://api.example.com\@evil.example/v1'
  echo
  run 'http://0177.0.0.1:8080/admin'
  echo
  run 'http://[::ffff:169.254.169.254]/latest/meta-data/'
  echo '```'
}

if [ "${1:-}" = "--print" ]; then
  block
  exit 0
fi

tmp=$(mktemp)
block > "$tmp"
awk -v blockfile="$tmp" '
  /<!-- demo:start -->/ { print; while ((getline line < blockfile) > 0) print line; skip = 1; next }
  /<!-- demo:end -->/ { skip = 0 }
  !skip { print }
' README.md > README.md.new
mv README.md.new README.md
rm -f "$tmp"
