#!/bin/sh
# Downloads the web-platform-tests URL test data at the pinned commit, checks
# the hashes, and compares with the copies in testdata/wpt. With --update the
# copies are replaced instead (after SHA and the hashes have been changed).
set -eu
SHA=2821c8cd0feb707e0d4ef5c06ba8a660c6ba89ba
update=0
[ "${1:-}" = "--update" ] && update=1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {
  curl -sSfL -o "$tmp/$1" "https://raw.githubusercontent.com/web-platform-tests/wpt/$SHA/url/resources/$1"
  echo "$2  $tmp/$1" | sha256sum -c - >/dev/null
  if [ "$update" = 1 ]; then cp "$tmp/$1" "testdata/wpt/$1"; else cmp "$tmp/$1" "testdata/wpt/$1"; fi
  echo "$1 is wpt@$SHA"
}
fetch urltestdata.json 3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3
fetch urltestdata-javascript-only.json a8190440b57604ea04d7fe4528617eb51ecdc7e993f9a89aaa222aad43f1fdb2
fetch IdnaTestV2.json 84de621e5239676e59e5a3e68ef3e2b1acde9da5480a633d2ef446ef03238b76
fetch toascii.json 644eba9d5b593df8095cfa307222f3014542ff9cc02d555f8e5660059d80470f
