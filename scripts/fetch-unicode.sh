#!/bin/sh
# Downloads the Unicode 17.0.0 files that src/idna/tables.ts is generated
# from, and the UTS 46 conformance tests, into testdata/unicode.
set -eu
dest=testdata/unicode
mkdir -p "$dest"
fetch() {
  curl -sSfL -o "$dest/$(basename "$1")" "https://www.unicode.org/Public/17.0.0/$1"
  echo "$2  $dest/$(basename "$1")" | sha256sum -c -
}
fetch idna/IdnaMappingTable.txt 87f05505dc026fdb2bff16132bdc68a8014675836882a9a2b1844540ad3be382
fetch idna/IdnaTestV2.txt beb5d0be20e896189b03209a82fdc34f06351502bbd4b8e2523583fc2954d9cf
fetch ucd/extracted/DerivedBidiClass.txt 4867b4b7f0731ed1bfcd34cc6251211ff1542541fce0734b6fbda139ee80b3a4
fetch ucd/extracted/DerivedJoiningType.txt f39ebe974825d6736aee15582250307aa532b2cfab3caf3f86bd23fddc9c5c4d
fetch ucd/extracted/DerivedCombiningClass.txt 191463abfbd202703c6fd6776a92a23ac44ec65e0476a7f95aa91ca492cef29b
