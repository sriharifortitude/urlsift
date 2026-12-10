# 3. IDNA from the Unicode tables, not from node:url

Status: accepted

## Context

The URL Standard's host parser runs every non-ASCII domain through UTS 46 (IDNA compatibility
processing) with particular options. Node exposes its own implementation as
`url.domainToASCII`, and using it would have taken a line.

That would put Node's IDNA inside the model that is supposed to be compared with Node. It also
turned out to differ from UTS 46: Node 26.2 (ada 3.4.4) accepts `a` followed by U+05D0 HEBREW LETTER
ALEF, then `.com`: a left-to-right label holding a right-to-left letter, which the bidi rule of RFC 5893, required
by UTS 46's CheckBidi, rejects. And its answer would change with whichever Node runs urlsift.

## Decision

Implement UTS 46 processing (mapping, NFC, Punycode, the validity criteria, CheckJoiners and
CheckBidi) in `src/idna`, with the data generated from the Unicode 17.0.0 files by
`scripts/gen-idna.ts`: the IDNA mapping table, bidi classes, joining types and the virama class.
The generated table is 72 KB. NFC is the one thing taken from the runtime
(`String.prototype.normalize`).

Test it against the UTS 46 conformance file for Unicode 17.0.0 (all 6,391 lines, with the URL
Standard's options), and through the host parser against the web-platform-tests IDNA data. CI
downloads the Unicode files, checks their hashes, regenerates the table and fails if it differs.

## Consequences

- The model follows UTS 46 where Node does not, and the differential test lists those cases rather
  than hiding them: a difference counts as the bidi rule only if Node's host passes UTS 46 with
  CheckBidi off and fails with it on.
- NFC comes from the runtime's ICU. On a Node whose Unicode data is older than 17.0, a recently
  added character could normalize differently; the conformance test would show it.
- Moving to a new Unicode version means fetching the new files, changing the hashes and
  regenerating.
