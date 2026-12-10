# 1. Reimplement each parser, and hold it to the real one

Status: accepted

## Context

urlsift answers one question about a URL: would code that checks it with one parser and fetches
it with another reach the same place? To answer it, it has to know what each parser does with the
string, byte for byte, including where the parser rejects it.

The direct way is to ask the parsers themselves: start Python, Go and a JVM, hand each the URL and
read back what they say. That is exact for the versions installed, and it is what the differential
tests do. As the tool's own mechanism it has three costs. Every user needs all of those runtimes,
at the versions the results are meant to describe. A Go or Java helper has to be compiled or
shipped. And the answer then depends on whatever happens to be installed, so the same command
gives different findings on two machines without saying why.

## Decision

Write each parser again in TypeScript, from its source: `urllib/parse.py` and `ipaddress.py` of
Python 3.12.10, `net/url/url.go` and `net/netip` of Go 1.27.1, the `Parser` class of
`java/net/URI.java` in JDK 21, the URL Standard as the web-platform-tests define it, and RFC
3986's grammar. Each model keeps the original's structure and its oddities, such as Java falling
back to a registry-based authority with a null host, Go working on bytes, or Python's NFKC check
on the netloc. The command needs Node and nothing else.

Treat each model as a claim to be tested. `scripts/oracle` generates a seeded corpus, runs the real
parser over all of it in one process per parser, and compares every field. CI does this on every
push with pinned versions of Python, Go and Java, and fails on any difference that is not listed
with its reason.

## Consequences

- A model describes one version. When Python, Go or Java change their parser, the model is wrong
  until someone updates it, and the differential job is what notices: it runs the current pinned
  version, so moving the pin is the moment to look.
- Where the WHATWG model and Node's own `URL` differ, the URL Standard and its tests decide. Three
  such differences came up; they are listed in `scripts/oracle/models.ts` and the README.
- The models cover parsing. What a client does next (which resolver, which IDNA codec) is modelled
  separately and only for literal addresses, as ADR 2 explains.
- curl and urllib3, both widely used, are not modelled. Their parsers are different again; adding
  one means a model and an oracle that CI can run at a pinned version.
