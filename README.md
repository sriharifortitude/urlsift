# urlsift

[![CI](https://github.com/sriharifortitude/urlsift/actions/workflows/ci.yml/badge.svg)](https://github.com/sriharifortitude/urlsift/actions/workflows/ci.yml)

Shows how five URL parsers read the same string, where a client built on each would connect, and
where they disagree. The parsers are the WHATWG URL Standard (browsers, Node's `URL`), RFC 3986
read strictly, Python's `urllib.parse.urlsplit`, Go's `net/url.Parse` and Java's `java.net.URI`.
Each is reimplemented in TypeScript from its source and checked against the real one on 100,000
generated URLs. TypeScript on Node, no runtime dependencies, MIT.

## What it is for

An SSRF filter or an open-redirect check usually works in two steps: parse the URL and compare the
host with a list, then hand the original string to an HTTP client. If the client parses it
differently from the check, the check approved a host the request never goes to. Orange Tsai's
Black Hat 2017 talk "A New Era of SSRF" catalogued these, and they keep turning up because every
language's URL parser has its own idea of where the authority ends, what a backslash means, and
what `0177.0.0.1` is.

urlsift is for looking at one of those strings before trusting it: a URL from a bug report, a
payload in a log, the cases a filter is supposed to stop. For each parser it prints the host, port,
userinfo and path, and the target a client using that parser would connect to, worked out
offline. Then it reports where the readings part ways.

<!-- demo:start -->
```
$ urlsift --allow 'api.example.com' 'https://api.example.com\@evil.example/v1'
https://api.example.com\@evil.example/v1
  whatwg   host api.example.com, port 443, path /@evil.example/v1; connects to api.example.com
  rfc3986  rejects it: not an RFC 3986 URI-reference (userinfo)
  python   host evil.example, port 443, user api.example.com\, path /v1; connects to evil.example
  go       rejects it: url.Parse returns an error (net/url: invalid userinfo)
  java     rejects it: new URI throws URISyntaxException (Illegal character in authority)
  US101 high   the parsers connect to different hosts: api.example.com (whatwg), evil.example (python)
  US102 high   the host passes the allow-list for whatwg, but evil.example (python) is not on it
  US106 low    rfc3986, go, java reject the URL; whatwg, python accept it
  US107 low    the parsers see different paths: "/@evil.example/v1" (whatwg), "/v1" (python)
  US108 info   python finds userinfo in the URL ("api.example.com\"); a reader who takes the text before "@" for the host is misled
  US110 info   the URL holds a backslash, which WHATWG reads as "/" in http(s), ws(s), ftp and file URLs and the others do not

6 finding(s): 2 high, 2 low, 2 info

$ urlsift 'http://0177.0.0.1:8080/admin'
http://0177.0.0.1:8080/admin
  whatwg   host 127.0.0.1, port 8080, path /admin; connects to 127.0.0.1
  rfc3986  host 0177.0.0.1, port 8080, path /admin; connects to 0177.0.0.1
  python   host 0177.0.0.1, port 8080, path /admin; connects to 127.0.0.1
  go       host 0177.0.0.1, port 8080, path /admin; connects to 0177.0.0.1
  java     host 0177.0.0.1, port 8080, path /admin; connects to 177.0.0.1
  US101 high   the parsers connect to different hosts: 127.0.0.1 (whatwg, python), 0177.0.0.1 (rfc3986, go), 177.0.0.1 (java)
  US103 high   whatwg, python connect to 127.0.0.1, loopback (127.0.0.0/8), from a host written as "0177.0.0.1", which a check that compares text would not recognise

2 finding(s): 2 high

$ urlsift 'http://[::ffff:169.254.169.254]/latest/meta-data/'
http://[::ffff:169.254.169.254]/latest/meta-data/
  whatwg   host [::ffff:a9fe:a9fe], port 80, path /latest/meta-data/; connects to ::ffff:a9fe:a9fe
  rfc3986  host [::ffff:169.254.169.254], port 80, path /latest/meta-data/; connects to ::ffff:a9fe:a9fe
  python   host ::ffff:169.254.169.254, port 80, path /latest/meta-data/; connects to ::ffff:a9fe:a9fe
  go       host ::ffff:169.254.169.254, port 80, path /latest/meta-data/; connects to ::ffff:a9fe:a9fe
  java     host [::ffff:169.254.169.254], port 80, path /latest/meta-data/; connects to ::ffff:a9fe:a9fe
  US103 high   whatwg, rfc3986, python, go, java connect to ::ffff:a9fe:a9fe, the cloud metadata service (AWS, GCP, Azure, OCI and others), as an IPv4-mapped IPv6 address, from a host written as "[::ffff:169.254.169.254]", which a check that compares text would not recognise

1 finding(s): 1 high
```
<!-- demo:end -->

In the first, a check that uses `new URL()` sees `api.example.com` and lets the URL through, while
Python's `urlsplit` reads everything before the `@` as userinfo, backslash included, and gives
`evil.example`. In the second, the same host is 127.0.0.1 in a browser and to glibc, a name to
look up for Go, and 177.0.0.1 to Java's `InetAddress`, which reads leading zeros as decimal. In the
third, every parser agrees, and none of them spells the metadata service's address the way a
blocklist of IPv4 strings would.

## Usage

Node 22.18 or later.

```
npm install -g github:sriharifortitude/urlsift#v0.1.0
```

or from a clone: `npm ci && npm run build`, then `node dist/bin.js`.

```
urlsift 'http://a.com\@b.com/'
urlsift --allow 'api.example.com,*.cdn.example.com' --file payloads.txt
urlsift --parsers whatwg,python --json 'http://0x7f.1/'
pbpaste | urlsift --file -
```

`--allow` takes the hosts an allow-list would accept, exactly or as `*.suffix`, and adds US102 when
some parser's host is on the list while another parser's connection target is not. `--fail-on`
(default `high`) sets the severity that makes the exit status 1; 2 is a usage error. `--json` writes
every reading and finding, with non-ASCII characters escaped. Input longer than 8,192 characters is
skipped with a message. In a shell, use single quotes: inside double quotes `\@` is just `@`.

As a library:

```ts
import { analyze } from "urlsift";

const { readings, findings } = analyze("http://0177.0.0.1/", { allow: ["internal.example"] });
for (const r of readings) console.log(r.parser, r.host, r.target);
```

Nothing is resolved or fetched. Whether some parser's client takes a host as a literal address is
decided here; a name stays a name, so `http://a.example/` is not reported even if `a.example`
resolves to 127.0.0.1 ([ADR 2](docs/adr/0002-offline-literal-addresses-only.md)).

## Findings

Severity is what an attacker gains if the finding is ignored. **high**: a check made with one
parser can approve a request that another parser sends somewhere else, or an internal address is
written in a form that a check comparing text would not recognise. **medium**: a request would go
to an internal address, or to a different port. **low**: the parsers differ in something other
than where the request goes, or some reject what others accept. **info**: a shape worth knowing
about.

| ID | Severity | Finding |
| --- | --- | --- |
| US101 | high | The parsers connect to different hosts |
| US102 | high | With `--allow`: a parser's host is on the allow-list, and another parser connects to a host that is not |
| US103 | high | A parser connects to an internal address that the URL does not spell in its usual form (`0x7f.1`, `2130706433`, `0177.0.0.1`, `%31%32%37.0.0.1`, an IPv4 address inside IPv6) |
| US104 | medium | A parser connects to an internal address written plainly (a zone identifier aside), or to `localhost` or a metadata service's name |
| US105 | medium | The parsers use different ports |
| US106 | low | Some parsers reject the URL and others accept it |
| US107 | low | The parsers see different paths |
| US108 | info | A parser finds userinfo |
| US109 | info | Tabs, line breaks, or leading or trailing control characters and spaces, which WHATWG and Python remove first |
| US110 | info | A backslash, which WHATWG reads as `/` in special URLs |
| US111 | info | A non-ASCII host |
| US112 | info | An IPv6 zone identifier |

Internal means 127/8, 0/8, the RFC 1918 ranges, 169.254/16, 100.64/10, multicast and 240/4, ::1,
::, fc00::/7, fe80::/10, any IPv4 address of these inside an IPv4-mapped, IPv4-compatible, NAT64 or
6to4 IPv6 address, and the metadata addresses 169.254.169.254, 169.254.170.2, 100.100.100.200 and
fd00:ec2::254.

How each client reads a literal address: WHATWG by its own host parser (decimal, octal or hex, one
to four parts); Python through glibc's `getaddrinfo`, which reads IPv4 the way `inet_aton` does,
with the same forms; Go only by `netip.ParseAddr` (four decimal parts, no leading zeros), anything
else going to DNS; Java by `InetAddress`, which takes one to four decimal parts and reads a leading
zero as decimal; RFC 3986 by its `IPv4address` and `IPv6address` rules.

## What the real parsers disagree about

Each of these is what Node 26.2, Python 3.12.10, Go 1.27.1 and JDK 21.0.12 return, run through the
harnesses in `scripts/oracle`.

For `http://evil.com\@trusted.com/`, `new URL()` gives host `evil.com`, because the URL Standard
treats `\` as `/` in http URLs, while `urlsplit` gives hostname `trusted.com`, with `evil.com\` as
the username. Go and Java reject it.

For `http://0177.0.0.1/`, WHATWG gives 127.0.0.1. Python, Go and Java report the host as
`0177.0.0.1` and then differ about what it is: Java's `IPAddressUtil.validateNumericFormatV4`
returns 177.0.0.1, Go's `netip.ParseAddr` rejects it, so Go's dialer would look it up as a name,
and glibc reads it as octal, 127.0.0.1.

For `http://a_b.com/`, `http://0x7f.1/`, `http://127.1/`, `http://faß.de/` or `http://a.com:1:2/`,
Java's `new URI()` throws nothing and `getHost()` returns null: the authority failed the
server-based grammar and was kept as a registry-based one. Code that compares `getHost()` with an
allow-list sees null, and `HttpRequest.newBuilder` throws "unsupported URI".

For `http://a.com:1:2/`, Python's hostname is `a.com` and only `.port` raises. Go 1.27 rejects it
for http and https (the `urlstrictcolons` default since Go 1.26), but for any other scheme takes
the last colon: `foo://a.com:1:2/` has hostname `a.com:1` and port `2`.

For `https://a.com℀.evil.com/`, with U+2100, which NFKC turns into `a/c`, Python raises
`ValueError`, Go accepts it with the character in the host, Java keeps it as a registry-based
authority, and the URL Standard maps it to `a/c` and fails on the `/`.

Across the corpus, 9,466 of the 100,000 inputs are accepted with a host by at least two of the real
parsers, and on 3,406 of those they name different hosts (by pair: WHATWG and Python 3,035, WHATWG
and Go 918, Python and Go 363, WHATWG and Java 225, Go and Java 32, Python and Java none). The
corpus is built to be awkward, so the rate says nothing about real traffic.

Node's own `URL` departs from the URL Standard in three ways that the comparison found. The model
follows the standard, which is what the web-platform-tests check:

- Node 26.2 (ada 3.4.4) rejects an ASCII host with an `xn--` label that is not valid Punycode,
  such as `http://a.b.c.xn--pokxncvks/`. The current standard lowercases ASCII hosts without
  running IDNA, and `urltestdata.json` and `toascii.json` expect these to parse. 164 inputs.
- It accepts a label that breaks the bidi rule of RFC 5893, which UTS 46 applies to every label of
  a domain name that contains right-to-left characters: `a` followed by U+05D0 (Hebrew alef), then
  `.com`, parses. A difference counts here only if Node's host, decoded back to Unicode, passes
  UTS 46 with CheckBidi off and fails with it on. 89 inputs.
- In `file:` URLs it treats a path segment that begins with a letter and a colon as a Windows drive
  letter when removing `..`: `new URL("file:///u:x/..").href` is `file:///u:x/`, where the standard
  gives `file:///`, a drive letter being exactly two characters. 7 inputs.

## Tested

```
npm test                                       # unit tests, WPT data, recorded oracle answers, fuzzing
sh scripts/fetch-unicode.sh                    # adds the UTS 46 conformance file to npm test
node scripts/oracle/run.ts corpus out 100000 1
python -I scripts/oracle/python_urlsplit.py out/inputs.json out/python.json
(cd scripts/oracle/go && go run . ../../../out/inputs.json ../../../out/go.json)
java --add-exports java.base/sun.net.util=ALL-UNNAMED scripts/oracle/java/UriOracle.java out/inputs.json out/java.json
node scripts/oracle/run.ts check python out    # and go, java, whatwg; then cross and findings
npm run mutate
```

**The WHATWG model against the web-platform-tests.** The URL test data is vendored from
web-platform-tests at commit `2821c8cd0feb707e0d4ef5c06ba8a660c6ba89ba`, and CI downloads it again
and compares. All 987 cases of `urltestdata.json` pass (305 of them expected failures), as do all
3 of `urltestdata-javascript-only.json` and all 87 of `toascii.json`. Of `IdnaTestV2.json`, 2,668
of the 2,675 non-empty cases pass. The other 7 are excluded by a rule in the test, which also
checks that they fail: they expect hosts containing U+3F8CD or U+3E8AC to parse, code points that
Unicode 17.0 leaves unassigned, that the UTS 46 17.0 conformance file marks as errors on the same
lines, and that Node rejects too. The JSON was generated from an older Unicode version.

**IDNA against the UTS 46 conformance file.** The IDNA code passes all 6,391 lines of
`IdnaTestV2.txt` for Unicode 17.0.0 with the URL Standard's options, the bidi and joiner rules
included, which the web-platform-tests leave out
([ADR 3](docs/adr/0003-idna-from-the-unicode-tables.md)).

**Each model against the real parser.** `scripts/oracle` generates 100,000 URLs from a fixed seed
(204 hand-picked edge cases, then a grammar of schemes, separators, userinfo, about 130 hosts,
ports and paths, with random insertions, deletions and duplications of awkward characters), runs each real parser over all of
them in one process, and compares every field the parser exposes. Locally, with Python 3.12.10,
Go 1.27.1, JDK 21.0.12 and Node 26.2.0:

| Real parser | Identical | of which rejected by both | Known differences | Unexplained |
| --- | --- | --- | --- | --- |
| Python `urlsplit`, with hostname, port, username, password | 100,000 | 3,118 | 0 | 0 |
| Go `url.Parse`, every field, with `Hostname()` and `Port()` | 100,000 | 50,911 | 0 | 0 |
| Java `new URI()`: raw components, host, port | 100,000 | 84,994 | 0 | 0 |
| Node's `URL`, every attribute | 99,740 | | 260 | 0 |

The Go harness also reports what `netip.ParseAddr` makes of each hostname (551 are addresses), and
the Java harness what `IPAddressUtil.validateNumericFormatV4` makes of each host (297 are); the
models agree with both. On Linux, which here means CI's Ubuntu 24.04 runner, the Python harness
also asks glibc's `getaddrinfo` with `AI_NUMERICHOST` about each of the 17,968 hostnames (4,352
are addresses), and the model agrees on all of them. Before that, the CI runs disagreed on about
2,500 (2,503 on one run and 2,492 on the next, with the same code). Of the 2,492, 2,320 were the
check's fault: it took the model's answer from where the client connects, which is nowhere when
the port is invalid, while the harness asks about the hostname regardless. The other 172 were the
model's: glibc takes an IPv6 zone only as a decimal index, so `[fe80::1%25eth0]` goes to the
resolver as a name; Python encodes the host with IDNA 2003 before glibc sees it, so `１２７.0.0.1`
in fullwidth digits connects to 127.0.0.1; and C reads the host only up to an embedded NUL. glibc
also takes an interface name as the zone of a link-local address when the machine has that
interface, so that answer can change from one runner to the next. urlsift's reading assumes the
interface exists, so such a host counts as the link-local address it names; the check compares
the strict reading instead and counts a runner that has the interface as a known difference. Two bugs in the models came out earlier:
the Java model did not let
non-ASCII characters through the server-authority scan, which Java's escaped-octet rule does, and
the WHATWG model still sent ASCII `xn--` hosts through IDNA, which the standard no longer does and
the WPT data caught first.

The real parsers' answers for 2,000 of these inputs are kept in
`testdata/oracle-snapshot.json`, and a unit test holds the Python, Go and Java models to them, so
that `npm test` and the mutation tests check the models without the other runtimes. They are
the hand-picked inputs, then inputs Java accepts, then Go, then Python, since a rejection exercises
little of a parser: Java accepts 1,902 of them, Go 1,727 and Python 1,924. A second test holds each
reading's fields (scheme, userinfo, host, port, path, query, fragment, and whether the client gets
an address or a name) to the same answers, and the WHATWG readings to Node's `URL` on Node 24
and later. Node 22's `URL` follows an older version of the standard (`^` in paths, `/..` in
non-special paths) and differs on 7 of these inputs, so CI skips that comparison there.

**Fuzzing.** `test/fuzz.test.ts` builds URLs from awkward pieces with a fixed seed and requires
that analysis never throws, that the text report is printable ASCII, and that the WHATWG model's
serialization parses back to itself. CI runs 50,000; a local run of 50,000 passed. A second test
feeds inputs at the 8,192-character limit made of runs of `%`, `@`, `[`, dots, `0x`, `xn--` digits
and non-ASCII letters; locally the slowest took about 100 ms.

**Mutation testing.** Stryker 10.1.1 over every file in `src/` except the generated IDNA table
and the two entry points (`bin.ts`, `index.ts`), run in six groups by `scripts/mutate-groups.sh` on 2026-12-12, before the Python address
changes described above: of 5,713 mutants, 5,045 were
killed and 93 timed out (89.9% detected), 518 survived and 57 ran no test. By file, detection
runs from 77.9% in `parsers/java.ts` (134 survivors) to 97.7% in `readings.ts`. The runs use
`SAMPLE=5`, which keeps the hand-picked recorded answers and one in five of the rest, and a fifth
of the Punycode comparison, so a mutant only the skipped inputs would catch counts as survived.
176 static mutants (values computed once when a module loads) were left out and not measured,
since Stryker reruns the whole suite for each one.

## Not tested, and not done

- curl and urllib3 are not modelled. curl's parser could be driven through libcurl's `curl_url()`
  API, but the libcurl on CI runners and the one on my machine are different releases, and a model
  that matches one would fail against the other. urllib3, which `requests` uses, has its own
  `parse_url`, so the Python reading here is not what `requests` connects to.
- Names are not resolved, by design. A host that resolves to an internal address is not found, and
  neither is DNS rebinding.
- The Python target assumes glibc on Linux. The harness checks it with `getaddrinfo` and
  `AI_NUMERICHOST` only when it runs on Linux, which is CI; the model matches all 100,000 answers
  from CI's Ubuntu 24.04 runner. Python's IDNA 2003 encoding is modelled only as far as it can
  turn a host into an address (nameprep approximated by NFKC and lower-casing). An interface name
  as the zone of a link-local address, which glibc accepts only if the machine has that
  interface, is read as if it does.
- Each model describes one version: Python 3.12.10, Go 1.27.1, JDK 21. Others differ: Python's
  `urlsplit` has changed in patch releases, and Go changed colon handling in 1.26.
- Relative references are parsed without a base URL. `java.net.URL` (as opposed to `URI`),
  Spring's `UriComponentsBuilder`, PHP's `parse_url` and others are not modelled.
- The RFC 3986 model has nothing to be compared with. It is the appendix A grammar, tested with
  the RFC's own examples and unit tests; zone identifiers (RFC 6874) are rejected.

## Licence

MIT. See [LICENSE](LICENSE).
