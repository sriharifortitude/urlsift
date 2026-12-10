# 2. Offline: decide literal addresses, report names as names

Status: accepted

## Context

The finding that matters most for SSRF is where a request goes. For `http://0x7f.1/` that is
127.0.0.1 for some clients and a DNS lookup of `0x7f.1` for others. For `http://a.example/` it
depends on what `a.example` resolves to, at the moment of the request, from the network the
request is made on.

Resolving names would make the tool answer more questions, and worse ones. It would make network
requests for whatever the user pastes in, which is a poor property for a tool meant for checking
hostile input. The answer would belong to the machine running urlsift, not to the server that will
make the request. And DNS rebinding means a name that resolves somewhere harmless now can resolve to
169.254.169.254 a second later, so an answer that looks definitive would mislead.

What can be decided offline is whether a client treats the host as a literal address, and which
one. That differs more than one would expect: glibc's `getaddrinfo` reads `0177.0.0.1` as octal,
127.0.0.1; Java's `InetAddress` reads it as decimal, 177.0.0.1; Go's dialer does not read it as an
address at all and asks DNS.

## Decision

No lookups. For each parser, model how the client that usually sits behind it reads a literal:
inet_aton rules for Python on glibc, `netip.ParseAddr` for Go, `IPAddressUtil` for Java, the
host parser itself for WHATWG, the grammar's IPv4address and IPv6address for RFC 3986. A host
that is not a literal in a reading is reported as a name. Names that are internal by convention
(`localhost` and its subdomains, the cloud metadata names) are flagged as such.

The Go and Java harnesses also report what `netip.ParseAddr` and
`IPAddressUtil.validateNumericFormatV4` make of each host, and the Python harness asks
`getaddrinfo` with `AI_NUMERICHOST` (which does not touch the network) on Linux, so these
readings are tested against the real code like the parsers are.

## Consequences

- A name that resolves to an internal address is not found. The README and `--help` say so; the
  findings are about what the URL string does, and a deployment still needs its egress checked at
  connection time.
- Python's socket module encodes a non-ASCII name with the IDNA 2003 codec before resolving it,
  which is not modelled: such a name is reported as written, with a finding (US111) that says so.
- On Windows, Python's `getaddrinfo` is not glibc's. The model describes Linux.
