// The generated corpus of awkward URLs that the differential oracles run.
// The same seed and count always give the same list.

const SCHEMES = ["http", "https", "HTTP", "Https", "ftp", "file", "ws", "wss", "gopher", "foo", "x-y.z+1", "javascript", "1http", "ht tp", "ht\ttp", "", "hTTp"];
const SEPARATORS = ["://", "://", "://", ":/", ":", ":\\\\", ":/\\", ":\\/", "://\\", ":///", ":////", "//", "\\\\", "/\\", ":\t//", ": //", ""];
const USERINFO = [
  "", "", "", "", "user@", "user:pass@", "a.com@", "a.com:80@", "@", "a@b@", "a%40b@", "a.com\\@", "u:p:q@", ":@",
  "user%3Apass@", "\u00fc@", "a.com%2F@", "a.com#@", "a.com?@", "a.com/@", "user:@", "a b@", "a.com:@", "%00@", "[::1]@",
];
const HOSTS = [
  "a.com", "a.com", "a.com", "A.COM", "a.com.", "a.com..", ".a.com", "sub.a.com", "a.com.evil.com", "evil.com", "127.0.0.1", "0x7f.1",
  "0177.0.0.1", "0177.1", "2130706433", "127.1", "127.0.1", "0x7f000001", "0x7F.0.0.0x1", "017700000001", "0", "0.0.0.0", "00.0.0.0",
  "169.254.169.254", "0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "169.254.43518", "10.0.0.1", "192.168.0.1", "172.16.0.1",
  "100.100.100.200", "127.0.0.1.", "127.000.000.001", "127.0.0.01", "1.2.3.4.5", "256.0.0.1", "4294967296", "0x100000000", "08.0.0.1", "09",
  "[::1]", "[::]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[fd00:ec2::254]", "[fe80::1%25eth0]",
  "[fe80::1%eth0]", "[fe80::1%25]", "[::ffff:169.254.169.254]", "[64:ff9b::7f00:1]", "[2002:7f00:1::]", "[v1.x]", "[127.0.0.1]",
  "[::1", "::1]", "[::1]x", "[[::1]]", "[::1%2541]", "[0::0:1]", "[::0001]", "[::00001]", "[1:2:3:4:5:6:7:8:9]", "[::1.2.3]",
  "[::01.2.3.4]", "[::1.2.3.04]", "localhost", "LOCALHOST", "localhost.", "a.localhost", "metadata.google.internal", "a.com%2F",
  "a%2ecom", "%31%32%37.0.0.1", "%2e", "a%00b", "a%25b", "a%zz", "a%", "\uff11\uff12\uff17.0.0.1", "\uff41.com", "a\u3002com",
  "a\uff0ecom", "a\uff61com", "xn--fa-hia.de", "fa\u00df.de", "FA\u00dF.de", "a_b.com", "a-.com", "-a.com", "", " a.com", "a b.com",
  "a.com&@b.com", "a.com;b.com", "a.com,b.com", "a\u200bcom", "\u0130.com", "\u2100.com", "a\u2044b.com", "\u0430.com", "xn--",
  "xn--a", "a..b", "a.com=", "a{b}.com", "a|b.com", "a^b.com", "a`b.com", "a\"b.com", "a<b>.com", "a'b.com", "a*b.com", "a!b.com",
  "a~b.com", "a$b.com", "a+b.com", "a(b).com", "1.2.3", "1.2", "0x", "0x.0x.0x.0x", "0xg.1", "1e1.1",
  "a\u05d0.com", "\u05d0a.com", "\u05d0\u05d1.com", "\u0627\u0661.com", "a\u200cb.com", "\u094d\u200d.com",
];
const PORTS = ["", "", "", ":80", ":443", ":8080", ":080", ":0080", ":", ":65535", ":65536", ":99999999999", ":+80", ":8 0", ":1:2", ":0x50", ":\uff18\uff10", ":-1", ":0", ":80a", "::80"];
const PATHS = [
  "", "", "/", "/", "/p", "/a/../b", "/a/./b", "/%2e%2e/x", "/%2E/x", "\\p", "/a\\b", "/?", "?q", "#f", "/p?q#f", "/@b.com", ";x",
  "/x;y", "//b.com", "/\\b.com", "\\\\b.com", "/..", "/../../etc/passwd", "/%00", "/a b", "/\u00e9", "/a?b?c", "/a#b#c", "?#", "#?",
  "/a%2fb", "/C:/x", "/c|/x", "/p ", "/{}", "/^`|",
];
const NOISE = [
  "\t", "\n", "\r", " ", "\\", "@", "%", "#", "?", "[", "]", ":", "/", ".", "\x00", "\x01", "\x7f", "\u3002", "\uff0e", "\u2100",
  "\u00df", "\u200b", "\u00ad", "\u0130", "%00", "%2e", "%40", "%5c", "%2f", "%25", ";", "&", "=", "*", "\u00a0", "\u2028", "\ufeff",
  "\u202e", "\ud83d\ude00", "0x", "0", "1",
];

function rng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s / 0x100000000;
  };
}

export const HAND_PICKED = [
  "http://a.com@b.com/",
  "http://a.com\\@b.com/",
  "http://a.com:80@b.com/",
  "http://a.com#@b.com/",
  "http://a.com?@b.com/",
  "http://a@b@c/",
  "http://0x7f.1/",
  "http://0177.0.0.1/",
  "http://2130706433/",
  "http://127.1/",
  "http://0/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://[fd00:ec2::254]/",
  "http://[fe80::1%25eth0]/",
  "http://169.254.169.254/latest/meta-data/",
  "http://0xa9fea9fe/",
  "http://%31%32%37.0.0.1/",
  "http://\uff11\uff12\uff17.0.0.1/",
  "http://a\u3002com/",
  "http://fa\u00df.de/",
  "http://a.com./",
  "http://a.com:080/",
  "http:\\\\a.com\\",
  "http:/\\a.com/",
  "//a.com/",
  "\\\\a.com/",
  "/\\a.com/",
  "http://a\tb.com/",
  "http://a\nb.com/",
  " http://a.com/",
  "http://a.com /",
  "http://a.com:1:2/",
  "http://[::1]:80/",
  "http://a_b.com/",
  "https://a.com\u2100.evil.com/",
  // Edges of the parsers' character classes, authorities and IP literals.
  "http://a/\u0080", "http://a/\u009f", "http://a/\u00a0", "http://a/\u00e9", "http://a/\u0000", "http://a/\u007f",
  "http://\u00e9.com/", "http://a\u0000b/", "http://u\u0085@a/", "http://a/?\u0085#\u0085", "s:\u0085", "s:/\u00e9",
  "HTTP://A.COM/", "h-t.t+p://a/", "1http://a/", "-http://a/", "s:", "s:#f", "s:?q", "//", "///a", "s://", "s:///a",
  "http://@/", "http://a@/", "http://u:@a/", "http://:p@a/", "http://:@a/", "http://a:/", "http://:80/",
  "http://a.com:99999999999/", "http://a.com:65536/", "http://a.com:+80/", "http://a.com:8a/",
  "http://1.2.3.4.5/", "http://1.2.3/", "http://256.1.1.1/", "http://1.2.3.4:/", "http://01.2.3.4/", "http://1.2.3.04/",
  "http://a-.com/", "http://-a.com/", "http://a.com-/", "http://1a.com/", "http://a.1com/", "http://a.c-1/", "http://a..b/",
  "http://[::1.2.3.4]/", "http://[::ffff:1.2.3.4%25x]/", "http://[1:2:3:4:5:6:7:8:9]/", "http://[::12345]/", "http://[fe80::1%]/",
  "http://[fe80::1%25]/", "http://[1::2::3]/", "http://[::1]:/", "http://[::1]x/", "http://[::1/", "http://::1]/", "http://a]/",
  "http://[a]/", "http://[]/", "http://[:]/", "http://[1:2:3:4:5:6:7::]/", "http://[1:2:3:4:5:6:7:8::]/", "http://[1:2:3:4:5:6:1.2.3.4]/",
  "http://[1:2:3:4:5:6:7:1.2.3.4]/", "http://[::1.2.3]/", "http://[::1.2.3.256]/", "http://[v1.x]/", "foo://[v1.x]/", "foo://[v.x]/",
  "http://a/%zz", "http://a/%", "http://a/%a", "http://a/%41", "http://a/b c", "http://a/b|c", "http://a/b{c}", "http://a/b^c",
  "http://a/b\"c", "http://a/b<c>", "http://a/b`c", "http://a/?a b", "http://a/#a b", "http://a/##", "http://a/??",
  "http://u%40v@a/", "http://u%zz@a/", "http://u v@a/", "http://u;v@a/", "http://u[@a/", "http://a;b/", "http://a!$&'()*+,;=b/",
  "http://a%2eb/", "http://a%00b/", "http://a%25b/", "mailto:a@b", "a:b#c", "a:/b", "a:b:c", "./a:b", "a/b:c",
  "http://a\uff1fb/", "http://u\uff20a/", "http://a\uff0fb/", "http://a\uff1a80/", "http://\u00aa/", "http://\u2100/",
  "http://[::1%]/", "http://[::1%%]/", "http://[::1%25%25]/", "http://[v1.]/", "http://[vg.x]/", "http://[V1.x]/",
  "http://x[::1]/", "http://[::1]]/", "http://[[::1]/", "http://[::1]:x/", "http://[::1]:99999/", "http://[1.2.3.4]/",
  "http://[::1.2.3.04]/", "http://[::01.2.3.4]/", "http://[1:2:3:4:5:6:7:8]/", "http://[1:2:3:4:5:6:7:12345]/",
  "http://[0:0:0:0:0:0:0:0:0]/", "http://[:1:2:3:4:5:6:7]/", "http://[1:2:3:4:5:6:7:]/", "http://[::1:2:3:4:5:6:7]/",
  "http://[1::2:3:4:5:6:7]/", "http://[1::]/", "http://[::]/",
  "*", "a/*", "/%2a", "#%41", "http://a%41b/", "http://a%c3%a9/", "http://a/%2F", "http://a/x?%zz", "http://a/#%zz", "http://a/#a%23b",
  "http://[fe80::1%25en%30]/", "http://[fe80::1%25%41]/", "http://[fe80::1%25%2F]/", "http://[fe80::1%25%20]/", "http://[fe80::1%25%3]/",
  "http://[v12.x]/", "http://[v1.x\u00e9]/", "http://[xv1.x]/", "http://[::1:2:3:4:5:6:7:8]/", "http://[1::2:3:4:5:6:7:8]/",
  "http://[1:2:3:4:5:6:7::8]/", "http://[:::]/", "http://[::1::]/", "http://[1:::2]/", "http://[12345::1]/", "http://[::ffff:1.2.3.4.5]/",
  "http://[::ffff:256.1.1.1]/", "http://[::ffff:1.2.3]/", "http://[::%25x]/", "http://[1:2:3:4:5:6:7:8%25x]/", "http://[0::0:0]/",
  "http://[::ffff:01.2.3.4]/", "http://[::g]/", "http://[1:2:3:4:5:6:1.2.3.4:1]/", "http://[]x/", "http://a[b]/", "http://[a]b/",
];

export function corpus(count: number, seed: number): string[] {
  const r = rng(seed);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;
  const out = new Set<string>(HAND_PICKED);
  while (out.size < count) {
    let s = pick(SCHEMES) + pick(SEPARATORS) + pick(USERINFO) + pick(HOSTS) + pick(PORTS) + pick(PATHS);
    const mutations = r() < 0.5 ? 0 : 1 + Math.floor(r() * 3);
    for (let m = 0; m < mutations; m++) {
      const at = Math.floor(r() * (s.length + 1));
      const op = r();
      if (op < 0.6) s = s.slice(0, at) + pick(NOISE) + s.slice(at);
      else if (op < 0.8) s = s.slice(0, at) + s.slice(at + 1);
      else s = s.slice(0, at) + s.slice(at, at + 4) + s.slice(at);
    }
    out.add(s.toWellFormed());
  }
  return [...out];
}
