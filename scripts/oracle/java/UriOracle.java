// Runs new java.net.URI(s) over a JSON list of URLs.
//
//   java --add-exports java.base/sun.net.util=ALL-UNNAMED scripts/oracle/java/UriOracle.java inputs.json out.json
//
// The JSON reading and writing here handle exactly what run.ts writes: an
// array of strings.

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import sun.net.util.IPAddressUtil;

public class UriOracle {
    public static void main(String[] args) throws Exception {
        String text = Files.readString(Path.of(args[0]), StandardCharsets.UTF_8);
        List<String> inputs = parseArray(text);
        StringBuilder out = new StringBuilder();
        out.append("{\"version\":").append(quote(System.getProperty("java.version"))).append(",\"results\":[");
        for (int i = 0; i < inputs.size(); i++) {
            if (i > 0) out.append(',');
            out.append(one(inputs.get(i)));
        }
        out.append("]}");
        Files.writeString(Path.of(args[1]), out, StandardCharsets.UTF_8);
    }

    static String one(String s) {
        URI u;
        try {
            u = new URI(s);
        } catch (URISyntaxException e) {
            return "{\"error\":" + quote(e.getMessage()) + "}";
        }
        return "{\"error\":null"
            + ",\"scheme\":" + quote(u.getScheme())
            + ",\"opaque\":" + u.isOpaque()
            + ",\"rawAuthority\":" + quote(u.getRawAuthority())
            + ",\"rawUserInfo\":" + quote(u.getRawUserInfo())
            + ",\"host\":" + quote(u.getHost())
            + ",\"port\":" + u.getPort()
            + ",\"rawPath\":" + quote(u.getRawPath())
            + ",\"rawQuery\":" + quote(u.getRawQuery())
            + ",\"rawFragment\":" + quote(u.getRawFragment())
            + ",\"v4\":" + v4(u.getHost())
            + "}";
    }

    // How InetAddress.getByName would read the host as an IPv4 literal,
    // without looking anything up: null when it is not one.
    static String v4(String host) {
        if (host == null || host.startsWith("[")) return "null";
        byte[] b;
        try {
            b = IPAddressUtil.validateNumericFormatV4(host);
        } catch (IllegalArgumentException e) {
            return "null";
        }
        if (b == null) return "null";
        return quote((b[0] & 255) + "." + (b[1] & 255) + "." + (b[2] & 255) + "." + (b[3] & 255));
    }

    static String quote(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static List<String> parseArray(String t) {
        List<String> out = new ArrayList<>();
        int i = t.indexOf('[') + 1;
        while (true) {
            while (Character.isWhitespace(t.charAt(i)) || t.charAt(i) == ',') i++;
            if (t.charAt(i) == ']') return out;
            if (t.charAt(i) != '"') throw new IllegalArgumentException("expected a string at " + i);
            StringBuilder b = new StringBuilder();
            i++;
            while (t.charAt(i) != '"') {
                char c = t.charAt(i++);
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                char e = t.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> {
                        b.append((char) Integer.parseInt(t.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> b.append(e);
                }
            }
            i++;
            out.add(b.toString());
        }
    }
}
