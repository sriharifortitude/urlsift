// Runs net/url.Parse over a JSON list of URLs.
//
//	go run . inputs.json out.json
//
// Strings are written as hex of their bytes, since Go strings need not be
// valid UTF-8 once escapes are decoded.
package main

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"runtime"
)

type result struct {
	Error       *string `json:"error"`
	Scheme      string  `json:"scheme,omitempty"`
	Opaque      string  `json:"opaque,omitempty"`
	User        bool    `json:"user,omitempty"`
	Username    string  `json:"username,omitempty"`
	Password    string  `json:"password,omitempty"`
	PasswordSet bool    `json:"passwordSet,omitempty"`
	Host        string  `json:"host,omitempty"`
	Path        string  `json:"path,omitempty"`
	RawPath     string  `json:"rawPath,omitempty"`
	OmitHost    bool    `json:"omitHost,omitempty"`
	ForceQuery  bool    `json:"forceQuery,omitempty"`
	RawQuery    string  `json:"rawQuery,omitempty"`
	Fragment    string  `json:"fragment,omitempty"`
	RawFragment string  `json:"rawFragment,omitempty"`
	Hostname    string  `json:"hostname,omitempty"`
	Port        string  `json:"port,omitempty"`
	Addr        string  `json:"addr,omitempty"`
}

func h(s string) string { return hex.EncodeToString([]byte(s)) }

func one(s string) result {
	u, err := url.Parse(s)
	if err != nil {
		msg := err.Error()
		return result{Error: &msg}
	}
	r := result{
		Scheme: h(u.Scheme), Opaque: h(u.Opaque), Host: h(u.Host), Path: h(u.Path), RawPath: h(u.RawPath),
		OmitHost: u.OmitHost, ForceQuery: u.ForceQuery, RawQuery: h(u.RawQuery), Fragment: h(u.Fragment),
		RawFragment: h(u.RawFragment), Hostname: h(u.Hostname()), Port: h(u.Port()),
	}
	// What the dialer would take as a literal address.
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		r.Addr = a.String()
	}
	if u.User != nil {
		r.User = true
		r.Username = h(u.User.Username())
		p, set := u.User.Password()
		r.Password, r.PasswordSet = h(p), set
	}
	return r
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var inputs []string
	if err := json.Unmarshal(data, &inputs); err != nil {
		panic(err)
	}
	results := make([]result, len(inputs))
	for i, s := range inputs {
		results[i] = one(s)
	}
	out, err := json.Marshal(map[string]any{"version": runtime.Version(), "results": results})
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[2], out, 0o644); err != nil {
		panic(err)
	}
}
