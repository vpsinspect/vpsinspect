package facts

import (
	"net/netip"
	"os"
	"testing"
)

func TestParseNFTJSONRealFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/nft_ruleset.json")
	if err != nil {
		t.Fatal(err)
	}
	f, active := parseNFTJSON(data)
	if !active {
		t.Fatal("fixture should be detected as active nftables")
	}
	if !f.Complete || f.Backend != "nftables" || f.DefaultInputV4 != "drop" || f.DefaultInputV6 != "drop" {
		t.Fatalf("unexpected facts: %+v", f)
	}
	cf4 := netip.MustParseAddr("104.16.0.1")
	cfInSet2 := netip.MustParseAddr("173.245.48.10")
	arbitrary := netip.MustParseAddr("198.51.100.10")
	cf6 := netip.MustParseAddr("2606:4700:4700::1111")
	arb6 := netip.MustParseAddr("2001:db8::10")

	cases := []struct {
		port   int
		proto  string
		family string
		src    netip.Addr
		want   Decision
	}{
		{443, "tcp", "ipv4", cf4, DecisionAllow},
		{80, "tcp", "ipv4", cfInSet2, DecisionAllow},
		{443, "tcp", "ipv4", arbitrary, DecisionDeny},
		{80, "tcp", "ipv4", netip.MustParseAddr("104.24.0.1"), DecisionDeny},
		{443, "tcp", "ipv6", cf6, DecisionDeny},
		{443, "tcp", "ipv6", arb6, DecisionDeny},
		{22, "tcp", "ipv4", arbitrary, DecisionAllow},
		{22, "tcp", "ipv6", arb6, DecisionAllow},
		{8050, "tcp", "ipv4", arbitrary, DecisionDeny},
		{443, "udp", "ipv4", cf4, DecisionDeny},
	}
	for _, tc := range cases {
		if got := f.AllowsInbound(tc.port, tc.proto, tc.family, tc.src); got != tc.want {
			t.Errorf("%d/%s %s %s: got %v want %v", tc.port, tc.proto, tc.family, tc.src, got, tc.want)
		}
	}
}

func TestParseNFTJSONIPv6RuleAndSet(t *testing.T) {
	data := []byte(`{"nftables":[
	  {"table":{"family":"inet","name":"filter"}},
	  {"set":{"family":"inet","table":"filter","name":"cf_v6","type":"ipv6_addr","elem":[{"prefix":{"addr":"2606:4700::","len":32}},"2400:cb00::/32"]}},
	  {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}},
	  {"rule":{"family":"inet","table":"filter","chain":"input","expr":[
	    {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
	    {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
	    {"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@cf_v6"}},
	    {"accept":null}]}}
	]}`)
	f, active := parseNFTJSON(data)
	if !active || !f.Complete {
		t.Fatalf("unexpected facts: active=%v %+v", active, f)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv6", netip.MustParseAddr("2606:4700:4700::1111")); got != DecisionAllow {
		t.Fatalf("cf v6 allow: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv6", netip.MustParseAddr("2400:cb00::1")); got != DecisionAllow {
		t.Fatalf("second prefix allow: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv6", netip.MustParseAddr("2001:db8::10")); got != DecisionDeny {
		t.Fatalf("arbitrary v6 deny: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv4", netip.MustParseAddr("104.16.0.1")); got != DecisionDeny {
		t.Fatalf("v4 should fall to default drop: %v", got)
	}
}

func TestParseNFTJSONUnsupportedAndEdgeCases(t *testing.T) {
	unsupported := []byte(`{"nftables":[
	  {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}},
	  {"rule":{"family":"inet","table":"filter","chain":"input","expr":[
	    {"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}},
	    {"accept":null}]}}
	]}`)
	f, active := parseNFTJSON(unsupported)
	if !active || f.Complete {
		t.Fatalf("unsupported rule should mark incomplete: %+v", f)
	}
	if got := f.AllowsInbound(22, "tcp", "ipv4", netip.MustParseAddr("198.51.100.10")); got != DecisionUnknown {
		t.Fatalf("incomplete firewall: %v", got)
	}

	multi := []byte(`{"nftables":[
	  {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}},
	  {"chain":{"family":"inet","table":"filter2","name":"input","type":"filter","hook":"input","policy":"drop"}}
	]}`)
	f, active = parseNFTJSON(multi)
	if !active || f.Complete || f.DefaultInputV4 != "unknown" || f.DefaultInputV6 != "unknown" {
		t.Fatalf("multiple input chains: %+v", f)
	}

	empty := []byte(`{"nftables":[
	  {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}}
	]}`)
	f, active = parseNFTJSON(empty)
	if !active || !f.Complete || f.DefaultInputV4 != "drop" || len(f.Rules) != 0 {
		t.Fatalf("empty drop chain: %+v", f)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv4", netip.MustParseAddr("104.16.0.1")); got != DecisionDeny {
		t.Fatalf("empty drop chain decision: %v", got)
	}

	if _, active := parseNFTJSON([]byte(`{"nftables":[]}`)); active {
		t.Fatal("no input chain should not be active")
	}
	if _, active := parseNFTJSON([]byte(`not json`)); active {
		t.Fatal("invalid json should not be active")
	}

	noPolicy := []byte(`{"nftables":[
	  {"chain":{"family":"ip","table":"filter","name":"input","type":"filter","hook":"input"}}
	]}`)
	f, active = parseNFTJSON(noPolicy)
	if !active || f.DefaultInputV4 != "accept" || f.DefaultInputV6 != "accept" {
		t.Fatalf("missing policy defaults to accept; no v6 chain means unfiltered: %+v", f)
	}
}

func TestParseNFTStateSet(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
		ok   bool
	}{
		{`"new"`, []string{"new"}, true},
		{`"established,related"`, []string{"established", "related"}, true},
		{`["new","established"]`, []string{"new", "established"}, true},
		{`{"set":["new"]}`, []string{"new"}, true},
		{`""`, nil, false},
		{`123`, nil, false},
	}
	for _, tc := range cases {
		got, ok := parseNFTStateSet([]byte(tc.raw))
		if ok != tc.ok {
			t.Fatalf("%s: ok=%v want %v", tc.raw, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %+v want %+v", tc.raw, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %+v want %+v", tc.raw, got, tc.want)
			}
		}
	}
}
