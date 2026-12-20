package facts

import (
	"errors"
	"net/netip"
	"testing"
)

func TestUFWEnabledAndDefaults(t *testing.T) {
	if !ufwEnabled("# c\nENABLED=yes\n") {
		t.Fatal("ENABLED=yes should be enabled")
	}
	if ufwEnabled("ENABLED=no\n") || ufwEnabled("") {
		t.Fatal("disabled/empty should not be enabled")
	}
	policy, ipv6, found := ufwDefaults("DEFAULT_INPUT_POLICY=\"DROP\"\nIPV6=yes\n")
	if !found || policy != "drop" || !ipv6 {
		t.Fatalf("defaults: %q %v %v", policy, ipv6, found)
	}
	policy, ipv6, found = ufwDefaults("DEFAULT_INPUT_POLICY=ACCEPT\nIPV6=no\n")
	if !found || policy != "accept" || ipv6 {
		t.Fatalf("defaults: %q %v %v", policy, ipv6, found)
	}
}

func TestParsePortSpec(t *testing.T) {
	cases := []struct {
		in   string
		want [][2]int
		ok   bool
	}{
		{"80", [][2]int{{80, 80}}, true},
		{"8000:8100", [][2]int{{8000, 8100}}, true},
		{"80-90", [][2]int{{80, 90}}, true},
		{"80,443", [][2]int{{80, 80}, {443, 443}}, true},
		{"any", [][2]int{{0, 0}}, true},
		{"", [][2]int{{0, 0}}, true},
		{"70000", nil, false},
		{"90:80", nil, false},
		{"bad", nil, false},
	}
	for _, tc := range cases {
		got, ok := parsePortSpec(tc.in)
		if ok != tc.ok {
			t.Fatalf("%q: ok=%v want %v", tc.in, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%q: got %+v want %+v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%q: got %+v want %+v", tc.in, got, tc.want)
			}
		}
	}
}

func TestParseUFWRulesBasic(t *testing.T) {
	text := `### tuple ### allow any 66 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=web
### tuple ### allow tcp 8443 0.0.0.0/0 any 198.51.100.0/24 in
### tuple ### deny tcp 3000 0.0.0.0/0 any 0.0.0.0/0
### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 8000:8010 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 90 0.0.0.0/0 any 0.0.0.0/0 out
### tuple ### allow_log tcp 91 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow icmp any 0.0.0.0/0 any 0.0.0.0/0 in
`
	rules, complete := parseUFWRules(text, "ipv4")
	if !complete {
		t.Fatal("expected complete parse")
	}
	if len(rules) != 8 {
		t.Fatalf("got %d rules, want 8: %+v", len(rules), rules)
	}
	if rules[0].Action != "allow" || rules[0].Proto != "any" || rules[0].PortStart != 66 {
		t.Fatalf("rule 0: %+v", rules[0])
	}
	if rules[1].PortStart != 80 || rules[1].PortEnd != 80 || rules[1].Family != "ipv4" {
		t.Fatalf("rule 1: %+v", rules[1])
	}
	if rules[3].Source != "198.51.100.0/24" {
		t.Fatalf("source CIDR: %+v", rules[3])
	}
	if rules[4].Action != "deny" || rules[4].PortStart != 3000 {
		t.Fatalf("six-field tuple: %+v", rules[4])
	}
	if rules[5].Action != "limit" || rules[5].PortStart != 22 {
		t.Fatalf("limit rule: %+v", rules[5])
	}
	if rules[6].PortStart != 8000 || rules[6].PortEnd != 8010 {
		t.Fatalf("range rule: %+v", rules[6])
	}
	if rules[7].Action != "allow" || rules[7].PortStart != 91 {
		t.Fatalf("allow_log rule: %+v", rules[7])
	}
}

func TestParseUFWRulesIncompleteConstructs(t *testing.T) {
	cases := []string{
		"### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
		"### tuple ### frobnicate tcp 80 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 80 0.0.0.0/0 any not-a-cidr in",
		"### tuple ### allow tcp 80 192.0.2.5 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 80 0.0.0.0/0 1234 0.0.0.0/0 in",
		"### tuple ### allow tcp notaport 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp",
		"### tuple ### allow tcp 80 0.0.0.0/0 any 2001:db8::/32 in",
	}
	for _, line := range cases {
		if _, complete := parseUFWRules(line, "ipv4"); complete {
			t.Errorf("expected incomplete for %q", line)
		}
	}
	if _, complete := parseUFWRules("### tuple ### allow tcp 80 0.0.0.0/0 any 2001:db8::/32 in", "ipv6"); !complete {
		t.Error("IPv6 CIDR in IPv6 family should parse")
	}
}

func TestCollectUFW(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644)
	writeRootFile(t, root, "/etc/default/ufw", "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n", 0o644)
	writeRootFile(t, root, "/etc/ufw/user.rules", "### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### allow tcp 443 0.0.0.0/0 any 104.16.0.0/13 in\n", 0o640)
	writeRootFile(t, root, "/etc/ufw/user6.rules", "### tuple ### allow tcp 443 ::/0 any 2606:4700::/32 in\n", 0o640)
	f := collectFirewall(root)
	if f.Status != FirewallActive || f.Backend != "ufw" || !f.Complete {
		t.Fatalf("unexpected firewall facts: %+v", f)
	}
	if f.DefaultInputV4 != "drop" || f.DefaultInputV6 != "drop" {
		t.Fatalf("defaults: %+v", f)
	}
	if len(f.Rules) != 3 {
		t.Fatalf("rules: %+v", f.Rules)
	}
	if got := f.AllowsInbound(80, "tcp", "ipv4", netip.MustParseAddr("198.51.100.10")); got != DecisionAllow {
		t.Fatalf("80 v4: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv4", netip.MustParseAddr("198.51.100.10")); got != DecisionDeny {
		t.Fatalf("443 arbitrary v4: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv4", netip.MustParseAddr("104.16.0.1")); got != DecisionAllow {
		t.Fatalf("443 Cloudflare v4: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv6", netip.MustParseAddr("2606:4700:4700::1111")); got != DecisionAllow {
		t.Fatalf("443 Cloudflare v6: %v", got)
	}
	if got := f.AllowsInbound(443, "tcp", "ipv6", netip.MustParseAddr("2001:db8::10")); got != DecisionDeny {
		t.Fatalf("443 arbitrary v6: %v", got)
	}
}

func TestCollectUFWIPv6Disabled(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644)
	writeRootFile(t, root, "/etc/default/ufw", "IPV6=no\nDEFAULT_INPUT_POLICY=DROP\n", 0o644)
	writeRootFile(t, root, "/etc/ufw/user.rules", "", 0o640)
	f := collectFirewall(root)
	if f.Status != FirewallActive || f.DefaultInputV6 != "accept" || f.DefaultInputV4 != "drop" {
		t.Fatalf("unexpected facts: %+v", f)
	}
	if len(f.Notes) == 0 {
		t.Fatal("expected note explaining IPv6 is unfiltered")
	}
}

func TestCollectFirewallInactiveAndLegacy(t *testing.T) {
	root := t.TempDir()
	f := collectFirewall(root)
	if f.Status != FirewallInactive || !f.Complete || f.DefaultInputV4 != "accept" || f.DefaultInputV6 != "accept" {
		t.Fatalf("unexpected inactive facts: %+v", f)
	}
	writeRootFile(t, root, "/etc/iptables/rules.v4", "*filter\nCOMMIT\n", 0o600)
	f = collectFirewall(root)
	if f.Status != FirewallUnknown || f.Complete {
		t.Fatalf("legacy iptables should be unknown: %+v", f)
	}
	root2 := t.TempDir()
	writeRootFile(t, root2, "/etc/nftables.conf", "flush ruleset\n", 0o600)
	f = collectFirewall(root2)
	if f.Status != FirewallUnknown || f.Complete {
		t.Fatalf("unreadable nftables config should be unknown: %+v", f)
	}
}

func TestFirewallAllowsInbound(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.10")
	cf := netip.MustParseAddr("104.16.0.5")
	base := FirewallFacts{
		Status:         FirewallActive,
		DefaultInputV4: "drop",
		DefaultInputV6: "drop",
		Complete:       true,
		Rules: []FirewallRule{
			{Action: "allow", Proto: "tcp", PortStart: 22, PortEnd: 22, Source: "any", Family: "either"},
			{Action: "deny", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "any", Family: "ipv4"},
			{Action: "allow", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "104.16.0.0/13", Family: "ipv4"},
			{Action: "limit", Proto: "any", PortStart: 8080, PortEnd: 8090, Source: "any", Family: "ipv6"},
		},
	}
	if got := base.AllowsInbound(22, "tcp", "ipv4", v4); got != DecisionAllow {
		t.Fatalf("port 22: %v", got)
	}
	if got := base.AllowsInbound(443, "tcp", "ipv4", cf); got != DecisionDeny {
		t.Fatalf("first-match deny should win: %v", got)
	}
	if got := base.AllowsInbound(80, "tcp", "ipv6", cf); got != DecisionDeny {
		t.Fatalf("default drop: %v", got)
	}
	if got := base.AllowsInbound(8085, "udp", "ipv6", netip.MustParseAddr("2001:db8::1")); got != DecisionAllow {
		t.Fatalf("limit applies to udp ipv6: %v", got)
	}
	if got := base.AllowsInbound(8085, "udp", "ipv4", v4); got != DecisionDeny {
		t.Fatalf("family restriction: %v", got)
	}

	incomplete := base
	incomplete.Complete = false
	if got := incomplete.AllowsInbound(22, "tcp", "ipv4", v4); got != DecisionUnknown {
		t.Fatalf("incomplete must be unknown: %v", got)
	}
	inactive := FirewallFacts{Status: FirewallInactive}
	if got := inactive.AllowsInbound(22, "tcp", "ipv4", v4); got != DecisionAllow {
		t.Fatalf("inactive must allow: %v", got)
	}
	if got := (FirewallFacts{Status: FirewallUnknown}).AllowsInbound(22, "tcp", "ipv4", v4); got != DecisionUnknown {
		t.Fatalf("unknown status must be unknown: %v", got)
	}
	accept := FirewallFacts{Status: FirewallActive, Complete: true, DefaultInputV4: "accept", DefaultInputV6: "accept"}
	if got := accept.AllowsInbound(22, "tcp", "ipv4", v4); got != DecisionAllow {
		t.Fatalf("accept default: %v", got)
	}
}

func TestFirewalldZoneParsing(t *testing.T) {
	list := `public (active)
  target: default
  icmp-block-inversion: no
  interfaces: eth0
  sources:
  services: ssh cockpit
  ports: 8080/tcp 5353/udp
  protocols:
  forward: yes
  masquerade: no
  forward-ports:
  source-ports:
  icmp-blocks:
  rich rules:
`
	f, ok := parseFirewalldZone("public", list)
	if !ok {
		t.Fatal("zone should parse")
	}
	if !f.Complete || f.Status != FirewallActive || f.Backend != "firewalld" {
		t.Fatalf("unexpected facts: %+v", f)
	}
	if f.DefaultInputV4 != "drop" || f.DefaultInputV6 != "drop" {
		t.Fatalf("defaults: %+v", f)
	}
	if len(f.Rules) != 4 {
		t.Fatalf("rules: %+v", f.Rules)
	}
	if got := f.AllowsInbound(9090, "tcp", "ipv4", netip.MustParseAddr("198.51.100.10")); got != DecisionAllow {
		t.Fatalf("cockpit port: %v", got)
	}
	if got := f.AllowsInbound(80, "tcp", "ipv4", netip.MustParseAddr("198.51.100.10")); got != DecisionDeny {
		t.Fatalf("unlisted port: %v", got)
	}
	if got := f.AllowsInbound(5353, "udp", "ipv6", netip.MustParseAddr("2001:db8::1")); got != DecisionAllow {
		t.Fatalf("udp port: %v", got)
	}
}

func TestFirewalldZoneIncompleteAndAccept(t *testing.T) {
	unknownSvc := `public (active)
  target: default
  services: ssh custom-admin
  ports:
  rich rules:
`
	f, _ := parseFirewalldZone("public", unknownSvc)
	if f.Complete || len(f.Notes) == 0 {
		t.Fatalf("unknown service should be incomplete: %+v", f)
	}

	rich := "public (active)\n  target: default\n  services: ssh\n  rich rules: rule family=\"ipv4\" source address=\"198.51.100.10\" accept\n"
	f, _ = parseFirewalldZone("public", rich)
	if f.Complete {
		t.Fatalf("rich rules should be incomplete: %+v", f)
	}

	sources := "public (active)\n  target: default\n  sources: 198.51.100.0/24\n  services: ssh\n"
	f, _ = parseFirewalldZone("public", sources)
	if f.Complete {
		t.Fatalf("source-based zones should be incomplete: %+v", f)
	}

	accept := "public (active)\n  target: ACCEPT\n  services: ssh\n"
	f, _ = parseFirewalldZone("public", accept)
	if f.DefaultInputV4 != "accept" || f.DefaultInputV6 != "accept" {
		t.Fatalf("ACCEPT target: %+v", f)
	}

	weird := "public (active)\n  target: unexpected\n  services: ssh\n"
	f, _ = parseFirewalldZone("public", weird)
	if f.Complete || f.DefaultInputV4 != "unknown" {
		t.Fatalf("unexpected target: %+v", f)
	}
}

func TestFirewalldActiveZonesAndFailures(t *testing.T) {
	if others, ok := firewalldOtherActiveZones("public", "public\n  interfaces: eth0\n"); !ok || len(others) != 0 {
		t.Fatalf("default zone only: %+v %v", others, ok)
	}
	others, ok := firewalldOtherActiveZones("public", "public\n  interfaces: eth0\ntrusted\n  sources: 198.51.100.0/24\n")
	if !ok || len(others) != 1 || others[0] != "trusted" {
		t.Fatalf("other zones: %+v %v", others, ok)
	}
	if _, ok := firewalldOtherActiveZones("public", "bad zone!\n"); ok {
		t.Fatal("invalid zone name should not parse")
	}
	if f := firewalldCommandFailure(errors.New("permission denied"), "x"); f.Status != FirewallUnreadable || !f.PrivilegeLimited {
		t.Fatalf("permission failure: %+v", f)
	}
	if f := firewalldCommandFailure(errors.New("timeout"), "x"); f.Status != FirewallUnknown {
		t.Fatalf("timeout failure: %+v", f)
	}
}
