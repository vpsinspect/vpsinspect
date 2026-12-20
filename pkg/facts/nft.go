package facts

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
}

type chainKey struct{ family, table, name string }

type nftSet struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Elem   []json.RawMessage `json:"elem"`
}

type nftRule struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Expr   []json.RawMessage `json:"expr"`
}

type nftMatch struct {
	Op    string          `json:"op"`
	Left  json.RawMessage `json:"left"`
	Right json.RawMessage `json:"right"`
}

type nftLeft struct {
	Payload *struct {
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	} `json:"payload"`
	Meta *struct {
		Key string `json:"key"`
	} `json:"meta"`
	CT *struct {
		Key string `json:"key"`
	} `json:"ct"`
}

// parseNFTJSON converts an `nft -j list ruleset` document into normalized
// firewall facts. It supports typical input filter chains and marks the result
// incomplete when it meets constructs it cannot safely evaluate.
func parseNFTJSON(data []byte) (FirewallFacts, bool) {
	var doc struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return FirewallFacts{}, false
	}

	rulesByChain := map[chainKey][]nftRule{}
	sets := map[chainKey][]string{}
	var inputChains []nftChain

	for _, raw := range doc.Nftables {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}
		if v, ok := entry["chain"]; ok {
			var ch nftChain
			if json.Unmarshal(v, &ch) == nil && ch.Hook == "input" {
				inputChains = append(inputChains, ch)
			}
		} else if v, ok := entry["rule"]; ok {
			var r nftRule
			if json.Unmarshal(v, &r) == nil {
				key := chainKey{r.Family, r.Table, r.Chain}
				rulesByChain[key] = append(rulesByChain[key], r)
			}
		} else if v, ok := entry["set"]; ok {
			var s nftSet
			if json.Unmarshal(v, &s) == nil {
				key := chainKey{s.Family, s.Table, s.Name}
				var elems []string
				for _, er := range s.Elem {
					if cidr := parseNFTSetElem(er, s.Type); cidr != "" {
						elems = append(elems, cidr)
					}
				}
				sets[key] = elems
			}
		}
	}
	if len(inputChains) == 0 {
		return FirewallFacts{}, false
	}

	out := FirewallFacts{
		Status:   FirewallActive,
		Backend:  "nftables",
		Rules:    []FirewallRule{},
		Complete: true,
	}

	byFamily := map[string][]nftChain{"ipv4": {}, "ipv6": {}}
	for _, ch := range inputChains {
		switch ch.Family {
		case "inet":
			byFamily["ipv4"] = append(byFamily["ipv4"], ch)
			byFamily["ipv6"] = append(byFamily["ipv6"], ch)
		case "ip":
			byFamily["ipv4"] = append(byFamily["ipv4"], ch)
		case "ip6":
			byFamily["ipv6"] = append(byFamily["ipv6"], ch)
		default:
			out.Complete = false
			out.Notes = append(out.Notes, "nftables family "+ch.Family+" is not evaluated")
		}
	}

	for _, fam := range []string{"ipv4", "ipv6"} {
		chs := byFamily[fam]
		if len(chs) == 0 {
			// No input chain covers this family: nftables does not filter it.
			if fam == "ipv4" {
				out.DefaultInputV4 = "accept"
			} else {
				out.DefaultInputV6 = "accept"
			}
			continue
		}
		if len(chs) > 1 {
			out.Complete = false
			out.Notes = append(out.Notes, "multiple nftables input base chains cover "+fam+"; policy verification is limited")
			if fam == "ipv4" {
				out.DefaultInputV4 = "unknown"
			} else {
				out.DefaultInputV6 = "unknown"
			}
			continue
		}
		ch := chs[0]
		policy := strings.ToLower(ch.Policy)
		if policy == "" {
			policy = "accept"
		}
		if fam == "ipv4" {
			out.DefaultInputV4 = policy
		} else {
			out.DefaultInputV6 = policy
		}
		key := chainKey{ch.Family, ch.Table, ch.Name}
		for _, r := range rulesByChain[key] {
			compiled, supported := compileNFTRule(r, fam, ch.Family, sets)
			if !supported {
				out.Complete = false
				out.Notes = append(out.Notes, "some nftables rules use constructs that could not be evaluated")
				continue
			}
			out.Rules = append(out.Rules, compiled...)
		}
	}
	out.Notes = dedupeStrings(out.Notes)
	return out, true
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func parseNFTSetElem(raw json.RawMessage, setType string) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return normalizeNFTSourceValue(s, setType)
	}
	var obj struct {
		Val    string `json:"val"`
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Prefix != nil {
			if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", obj.Prefix.Addr, obj.Prefix.Len)); err == nil {
				return p.Masked().String()
			}
			return ""
		}
		if obj.Val != "" {
			return normalizeNFTSourceValue(obj.Val, setType)
		}
	}
	return ""
}

func normalizeNFTSourceValue(s, hint string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "@") {
		return ""
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		bits := a.BitLen()
		if hint == "ipv4_addr" && a.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(a, bits).Masked().String()
	}
	return ""
}

type nftConstraints struct {
	protoSet bool
	proto    string
	portSet  bool
	ports    [][2]int
	srcSet   bool
	sources  []string
	family   string // empty = either
	never    bool
}

// compileNFTRule compiles a simple rule predicate into normalized rules. For
// an inet chain, evalFamily is "ipv4" or "ipv6" so returned rules are tagged
// with the concrete family.
func compileNFTRule(r nftRule, evalFamily, chainFamily string, sets map[chainKey][]string) ([]FirewallRule, bool) {
	c := nftConstraints{}
	verdict := ""
	for _, raw := range r.Expr {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, false
		}
		for key, val := range obj {
			switch key {
			case "match":
				var m nftMatch
				if err := json.Unmarshal(val, &m); err != nil {
					return nil, false
				}
				if !applyNFTMatch(&c, m, r, evalFamily, sets) {
					return nil, false
				}
			case "counter", "log", "comment", "limit", "quota", "last", "notrack":
				// Non-terminal or bookkeeping expressions do not affect matching.
			case "accept":
				if verdict != "" {
					return nil, false
				}
				verdict = "allow"
			case "drop":
				if verdict != "" {
					return nil, false
				}
				verdict = "deny"
			case "reject":
				if verdict != "" {
					return nil, false
				}
				verdict = "reject"
			case "continue":
				// continue leaves the rule without a verdict
			default:
				return nil, false
			}
		}
	}
	if verdict == "" || c.never {
		return nil, true
	}
	if !c.protoSet {
		c.proto = "any"
	}
	if !c.srcSet {
		c.sources = []string{"any"}
	}
	if !c.portSet {
		c.ports = [][2]int{{0, 0}}
	}
	family := evalFamily
	if chainFamily != "inet" {
		switch chainFamily {
		case "ip":
			family = "ipv4"
		case "ip6":
			family = "ipv6"
		}
	}
	if c.family != "" && c.family != evalFamily && chainFamily == "inet" {
		return nil, true
	}
	var out []FirewallRule
	for _, pr := range c.ports {
		for _, src := range c.sources {
			out = append(out, FirewallRule{
				Action:    verdict,
				Proto:     c.proto,
				PortStart: pr[0],
				PortEnd:   pr[1],
				Source:    src,
				Family:    family,
			})
		}
	}
	return out, true
}

func applyNFTMatch(c *nftConstraints, m nftMatch, r nftRule, evalFamily string, sets map[chainKey][]string) bool {
	var left nftLeft
	if err := json.Unmarshal(m.Left, &left); err != nil {
		return false
	}
	op := m.Op
	if op == "" {
		op = "=="
	}
	switch {
	case left.Payload != nil:
		proto := left.Payload.Protocol
		field := left.Payload.Field
		switch {
		case (proto == "tcp" || proto == "udp") && field == "dport":
			if op != "==" && op != "in" {
				return false
			}
			if c.protoSet && c.proto != "any" && c.proto != proto {
				c.never = true
				return true
			}
			if c.portSet {
				return false // multiple port constraints: not evaluated
			}
			ports, ok := parseNFTRightPorts(m.Right)
			if !ok {
				return false
			}
			c.protoSet = true
			c.proto = proto
			c.portSet = true
			c.ports = ports
			return true
		case (proto == "tcp" || proto == "udp") && field == "sport":
			// Source-port constraints are rare and not modeled.
			return false
		case (proto == "ip" || proto == "ip6") && field == "saddr":
			wantFam := "ipv4"
			if proto == "ip6" {
				wantFam = "ipv6"
			}
			if evalFamily != wantFam {
				c.never = true
				return true
			}
			if c.family != "" && c.family != wantFam {
				c.never = true
				return true
			}
			srcs, ok := parseNFTRightSources(m.Right, r, op, sets)
			if !ok {
				return false
			}
			if c.srcSet {
				return false // multiple source constraints: not evaluated
			}
			c.srcSet = true
			c.sources = srcs
			c.family = wantFam
			if len(srcs) == 0 {
				c.never = true
			}
			return true
		case (proto == "ip" || proto == "ip6") && field == "daddr":
			return false
		default:
			return false
		}
	case left.Meta != nil:
		switch left.Meta.Key {
		case "l4proto":
			var proto string
			if err := json.Unmarshal(m.Right, &proto); err != nil {
				return false
			}
			proto = strings.ToLower(proto)
			if op != "==" && op != "in" {
				return false
			}
			switch proto {
			case "tcp", "udp":
				if c.protoSet && c.proto != "any" && c.proto != proto {
					c.never = true
					return true
				}
				c.protoSet = true
				c.proto = proto
			case "icmp", "icmpv6", "sctp", "dccp":
				c.never = true
			default:
				return false
			}
			return true
		case "iifname":
			var name string
			if err := json.Unmarshal(m.Right, &name); err != nil {
				return false
			}
			if name == "lo" {
				// The synthetic public packet never arrives on loopback.
				if op == "==" {
					c.never = true
					return true
				}
				if op == "!=" {
					return true
				}
				return false
			}
			return false
		case "nfproto":
			var name string
			if err := json.Unmarshal(m.Right, &name); err != nil {
				return false
			}
			name = strings.ToLower(name)
			want := ""
			switch name {
			case "ipv4", "ip":
				want = "ipv4"
			case "ipv6", "ip6":
				want = "ipv6"
			default:
				return false
			}
			if evalFamily != want {
				c.never = true
				return true
			}
			c.family = want
			return true
		default:
			return false
		}
	case left.CT != nil:
		if left.CT.Key != "state" {
			return false
		}
		if op != "==" && op != "in" {
			return false
		}
		states, ok := parseNFTStateSet(m.Right)
		if !ok {
			return false
		}
		// The synthetic packet represents a new inbound connection.
		matchesNew := false
		for _, st := range states {
			if st == "new" {
				matchesNew = true
			}
		}
		if !matchesNew {
			c.never = true
		}
		return true
	default:
		return false
	}
}

func parseNFTRightPorts(raw json.RawMessage) ([][2]int, bool) {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		if n < 0 || n > 65535 {
			return nil, false
		}
		return [][2]int{{n, n}}, true
	}
	var obj struct {
		Range []int `json:"range"`
		Set   []int `json:"set"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if len(obj.Range) == 2 {
			if obj.Range[0] < 0 || obj.Range[1] > 65535 || obj.Range[0] > obj.Range[1] {
				return nil, false
			}
			return [][2]int{{obj.Range[0], obj.Range[1]}}, true
		}
		if len(obj.Set) > 0 {
			var out [][2]int
			for _, p := range obj.Set {
				if p < 0 || p > 65535 {
					return nil, false
				}
				out = append(out, [2]int{p, p})
			}
			return out, true
		}
	}
	return nil, false
}

func parseNFTRightSources(raw json.RawMessage, r nftRule, op string, sets map[chainKey][]string) ([]string, bool) {
	if op != "==" && op != "in" {
		return nil, false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if strings.HasPrefix(s, "@") {
			name := strings.TrimPrefix(s, "@")
			key := chainKey{r.Family, r.Table, name}
			elems, ok := sets[key]
			if !ok {
				return nil, false
			}
			return elems, true
		}
		cidr := normalizeNFTSourceValue(s, "")
		if cidr == "" {
			return nil, false
		}
		return []string{cidr}, true
	}
	var obj struct {
		Set    []json.RawMessage `json:"set"`
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Prefix != nil {
			if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", obj.Prefix.Addr, obj.Prefix.Len)); err == nil {
				return []string{p.Masked().String()}, true
			}
			return nil, false
		}
		if len(obj.Set) > 0 {
			var out []string
			for _, e := range obj.Set {
				if c := parseNFTSetElem(e, ""); c != "" {
					out = append(out, c)
				}
			}
			return out, true
		}
	}
	return nil, false
}

func parseNFTStateSet(raw json.RawMessage) ([]string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, false
		}
		var out []string
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if part != "" {
				out = append(out, part)
			}
		}
		return out, len(out) > 0
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list, true
	}
	var obj struct {
		Set []string `json:"set"`
	}
	if json.Unmarshal(raw, &obj) == nil && len(obj.Set) > 0 {
		return obj.Set, true
	}
	return nil, false
}
