package facts

import (
	"bufio"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	FirewallActive     = "active"
	FirewallInactive   = "inactive"
	FirewallUnreadable = "unreadable"
	FirewallUnknown    = "unknown"
)

// FirewallRule is a normalized inbound rule for the supported backends.
type FirewallRule struct {
	Action    string `json:"action"` // allow, limit, deny, reject
	Proto     string `json:"proto"`  // tcp, udp, any
	PortStart int    `json:"port_start"`
	PortEnd   int    `json:"port_end"`
	Source    string `json:"source"` // "any" or CIDR
	Family    string `json:"family"` // ipv4, ipv6, either
}

// FirewallFacts is a normalized view of the host firewall.
type FirewallFacts struct {
	Status           string         `json:"status"`
	Backend          string         `json:"backend,omitempty"`
	DefaultInputV4   string         `json:"default_input_v4,omitempty"`
	DefaultInputV6   string         `json:"default_input_v6,omitempty"`
	Rules            []FirewallRule `json:"rules,omitempty"`
	Complete         bool           `json:"complete"`
	PrivilegeLimited bool           `json:"privilege_limited,omitempty"`
	Notes            []string       `json:"notes,omitempty"`
}

// Decision is the result of evaluating inbound firewall policy for one packet.
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionDeny    Decision = "deny"
	DecisionUnknown Decision = "unknown"
)

// AllowsInbound evaluates whether an inbound TCP/UDP packet from src to the
// given local port would be accepted by the active host firewall.
func (f FirewallFacts) AllowsInbound(port int, proto, family string, src netip.Addr) Decision {
	switch f.Status {
	case FirewallInactive:
		return DecisionAllow
	case FirewallActive:
	default:
		return DecisionUnknown
	}
	if !f.Complete {
		return DecisionUnknown
	}
	def := f.DefaultInputV6
	if family == "ipv4" {
		def = f.DefaultInputV4
	}
	fallback := DecisionUnknown
	switch strings.ToLower(def) {
	case "drop", "reject", "deny":
		fallback = DecisionDeny
	case "accept", "allow":
		fallback = DecisionAllow
	}
	for _, r := range f.Rules {
		if r.Family != "either" && r.Family != family {
			continue
		}
		if r.Proto != "any" && r.Proto != proto {
			continue
		}
		if r.PortStart != 0 && (port < r.PortStart || port > r.PortEnd) {
			continue
		}
		if r.Source != "any" {
			prefix, err := netip.ParsePrefix(r.Source)
			if err != nil || !prefix.Contains(src) {
				continue
			}
		}
		switch r.Action {
		case "allow", "limit":
			return DecisionAllow
		case "deny", "reject":
			return DecisionDeny
		}
	}
	return fallback
}

func collectFirewall(root string) FirewallFacts {
	ufwPath := rootJoin(root, "/etc/ufw/ufw.conf")
	if _, err := os.Stat(ufwPath); err == nil {
		data, readErr := readSystemFile(root, "/etc/ufw/ufw.conf")
		if readErr != nil {
			if isPermission(readErr) {
				return FirewallFacts{
					Status:           FirewallUnreadable,
					Complete:         false,
					PrivilegeLimited: true,
					Notes:            []string{"ufw configuration is not readable without root"},
				}
			}
			// An unreadable/non-file ufw.conf is ignored and we probe nftables.
		} else if ufwEnabled(string(data)) {
			return collectUFW(root)
		}
	}

	if root == "/" {
		if f, active := collectFirewalldLive(); active {
			return f
		}
		if f, active, unreadable := collectNFTLive(); active {
			return f
		} else if unreadable {
			return f
		}
	}

	// Legacy iptables rules are not parsed yet. Report unknown rather than
	// claiming no firewall exists.
	if _, err := os.Stat(rootJoin(root, "/etc/iptables/rules.v4")); err == nil {
		return FirewallFacts{
			Status:   FirewallUnknown,
			Complete: false,
			Notes:    []string{"legacy iptables rules found; only ufw, nftables, and firewalld are inspected"},
		}
	}
	if _, err := os.Stat(rootJoin(root, "/etc/nftables.conf")); err == nil {
		return FirewallFacts{
			Status:   FirewallUnknown,
			Complete: false,
			Notes:    []string{"nftables configuration found but no active nftables input chain could be read"},
		}
	}
	return FirewallFacts{
		Status:         FirewallInactive,
		DefaultInputV4: "accept",
		DefaultInputV6: "accept",
		Rules:          []FirewallRule{},
		Complete:       true,
	}
}

func ufwEnabled(text string) bool {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) == "ENABLED" {
			v := strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))
			return v == "yes" || v == "true" || v == "1"
		}
	}
	return false
}

func ufwDefaults(text string) (policy string, ipv6 bool, ok bool) {
	policy = "drop"
	ipv6 = true
	found := false
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, has := strings.Cut(line, "=")
		if !has {
			continue
		}
		val = strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))
		switch strings.TrimSpace(key) {
		case "DEFAULT_INPUT_POLICY":
			policy = val
			found = true
		case "IPV6":
			ipv6 = val == "yes" || val == "true" || val == "1"
			found = true
		}
	}
	return policy, ipv6, found
}

func collectUFW(root string) FirewallFacts {
	out := FirewallFacts{
		Status:   FirewallActive,
		Backend:  "ufw",
		Rules:    []FirewallRule{},
		Complete: true,
	}
	defaultsData, err := readSystemFile(root, "/etc/default/ufw")
	if err != nil {
		out.Complete = false
		if isPermission(err) {
			out.PrivilegeLimited = true
		}
		out.Notes = append(out.Notes, "cannot read /etc/default/ufw; default input policy unknown")
		if isPermission(err) {
			out.Status = FirewallUnreadable
			out.Backend = ""
		}
		return out
	}
	policy, ipv6, _ := ufwDefaults(string(defaultsData))
	out.DefaultInputV4 = policy
	if ipv6 {
		out.DefaultInputV6 = policy
	} else {
		out.DefaultInputV6 = "accept"
		out.Notes = append(out.Notes, "UFW IPV6 is not enabled; IPv6 traffic is not filtered by UFW")
	}

	specs := []struct{ file, family string }{{"/etc/ufw/user.rules", "ipv4"}}
	if ipv6 {
		specs = append(specs, struct{ file, family string }{"/etc/ufw/user6.rules", "ipv6"})
	}
	for _, spec := range specs {
		data, readErr := readSystemFile(root, spec.file)
		if readErr != nil {
			if isPermission(readErr) {
				out.Complete = false
				out.PrivilegeLimited = true
				out.Notes = append(out.Notes, "rules file not readable without root")
			}
			// Missing user6.rules when IPv6 is enabled simply means no user rules.
			continue
		}
		rules, complete := parseUFWRules(string(data), spec.family)
		out.Rules = append(out.Rules, rules...)
		if !complete {
			out.Complete = false
			out.Notes = append(out.Notes, "some UFW rules use constructs that could not be evaluated")
		}
	}
	out.Notes = dedupeStrings(out.Notes)
	return out
}

// parseUFWRules parses the "### tuple ###" and accompanying iptables lines
// written by UFW into user.rules/user6.rules.
func parseUFWRules(text, family string) ([]FirewallRule, bool) {
	var out []FirewallRule
	complete := true
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		const prefix = "### tuple ###"
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		tuple := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		if idx := strings.Index(tuple, " comment="); idx >= 0 {
			tuple = tuple[:idx]
		}
		fields := strings.Fields(tuple)
		if len(fields) < 6 || len(fields) > 9 {
			complete = false
			continue
		}
		actionRaw := fields[0]
		if strings.HasPrefix(actionRaw, "route:") {
			continue // forward rules are outside inbound host checks
		}
		action := actionRaw
		if i := strings.Index(action, "_"); i >= 0 {
			action = action[:i]
		}
		switch action {
		case "allow", "limit", "deny", "reject":
		default:
			complete = false
			continue
		}
		proto := fields[1]
		if proto != "any" && proto != "tcp" && proto != "udp" {
			continue // ICMP/other protocols do not affect TCP/UDP port checks
		}
		dport := fields[2]
		dst := fields[3]
		sport := fields[4]
		src := fields[5]
		// Older tuple formats (6 or 8 fields) implicitly apply inbound. The
		// 7/9 field forms end in the direction/interface token.
		ifaces := "in"
		if len(fields) == 7 || len(fields) == 9 {
			ifaces = fields[len(fields)-1]
		}
		inbound := ifaces == "in" || strings.HasPrefix(ifaces, "in_")
		if !inbound {
			continue
		}
		// Interface-specific rules cannot be evaluated from files alone
		// because the audit does not model which interface receives public
		// traffic. Mark the ruleset incomplete rather than guessing.
		if ifaces != "in" {
			complete = false
			continue
		}
		if dst != "0.0.0.0/0" && dst != "::/0" && dst != "any" {
			complete = false
			continue
		}
		if sport != "any" && sport != "0:65535" {
			complete = false
			continue
		}
		source := "any"
		if src != "0.0.0.0/0" && src != "::/0" && src != "any" {
			prefix, err := netip.ParsePrefix(src)
			if err != nil {
				if addr, addrErr := netip.ParseAddr(src); addrErr == nil {
					prefix = netip.PrefixFrom(addr, addr.BitLen())
				} else {
					complete = false
					continue
				}
			}
			if !prefix.IsValid() {
				complete = false
				continue
			}
			if (family == "ipv4" && !prefix.Addr().Is4()) || (family == "ipv6" && !prefix.Addr().Is6()) {
				complete = false
				continue
			}
			source = prefix.Masked().String()
		}
		ranges, ok := parsePortSpec(dport)
		if !ok {
			complete = false
			continue
		}
		for _, pr := range ranges {
			out = append(out, FirewallRule{
				Action:    action,
				Proto:     proto,
				PortStart: pr[0],
				PortEnd:   pr[1],
				Source:    source,
				Family:    family,
			})
		}
	}
	return out, complete
}

func parsePortSpec(spec string) ([][2]int, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "any" || spec == "-" {
		return [][2]int{{0, 0}}, true
	}
	var out [][2]int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		sep := ":"
		if !strings.Contains(part, ":") && strings.Contains(part, "-") {
			sep = "-"
		}
		if strings.Contains(part, sep) {
			loStr, hiStr, _ := strings.Cut(part, sep)
			lo, err1 := strconv.Atoi(loStr)
			hi, err2 := strconv.Atoi(hiStr)
			if err1 != nil || err2 != nil || lo < 0 || hi > 65535 || lo > hi {
				return nil, false
			}
			out = append(out, [2]int{lo, hi})
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 0 || p > 65535 {
			return nil, false
		}
		out = append(out, [2]int{p, p})
	}
	return out, true
}

func collectNFTLive() (FirewallFacts, bool, bool) {
	bin := ""
	for _, p := range []string{"/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			bin = p
			break
		}
	}
	if bin == "" {
		return FirewallFacts{}, false, false
	}
	out, err := runReadOnlyCommand(3*time.Second, bin, "-j", "list", "ruleset")
	if err != nil {
		msg := commandErrorText(err)
		if strings.Contains(msg, "not permitted") || strings.Contains(msg, "permission denied") || strings.Contains(msg, "must be root") || strings.Contains(msg, "operation not permitted") {
			return FirewallFacts{
				Status:           FirewallUnreadable,
				Complete:         false,
				PrivilegeLimited: true,
				Notes:            []string{"nftables ruleset is not readable without root"},
			}, false, true
		}
		return FirewallFacts{}, false, false
	}
	f, active := parseNFTJSON(out)
	if !active {
		return FirewallFacts{}, false, false
	}
	return f, true, false
}

func commandErrorText(err error) string {
	msg := strings.ToLower(err.Error())
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		msg += " " + strings.ToLower(string(exitErr.Stderr))
	}
	return msg
}

type firewalldPort struct {
	proto string
	port  int
}

var firewalldKnownServices = map[string][]firewalldPort{
	"cockpit":       {{"tcp", 9090}},
	"dhcpv6-client": {{"udp", 546}},
	"dns":           {{"tcp", 53}, {"udp", 53}},
	"ftp":           {{"tcp", 21}},
	"http":          {{"tcp", 80}},
	"https":         {{"tcp", 443}},
	"imap":          {{"tcp", 143}},
	"imaps":         {{"tcp", 993}},
	"mdns":          {{"udp", 5353}},
	"mongodb":       {{"tcp", 27017}},
	"mountd":        {{"tcp", 20048}, {"udp", 20048}},
	"mysql":         {{"tcp", 3306}},
	"nfs":           {{"tcp", 2049}, {"udp", 2049}},
	"ntp":           {{"udp", 123}},
	"pop3":          {{"tcp", 110}},
	"pop3s":         {{"tcp", 995}},
	"postgresql":    {{"tcp", 5432}},
	"redis":         {{"tcp", 6379}},
	"rpc-bind":      {{"tcp", 111}, {"udp", 111}},
	"samba":         {{"udp", 137}, {"udp", 138}, {"tcp", 139}, {"tcp", 445}},
	"smtp":          {{"tcp", 25}},
	"smtps":         {{"tcp", 465}},
	"ssh":           {{"tcp", 22}},
	"submission":    {{"tcp", 587}},
	"tftp":          {{"udp", 69}},
	"vnc-server":    {{"tcp", 5900}},
}

var firewalldZoneName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// parseFirewalldZone parses "firewall-cmd --list-all" output for the default zone.
func parseFirewalldZone(zone, text string) (FirewallFacts, bool) {
	out := FirewallFacts{
		Status:   FirewallActive,
		Backend:  "firewalld",
		Rules:    []FirewallRule{},
		Complete: true,
	}
	in := false
	target := "default"
	var ports []string
	var services []string
	var sources string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, zone+" ") || strings.HasPrefix(line, zone+"\t") || strings.HasPrefix(line, zone+" (") {
			in = true
			continue
		}
		if !in {
			continue
		}
		switch {
		case strings.HasPrefix(line, "target:"):
			target = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "target:")))
		case strings.HasPrefix(line, "ports:"):
			ports = strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "ports:")))
		case strings.HasPrefix(line, "services:"):
			services = strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "services:")))
		case strings.HasPrefix(line, "sources:"):
			sources = strings.TrimSpace(strings.TrimPrefix(line, "sources:"))
		case strings.HasPrefix(line, "rich rules:"):
			rest := strings.TrimSpace(strings.TrimPrefix(line, "rich rules:"))
			if rest != "" {
				out.Complete = false
				out.Notes = append(out.Notes, "firewalld rich rules are not fully evaluated")
			}
		}
	}
	switch target {
	case "default", "drop", "reject", "%%reject%%":
		out.DefaultInputV4 = "drop"
		out.DefaultInputV6 = "drop"
	case "accept":
		out.DefaultInputV4 = "accept"
		out.DefaultInputV6 = "accept"
	default:
		out.DefaultInputV4 = "unknown"
		out.DefaultInputV6 = "unknown"
		out.Complete = false
		out.Notes = append(out.Notes, "firewalld zone target is not recognized")
	}
	if sources != "" {
		out.Complete = false
		out.Notes = append(out.Notes, "firewalld source-based zone rules are not evaluated")
	}
	for _, p := range ports {
		proto := "tcp"
		portPart := p
		if pp := strings.SplitN(p, "/", 2); len(pp) == 2 {
			portPart, proto = pp[0], strings.ToLower(pp[1])
		}
		if proto != "tcp" && proto != "udp" {
			continue // other protocols do not affect TCP/UDP checks
		}
		ranges, ok := parsePortSpec(portPart)
		if !ok {
			out.Complete = false
			continue
		}
		for _, pr := range ranges {
			out.Rules = append(out.Rules, FirewallRule{Action: "allow", Proto: proto, PortStart: pr[0], PortEnd: pr[1], Source: "any", Family: "either"})
		}
	}
	for _, svc := range services {
		mapped, ok := firewalldKnownServices[strings.ToLower(svc)]
		if !ok {
			out.Complete = false
			out.Notes = append(out.Notes, "firewalld service "+svc+" needs manual verification")
			continue
		}
		for _, pp := range mapped {
			out.Rules = append(out.Rules, FirewallRule{Action: "allow", Proto: pp.proto, PortStart: pp.port, PortEnd: pp.port, Source: "any", Family: "either"})
		}
	}
	out.Notes = dedupeStrings(out.Notes)
	return out, true
}

func collectFirewalldLive() (FirewallFacts, bool) {
	bin := ""
	for _, p := range []string{"/usr/bin/firewall-cmd", "/bin/firewall-cmd", "/usr/sbin/firewall-cmd"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			bin = p
			break
		}
	}
	if bin == "" {
		return FirewallFacts{}, false
	}
	stateOut, err := runReadOnlyCommand(3*time.Second, bin, "--state")
	if err != nil {
		msg := commandErrorText(err)
		if strings.Contains(msg, "permission") || strings.Contains(msg, "authorization") || strings.Contains(msg, "not allowed") || strings.Contains(msg, "not authorized") {
			return FirewallFacts{
				Status:           FirewallUnreadable,
				Complete:         false,
				PrivilegeLimited: true,
				Notes:            []string{"firewalld state is not readable without root"},
			}, true
		}
		return FirewallFacts{}, false
	}
	if strings.TrimSpace(string(stateOut)) != "running" {
		return FirewallFacts{}, false
	}
	zoneOut, err := runReadOnlyCommand(3*time.Second, bin, "--get-default-zone")
	if err != nil {
		return firewalldCommandFailure(err, "cannot determine firewalld default zone"), true
	}
	zone := strings.TrimSpace(string(zoneOut))
	if !firewalldZoneName.MatchString(zone) {
		return FirewallFacts{Status: FirewallUnknown, Complete: false, Notes: []string{"firewalld returned an invalid default zone name"}}, true
	}
	listOut, err := runReadOnlyCommand(3*time.Second, bin, "--zone="+zone, "--list-all")
	if err != nil {
		return firewalldCommandFailure(err, "cannot list firewalld default zone"), true
	}
	out, ok := parseFirewalldZone(zone, string(listOut))
	if !ok {
		return FirewallFacts{Status: FirewallUnknown, Complete: false, Notes: []string{"cannot parse firewalld default zone"}}, true
	}
	activeOut, activeErr := runReadOnlyCommand(3*time.Second, bin, "--get-active-zones")
	if activeErr != nil {
		out.Complete = false
		out.Notes = append(out.Notes, "cannot determine active firewalld zones")
	} else if others, valid := firewalldOtherActiveZones(zone, string(activeOut)); !valid {
		out.Complete = false
		out.Notes = append(out.Notes, "cannot parse active firewalld zones")
	} else if len(others) > 0 {
		out.Complete = false
		out.Notes = append(out.Notes, "other firewalld zones are active ("+strings.Join(others, ", ")+"); only the default zone was evaluated")
	}
	out.Notes = dedupeStrings(out.Notes)
	return out, true
}

// firewalldOtherActiveZones returns active zone names other than the default
// zone from `firewall-cmd --get-active-zones` output.
func firewalldOtherActiveZones(defaultZone, text string) ([]string, bool) {
	var others []string
	for _, raw := range strings.Split(text, "\n") {
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
			continue // interfaces:/sources: detail line for the previous zone
		}
		fields := strings.Fields(raw)
		if len(fields) != 1 || !firewalldZoneName.MatchString(fields[0]) {
			return nil, false
		}
		zone := fields[0]
		if zone != defaultZone {
			others = append(others, zone)
		}
	}
	sort.Strings(others)
	return dedupeStrings(others), true
}

func firewalldCommandFailure(err error, note string) FirewallFacts {
	msg := commandErrorText(err)
	if strings.Contains(msg, "permission") || strings.Contains(msg, "not authorized") || strings.Contains(msg, "access denied") || strings.Contains(msg, "not allowed") {
		return FirewallFacts{
			Status:           FirewallUnreadable,
			Complete:         false,
			PrivilegeLimited: true,
			Notes:            []string{"firewalld is running but its configuration is not readable without root"},
		}
	}
	return FirewallFacts{Status: FirewallUnknown, Complete: false, Notes: []string{note}}
}
