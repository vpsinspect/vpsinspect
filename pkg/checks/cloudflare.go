package checks

import (
	"net/netip"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// cloudflareCIDRs is a snapshot of Cloudflare's published origin IP ranges
// (https://www.cloudflare.com/ips-v4 and /ips-v6), retrieved 2026-12-20.
// The audit performs no network calls, so this list must be refreshed with
// releases. Publish/refresh date is deliberately kept beside the data.
var cloudflareCIDRs = []string{
	// IPv4
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// IPv6
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// CloudflareListDate is the date the embedded Cloudflare range snapshot was
// retrieved from cloudflare.com.
const CloudflareListDate = "2026-12-20"

var cloudflarePrefixes = parseCloudflarePrefixes()

func parseCloudflarePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cloudflareCIDRs))
	for _, c := range cloudflareCIDRs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// CloudflareCIDRStrings returns the embedded origin range list (read-only snapshot).
func CloudflareCIDRStrings() []string {
	out := make([]string, len(cloudflareCIDRs))
	copy(out, cloudflareCIDRs)
	return out
}

// IsCloudflareAddr reports whether addr falls inside the embedded snapshot.
func IsCloudflareAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range cloudflarePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func cloudflareSampleAddr(family string) string {
	if family == "ipv6" {
		return "2606:4700:4700::1111"
	}
	return "104.16.0.1"
}

// firewallAllowsFromCloudflare reports whether the host firewall would allow a
// new public connection from a representative Cloudflare address.
func firewallAllowsFromCloudflare(f facts.FirewallFacts, port int, family string) bool {
	addr, err := netip.ParseAddr(cloudflareSampleAddr(family))
	if err != nil {
		return false
	}
	return f.AllowsInbound(port, "tcp", family, addr) == facts.DecisionAllow
}
