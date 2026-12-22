package checks

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

type webEndpoint struct {
	port   int
	family string
}

// dockerPublishesPublicPort reports whether a running Docker container
// publishes a host port on a public interface for the given address family.
// Unspecified addresses are treated as covering both families conservatively:
// Docker's userland proxy commonly binds a separate :: listener alongside
// 0.0.0.0 for the same published port.
func dockerPublishesPublicPort(f facts.Facts, port int, proto, family string) bool {
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" || p.HostPort != port || p.Proto != proto {
				continue
			}
			hostIP := strings.TrimSpace(p.HostIP)
			if hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::" {
				return true
			}
			addr, err := netip.ParseAddr(hostIP)
			if err != nil {
				return true
			}
			addr = addr.Unmap()
			if (family == "ipv4" && addr.Is4()) || (family == "ipv6" && addr.Is6()) {
				return true
			}
		}
	}
	return false
}

// dockerProxyWebEndpoint reports whether any public web listener is owned by
// docker-proxy, even if container metadata was incomplete.
func dockerProxyWebEndpoint(f facts.Facts, port int, family string) bool {
	for _, l := range f.Listeners {
		if l.Proto != "tcp" || l.Port != port || l.Family != family || !l.IsPublic() {
			continue
		}
		if strings.EqualFold(l.Process, "docker-proxy") {
			return true
		}
	}
	return false
}

func runWebCloudflare(f facts.Facts) Result {
	eps := map[webEndpoint]bool{}
	for _, l := range f.Listeners {
		if l.Proto != "tcp" || (l.Port != 80 && l.Port != 443) || !l.IsPublic() {
			continue
		}
		eps[webEndpoint{port: l.Port, family: l.Family}] = true
	}
	var ordered []webEndpoint
	for ep := range eps {
		ordered = append(ordered, ep)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].port != ordered[j].port {
			return ordered[i].port < ordered[j].port
		}
		return ordered[i].family < ordered[j].family
	})

	if len(ordered) == 0 {
		if f.Web.CloudflaredRunning {
			return result(StatusPass,
				"Cloudflare Tunnel (cloudflared) is running and no public HTTP/HTTPS listeners were found.",
				"Keep ports 80/443 closed at both the host and provider firewall.",
				"cloudflared process detected")
		}
		ev := []string{"no public TCP listeners on ports 80 or 443"}
		if f.Web.CloudflaredInstalled {
			ev = append(ev, "cloudflared is installed but no running process was detected")
		}
		return result(StatusNotApplicable,
			"No public HTTP/HTTPS listeners or running Cloudflare Tunnel were found on this host.",
			"",
			ev...)
	}

	firewallPrivilege := f.Firewall.Status == facts.FirewallUnreadable || f.Firewall.PrivilegeLimited
	dockerPrivilege := f.Docker.PrivilegeDenied
	dockerUnreadable := f.Docker.Present && !f.Docker.Readable

	failed := []string{}
	passed := []string{}
	unknown := []string{}
	cfAllowed := false
	for _, ep := range ordered {
		evLabel := fmt.Sprintf("port %d/tcp (%s)", ep.port, ep.family)
		isDocker := dockerPublishesPublicPort(f, ep.port, "tcp", ep.family) ||
			dockerProxyWebEndpoint(f, ep.port, ep.family)
		if isDocker {
			if f.DockerGuard.WebCloudflareOnly {
				cfAllowed = true
				passed = append(passed, fmt.Sprintf("%s is Docker-published; ingress limited to Cloudflare ranges via DOCKER-USER guard", evLabel))
				continue
			}
			failed = append(failed, fmt.Sprintf("%s is published by Docker on a public interface and bypasses host-input firewall rules", evLabel))
			continue
		}
		if firewallPrivilege {
			unknown = append(unknown, fmt.Sprintf("%s could not be evaluated because the host firewall is not fully readable without root", evLabel))
			continue
		}
		src, err := netip.ParseAddr(testPublicAddr(ep.family))
		if err != nil {
			unknown = append(unknown, fmt.Sprintf("%s address family could not be evaluated", evLabel))
			continue
		}
		decision := f.Firewall.AllowsInbound(ep.port, "tcp", ep.family, src)
		if decision == facts.DecisionDeny && dockerUnreadable {
			// Without Docker metadata we cannot rule out a Docker-published
			// port bypassing the host firewall.
			unknown = append(unknown, fmt.Sprintf("%s is filtered by the host firewall, but Docker container metadata is not readable so a Docker bypass cannot be ruled out", evLabel))
			continue
		}
		if firewallAllowsFromCloudflare(f.Firewall, ep.port, ep.family) {
			cfAllowed = true
		}
		switch decision {
		case facts.DecisionAllow:
			failed = append(failed, fmt.Sprintf("%s accepts connections from arbitrary public sources", evLabel))
		case facts.DecisionDeny:
			passed = append(passed, fmt.Sprintf("%s rejects arbitrary public sources", evLabel))
		default:
			unknown = append(unknown, fmt.Sprintf("%s could not be evaluated by the firewall parser", evLabel))
		}
	}
	notes := append([]string{}, f.Firewall.Notes...)
	if dockerUnreadable {
		notes = append(notes, f.Docker.Notes...)
	}

	if len(failed) > 0 {
		ev := append([]string{}, failed...)
		ev = append(ev, webEndpointEvidence(ordered)...)
		if f.Web.CloudflaredRunning {
			ev = append(ev, "cloudflared is running, but public web ports are still reachable")
		} else {
			ev = append(ev, "no running cloudflared process detected")
		}
		ev = append(ev, "provider-level firewalls cannot be read from inside the VPS")
		ev = append(ev, f.Firewall.Notes...)
		return result(StatusFail,
			fmt.Sprintf("Public HTTP/HTTPS is reachable from arbitrary internet sources on %d endpoint(s); it is not restricted to Cloudflare.", len(failed)),
			"Preferred: put the site behind Cloudflare Tunnel (cloudflared) and close 80/443 at the host and provider firewall. Alternative: allow 80/443 only from current Cloudflare IPv4 and IPv6 ranges, and enable Authenticated Origin Pulls or Tunnel so the origin cannot be reached directly.",
			ev...)
	}
	if len(unknown) > 0 {
		status := StatusUnknown
		rec := "Review the host firewall rules manually, or run the audit as root on a supported backend (ufw, nftables, firewalld)."
		if firewallPrivilege || dockerPrivilege {
			status = StatusSkippedPrivilege
			rec = "Run `sudo vpsinspect --json` to check whether ports 80/443 are restricted to Cloudflare (or closed)."
		}
		ev := append([]string{}, unknown...)
		ev = append(ev, notes...)
		return result(status,
			"Public HTTP/HTTPS listeners were found, but firewall or Docker filtering for them could not be fully verified.",
			rec,
			ev...)
	}

	ev := append([]string{}, passed...)
	if cfAllowed {
		ev = append(ev, "a representative Cloudflare IPv4/IPv6 address is permitted by the host firewall")
	} else {
		ev = append(ev, "representative Cloudflare addresses were not permitted by the host firewall parser; public web ports may be blocked entirely")
	}
	if f.Web.CloudflaredRunning {
		ev = append(ev, "cloudflared process detected")
	}
	ev = append(ev, "TLS/HTTP proxy behaviour, DNS, and Authenticated Origin Pulls cannot be verified from inside the VPS")
	ev = append(ev, fmt.Sprintf("embedded Cloudflare IP range snapshot: %s", CloudflareListDate))
	return result(StatusPass,
		"Public HTTP/HTTPS listeners are not reachable from arbitrary public sources according to the host firewall; web traffic is either tunnelled or limited to Cloudflare.",
		"Verify externally that the origin IP refuses direct connections and that only current Cloudflare ranges are allowed (both IPv4 and IPv6).",
		ev...)
}

func mustParseAddr(s string) netip.Addr {
	return netip.MustParseAddr(s)
}

func webEndpointEvidence(eps []webEndpoint) []string {
	var out []string
	for _, ep := range eps {
		out = append(out, fmt.Sprintf("public listener on port %d/tcp (%s)", ep.port, ep.family))
	}
	return out
}
