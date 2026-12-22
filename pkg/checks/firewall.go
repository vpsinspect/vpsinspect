package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func runFirewallDefaultDeny(f facts.Facts) Result {
	switch f.Firewall.Status {
	case facts.FirewallUnreadable:
		return result(StatusSkippedPrivilege,
			"Firewall configuration is not readable without root; default inbound policy could not be checked.",
			"Run `sudo vpsinspect --json` to inspect ufw/nftables/firewalld state.")
	case facts.FirewallUnknown:
		ev := append([]string{}, f.Firewall.Notes...)
		return result(StatusUnknown,
			"Host firewall state could not be determined for the detected backend.",
			"Review firewall rules manually or use a supported backend (ufw, nftables, firewalld).",
			ev...)
	case facts.FirewallInactive:
		return result(StatusFail,
			"No active host firewall was detected (ufw, nftables, or firewalld).",
			"Enable a default-deny inbound host firewall and set matching rules in your hosting provider's firewall for both IPv4 and IPv6. A provider firewall cannot be verified from inside the VPS.",
			"no active host firewall found",
			"provider-level firewalls are outside the visibility of this audit")
	}

	ev := []string{
		fmt.Sprintf("backend: %s", f.Firewall.Backend),
		fmt.Sprintf("IPv4 default input policy: %s", f.Firewall.DefaultInputV4),
		fmt.Sprintf("IPv6 default input policy: %s", f.Firewall.DefaultInputV6),
	}
	ev = append(ev, f.Firewall.Notes...)
	v4deny := policyDenies(f.Firewall.DefaultInputV4)
	v6deny := policyDenies(f.Firewall.DefaultInputV6)
	if !v4deny || !v6deny {
		unknownPolicy := func(p string) bool {
			return strings.TrimSpace(p) == "" || strings.EqualFold(strings.TrimSpace(p), "unknown")
		}
		problems := []string{}
		unknowns := []string{}
		if unknownPolicy(f.Firewall.DefaultInputV4) {
			unknowns = append(unknowns, "IPv4 default input policy is unknown")
		} else if !v4deny {
			problems = append(problems, fmt.Sprintf("IPv4 default input policy is %s", f.Firewall.DefaultInputV4))
		}
		if unknownPolicy(f.Firewall.DefaultInputV6) {
			unknowns = append(unknowns, "IPv6 default input policy is unknown")
		} else if !v6deny {
			if strings.EqualFold(f.Firewall.DefaultInputV6, "accept") {
				problems = append(problems, "IPv6 is not filtered by a default-deny input policy")
			} else {
				problems = append(problems, fmt.Sprintf("IPv6 default input policy is %s", f.Firewall.DefaultInputV6))
			}
		}
		if len(problems) == 0 {
			return result(StatusUnknown,
				"Default-deny inbound policy could not be confirmed for both IPv4 and IPv6.",
				"Review firewall rules manually for both address families.",
				append(append([]string{}, unknowns...), ev...)...)
		}
		return result(StatusFail,
			"Host firewall is active, but inbound traffic is not denied by default on both IPv4 and IPv6.",
			"Set the default inbound policy to drop/reject on both IPv4 and IPv6 so Docker-published ports and accidental listeners are not left open. On UFW, enable IPV6=yes and default deny incoming.",
			append([]string{strings.Join(append(problems, unknowns...), "; ")}, ev...)...)
	}
	return result(StatusPass,
		fmt.Sprintf("Host firewall (%s) is active with a default-deny inbound policy on IPv4 and IPv6.", f.Firewall.Backend),
		"Keep provider-level firewall rules aligned with the host firewall for both IPv4 and IPv6. Provider firewalls cannot be read from inside the VPS.",
		ev...)
}

func runDockerFirewall(f facts.Facts) Result {
	if !f.Docker.Present {
		return result(StatusNotApplicable,
			"Docker was not detected on this host.",
			"",
			"no Docker socket or container directory found")
	}
	if !f.Docker.Readable {
		ev := append([]string{}, f.Docker.Notes...)
		if f.Docker.PrivilegeDenied {
			return result(StatusSkippedPrivilege,
				"Docker is present, but container state is not readable without root.",
				"Run `sudo vpsinspect --json` to inspect Docker published port bindings.",
				ev...)
		}
		return result(StatusUnknown,
			"Docker is present, but its container state could not be read.",
			"Verify Docker published ports manually; containers published on 0.0.0.0/:: bypass UFW.",
			ev...)
	}
	var public []string
	var private []string
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			entry := fmt.Sprintf("container %s: %s:%d -> %d/%s", c.Name, p.HostIP, p.HostPort, p.ContainerPort, p.Proto)
			if p.Scope == "public" {
				public = append(public, entry)
			} else {
				private = append(private, entry)
			}
		}
	}
	sort.Strings(public)
	sort.Strings(private)
	if len(public) == 0 {
		ev := []string{}
		ev = append(ev, private...)
		if len(ev) == 0 {
			ev = append(ev, "Docker is present but no running container publishes ports")
		}
		return result(StatusPass,
			"Docker is present, and no running container publishes ports on public interfaces.",
			"Keep publishing sensitive ports to 127.0.0.1 only, or put them behind a private network/VPN.",
			ev...)
	}
	if f.DockerGuard.CoversAllPublicPublishes(f.Docker.Containers) {
		ev := append([]string{}, public...)
		ev = append(ev, "securemyvps DOCKER-USER ingress guard is active for these bindings")
		ev = append(ev, "bindings remain on public interfaces; confirm filters with external checks")
		return result(StatusPass,
			"Docker publishes ports publicly, but DOCKER-USER ingress filtering is active for every binding.",
			"Prefer loopback binds long term; keep the guard manifest in sync after stack changes.",
			ev...)
	}
	ev := append([]string{}, public...)
	if f.Firewall.Status == facts.FirewallActive {
		ev = append(ev, fmt.Sprintf("host firewall backend %s does not filter Docker-published ports by default", f.Firewall.Backend))
	}
	ev = append(ev, "provider-level firewalls cannot be verified from inside the VPS")
	return result(StatusFail,
		fmt.Sprintf("Docker publishes %d public port binding(s); UFW/host-input rules do not filter Docker-published ports by default.", len(public)),
		"Bind published ports to 127.0.0.1 (for example `-p 127.0.0.1:5432:5432`), add explicit DOCKER-USER filtering rules, or restrict the host at the provider firewall and verify from outside.",
		ev...)
}
