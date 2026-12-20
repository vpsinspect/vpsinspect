package checks

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

var sensitivePorts = map[int]string{
	2375:  "Docker API (plaintext)",
	2376:  "Docker API",
	2379:  "etcd client",
	2380:  "etcd peer",
	3306:  "MySQL/MariaDB",
	5432:  "PostgreSQL",
	5672:  "RabbitMQ AMQP",
	5984:  "CouchDB",
	6379:  "Redis",
	6443:  "Kubernetes API",
	8200:  "Vault",
	8500:  "Consul",
	9042:  "Cassandra",
	9090:  "Prometheus",
	9200:  "Elasticsearch/OpenSearch",
	9300:  "Elasticsearch transport",
	10250: "kubelet",
	11211: "Memcached",
	11434: "Ollama",
	15672: "RabbitMQ management",
	27017: "MongoDB",
	8123:  "ClickHouse HTTP",
}

var sensitiveProcessKinds = []struct {
	keyword string
	label   string
}{
	{"postgres", "PostgreSQL"},
	{"mysqld", "MySQL/MariaDB"},
	{"mariadbd", "MySQL/MariaDB"},
	{"redis", "Redis"},
	{"mongod", "MongoDB"},
	{"memcached", "Memcached"},
	{"elasticsearch", "Elasticsearch/OpenSearch"},
	{"opensearch", "Elasticsearch/OpenSearch"},
	{"clickhouse", "ClickHouse"},
	{"ollama", "Ollama"},
	{"etcd", "etcd"},
	{"consul", "Consul"},
	{"vault", "Vault"},
	{"rabbitmq", "RabbitMQ"},
	{"portainer", "Portainer admin panel"},
	{"coolify", "Coolify admin panel"},
	{"dokploy", "Dokploy admin panel"},
	{"caprover", "CapRover admin panel"},
	{"phpmyadmin", "phpMyAdmin"},
	{"adminer", "Adminer"},
	{"grafana", "Grafana"},
	{"jenkins", "Jenkins"},
	{"minio", "MinIO"},
	{"couchdb", "CouchDB"},
	{"cassandra", "Cassandra"},
	{"kubelet", "kubelet"},
	{"proxmox", "Proxmox"},
}

func sensitiveLabel(port int, name string) string {
	if label, ok := sensitivePorts[port]; ok {
		return label
	}
	lower := strings.ToLower(name)
	if lower == "" {
		return ""
	}
	isProxy := strings.Contains(lower, "traefik") || strings.Contains(lower, "proxy")
	for _, k := range sensitiveProcessKinds {
		if !strings.Contains(lower, k.keyword) {
			continue
		}
		// Reverse-proxy containers in stacks such as Dokploy/Coolify carry the
		// stack name but are public web entrypoints, not admin panels.
		if isProxy && (k.keyword == "dokploy" || k.keyword == "coolify" || k.keyword == "caprover" || k.keyword == "portainer") {
			continue
		}
		return k.label
	}
	return ""
}

type serviceFinding struct {
	exposed    []string
	filtered   []string
	unverified []string
}

func matchesDockerPublicEndpoint(f facts.Facts, l facts.Listener) bool {
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" || p.HostPort != l.Port || p.Proto != l.Proto {
				continue
			}
			if p.HostIP == l.Address || p.HostIP == "0.0.0.0" || p.HostIP == "::" {
				return true
			}
		}
	}
	return false
}

func runSensitiveServices(f facts.Facts) Result {
	var finding serviceFinding

	// Collect Docker public endpoints first so docker-proxy listeners are not
	// double-counted, and so Docker bypasses are never misclassified as
	// "blocked by host firewall".
	dockerExposedKeys := map[string]bool{}
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" {
				continue
			}
			label := sensitiveLabel(p.ContainerPort, c.Image+" "+c.Name)
			if label == "" {
				label = sensitiveLabel(p.HostPort, c.Image+" "+c.Name)
			}
			if label == "" {
				continue
			}
			key := fmt.Sprintf("%s:%d/%s", p.HostIP, p.HostPort, p.Proto)
			if dockerExposedKeys[key] {
				continue
			}
			dockerExposedKeys[key] = true
			finding.exposed = append(finding.exposed,
				fmt.Sprintf("%s published by Docker container %q on %s:%d -> %d/%s (Docker bypasses host firewall; provider firewall is not visible from inside)", label, c.Name, p.HostIP, p.HostPort, p.ContainerPort, p.Proto))
		}
	}

	dockerUnreadable := f.Docker.Present && !f.Docker.Readable
	for _, l := range f.Listeners {
		if l.Proto != "tcp" || !l.IsPublic() {
			continue
		}
		procLower := strings.ToLower(l.Process)
		if procLower == "docker-proxy" {
			// Matching Docker bindings are already reported from container
			// facts above. Unmatched docker-proxy listeners still bypass
			// host-input rules and are reported as exposed.
			if matchesDockerPublicEndpoint(f, l) {
				continue
			}
			label := sensitiveLabel(l.Port, l.Process)
			if label == "" {
				continue
			}
			finding.exposed = append(finding.exposed, fmt.Sprintf("%s listening on %s:%d/tcp (%s, docker-proxy) (Docker-published port bypasses host-input firewall rules; provider firewall is not visible from inside)", label, l.Address, l.Port, l.Family))
			continue
		}
		label := sensitiveLabel(l.Port, l.Process)
		if label == "" {
			continue
		}
		who := l.Process
		if who == "" {
			who = "unknown process"
		}
		desc := fmt.Sprintf("%s listening on %s:%d/tcp (%s, %s)", label, l.Address, l.Port, l.Family, who)
		if l.Process == "" && dockerUnreadable {
			// The socket owner is hidden from this user and Docker metadata
			// cannot be read, so this could be a Docker-published port that
			// bypasses host-input rules.
			finding.unverified = append(finding.unverified, desc+" (process owner and Docker container metadata are not readable, so a Docker bypass cannot be ruled out)")
			continue
		}
		src, err := netip.ParseAddr(testPublicAddr(l.Family))
		if err != nil {
			finding.unverified = append(finding.unverified, desc+" (address family could not be evaluated)")
			continue
		}
		switch f.Firewall.AllowsInbound(l.Port, l.Proto, l.Family, src) {
		case facts.DecisionAllow:
			finding.exposed = append(finding.exposed, desc+" (reachable from arbitrary public sources)")
		case facts.DecisionDeny:
			finding.filtered = append(finding.filtered, desc+" (blocked by host firewall)")
		default:
			finding.unverified = append(finding.unverified, desc+" (host firewall filtering could not be verified)")
		}
	}

	sort.Strings(finding.exposed)
	sort.Strings(finding.filtered)
	sort.Strings(finding.unverified)
	// Deduplicate exposure lines (for example dual-stack binds can produce
	// similar evidence strings).
	finding.exposed = dedupeSorted(finding.exposed)
	finding.unverified = dedupeSorted(finding.unverified)

	if len(finding.exposed) > 0 {
		res := result(StatusFail,
			fmt.Sprintf("Sensitive service(s) are reachable from the public internet: %s.", shortList(finding.exposed, 2)),
			"Take these off the public internet: bind databases/caches to 127.0.0.1 or a private/VPN interface, publish Docker ports to 127.0.0.1 only, and protect admin panels with a VPN or authentication proxy. Then re-run the audit.",
			append(append([]string{}, finding.exposed...), firewallContext(f)...)...)
		res.Critical = true
		return res
	}
	if len(finding.unverified) > 0 {
		status := StatusUnknown
		rec := "Verify manually whether the host or provider firewall blocks these ports from the internet, or run the audit as root on a supported firewall backend."
		if f.Firewall.Status == facts.FirewallUnreadable || f.Firewall.PrivilegeLimited {
			status = StatusSkippedPrivilege
			rec = "Run `sudo vpsinspect --json` so the host firewall rules can be evaluated."
		} else if dockerUnreadable && f.Docker.PrivilegeDenied {
			status = StatusSkippedPrivilege
			rec = "Run `sudo vpsinspect --json` so Docker container port bindings can be inspected."
		}
		ev := append([]string{}, finding.unverified...)
		if dockerUnreadable {
			ev = append(ev, f.Docker.Notes...)
		}
		ev = append(ev, firewallContext(f)...)
		return result(status,
			fmt.Sprintf("%d sensitive service listener(s) are bound to public interfaces, but firewall filtering could not be verified.", len(finding.unverified)),
			rec,
			ev...)
	}
	if dockerUnreadable {
		status := StatusUnknown
		rec := "Verify Docker published ports manually; containers published on 0.0.0.0/:: bypass UFW."
		summary := "Docker is present, but container metadata is not fully readable; public ports published by Docker containers could not be inspected."
		if f.Docker.PrivilegeDenied {
			status = StatusSkippedPrivilege
			rec = "Run `sudo vpsinspect --json` so Docker container port bindings can be inspected."
			summary = "Docker is present, but container state is not readable without root; Docker-published sensitive ports could not be inspected."
		}
		ev := append(append([]string{}, f.Docker.Notes...), firewallContext(f)...)
		return result(status, summary, rec, ev...)
	}
	if len(finding.filtered) > 0 {
		return result(StatusPass,
			"Sensitive service listener(s) exist on public interfaces but are blocked by the host firewall.",
			"Binding sensitive services to loopback or a private network is still safer as defense in depth. Verify provider firewall rules separately.",
			append(append([]string{}, finding.filtered...), firewallContext(f)...)...)
	}
	ev := append([]string{"no public sensitive TCP listeners or Docker publishes found"}, firewallContext(f)...)
	return result(StatusPass,
		"No sensitive databases, caches, or admin panels were found bound to public interfaces.",
		"Keep database, Redis, and admin panel ports bound to loopback or a private network.",
		ev...)
}

func firewallContext(f facts.Facts) []string {
	return []string{
		fmt.Sprintf("host firewall status: %s", f.Firewall.Status),
		"provider-level firewalls cannot be read from inside the VPS",
	}
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := []string{in[0]}
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
