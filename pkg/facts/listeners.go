package facts

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Listener is a TCP socket in LISTEN state from /proc/net/tcp*.
type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Family  string `json:"family"` // ipv4 or ipv6
	Scope   string `json:"scope"`  // loopback, private, or public
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

// IsPublic reports whether the socket is bound beyond loopback/private ranges.
func (l Listener) IsPublic() bool {
	return l.Scope == "public"
}

type procRef struct {
	name string
	pid  int
}

type rawListener struct {
	proto  string
	family string
	addr   netip.Addr
	port   int
	inode  uint64
}

func classifyScope(addr netip.Addr) string {
	if addr.IsUnspecified() {
		return "public"
	}
	if addr.IsLoopback() {
		return "loopback"
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || inCGNAT(addr) {
		return "private"
	}
	return "public"
}

func inCGNAT(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return cgnat.Contains(addr)
}

func decodeProcAddr(hexAddr string) (netip.Addr, string, bool) {
	switch len(hexAddr) {
	case 8:
		b, err := hex.DecodeString(hexAddr)
		if err != nil || len(b) != 4 {
			return netip.Addr{}, "", false
		}
		reverse(b)
		addr, ok := netip.AddrFromSlice(b)
		if !ok {
			return netip.Addr{}, "", false
		}
		return addr.Unmap(), "ipv4", true
	case 32:
		b, err := hex.DecodeString(hexAddr)
		if err != nil || len(b) != 16 {
			return netip.Addr{}, "", false
		}
		// /proc stores IPv6 as four 32-bit words in host byte order.
		for i := 0; i < 16; i += 4 {
			reverse(b[i : i+4])
		}
		addr, ok := netip.AddrFromSlice(b)
		if !ok {
			return netip.Addr{}, "", false
		}
		if addr.Is4In6() {
			return addr.Unmap(), "ipv4", true
		}
		return addr, "ipv6", true
	default:
		return netip.Addr{}, "", false
	}
}

func reverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// parseProcNet parses /proc/net/tcp or /proc/net/tcp6 content. Only LISTEN
// sockets (state 0A) are returned.
func parseProcNet(text, proto string) []rawListener {
	var out []rawListener
	sc := bufio.NewScanner(strings.NewReader(text))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if fields[3] != "0A" { // TCP_LISTEN
			continue
		}
		local := fields[1]
		idx := strings.LastIndex(local, ":")
		if idx < 0 {
			continue
		}
		hexAddr := local[:idx]
		hexPort := local[idx+1:]
		port64, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil {
			continue
		}
		addr, family, ok := decodeProcAddr(hexAddr)
		if !ok {
			continue
		}
		inode, _ := strconv.ParseUint(fields[9], 10, 64)
		out = append(out, rawListener{proto: proto, family: family, addr: addr, port: int(port64), inode: inode})
	}
	return out
}

// mapSocketInodes maps socket inodes to owning process for processes visible
// to the current user. Unreadable processes are simply absent.
func mapSocketInodes(root string) map[uint64]procRef {
	procDir := rootJoin(root, "/proc")
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil
	}
	out := make(map[uint64]procRef)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		commData, err := os.ReadFile(filepath.Join(procDir, e.Name(), "comm")) //nolint:gosec // enumerated /proc/<pid>/comm
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(commData))
		fdDir := filepath.Join(procDir, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name())) //nolint:gosec // enumerated /proc/<pid>/fd entry
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 64)
			if err != nil {
				continue
			}
			if _, exists := out[inode]; !exists {
				out[inode] = procRef{name: name, pid: pid}
			}
		}
	}
	return out
}

func collectListeners(root string) []Listener {
	var raw []rawListener
	for _, spec := range []struct{ file, proto string }{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
	} {
		data, err := readSystemFile(root, spec.file)
		if err != nil {
			continue
		}
		raw = append(raw, parseProcNet(string(data), spec.proto)...)
	}
	if len(raw) == 0 {
		return []Listener{}
	}
	owners := mapSocketInodes(root)
	out := make([]Listener, 0, len(raw))
	for _, r := range raw {
		l := Listener{
			Proto:   r.proto,
			Address: r.addr.String(),
			Port:    r.port,
			Family:  r.family,
			Scope:   classifyScope(r.addr),
		}
		if ref, ok := owners[r.inode]; ok {
			l.Process = ref.name
			l.PID = ref.pid
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Address < out[j].Address
	})
	return out
}
