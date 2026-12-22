package facts

import (
	"os"
	"path/filepath"
	"testing"
)

func writeDockerContainer(t *testing.T, root, dataRoot, id, hostconfig, config string) string {
	t.Helper()
	dir := filepath.Join(root, filepath.Join(dataRoot, "containers"), id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if hostconfig != "" {
		writeRootFile(t, root, filepath.Join(dataRoot, "containers", id, "hostconfig.json"), hostconfig, 0o600)
	}
	if config != "" {
		writeRootFile(t, root, filepath.Join(dataRoot, "containers", id, "config.v2.json"), config, 0o600)
	}
	return dir
}

func TestCollectDockerPrivilegedAndSocket(t *testing.T) {
	root := t.TempDir()
	hostconfig := `{
	  "NetworkMode":"bridge",
	  "Privileged":true,
	  "Binds":["/var/run/docker.sock:/var/run/docker.sock"]
	}`
	config := `{
	  "Name":"/evil",
	  "State":{"Running":true},
	  "Config":{"Image":"alpine"},
	  "NetworkSettings":{"Ports":{}}
	}`
	writeDockerContainer(t, root, "/var/lib/docker", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", hostconfig, config)

	f := collectDocker(root)
	if len(f.Containers) != 1 {
		t.Fatalf("containers: %+v", f.Containers)
	}
	ctr := f.Containers[0]
	if !ctr.Privileged || !ctr.MountDocker {
		t.Fatalf("want privileged+sock, got %+v", ctr)
	}
}

func TestCollectDockerAbsent(t *testing.T) {
	f := collectDocker(t.TempDir())
	if f.Present || !f.Readable {
		t.Fatalf("unexpected absent docker facts: %+v", f)
	}
}

func TestCollectDockerCustomDataRootAndResolvedPorts(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/docker/daemon.json", `{"data-root":"/srv/docker"}`, 0o600)
	hostconfig := `{
	  "NetworkMode":"bridge",
	  "PortBindings":{
	    "5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}],
	    "6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}],
	    "9000/tcp":[{"HostIp":"","HostPort":""}]
	  }
	}`
	config := `{
	  "Name":"/db",
	  "State":{"Running":true},
	  "Config":{"Image":"postgres:16"},
	  "NetworkSettings":{"Ports":{
	    "5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"},{"HostIp":"::","HostPort":"5432"}],
	    "6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}],
	    "9000/tcp":[{"HostIp":"0.0.0.0","HostPort":"19000"}]
	  }}
	}`
	writeDockerContainer(t, root, "/srv/docker", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", hostconfig, config)

	f := collectDocker(root)
	if !f.Present || !f.Readable || len(f.Containers) != 1 {
		t.Fatalf("unexpected docker facts: %+v", f)
	}
	ctr := f.Containers[0]
	if ctr.Name != "db" || ctr.Image != "postgres:16" || !ctr.Running || ctr.NetworkMode != "bridge" {
		t.Fatalf("unexpected container: %+v", ctr)
	}
	if len(ctr.Ports) != 4 {
		t.Fatalf("got %d ports, want 4: %+v", len(ctr.Ports), ctr.Ports)
	}
	scopes := map[int][]string{}
	for _, p := range ctr.Ports {
		scopes[p.HostPort] = append(scopes[p.HostPort], p.HostIP+":"+p.Scope)
	}
	if len(scopes[5432]) != 2 {
		t.Fatalf("5432 bindings: %+v", scopes[5432])
	}
	if scopes[6379][0] != "127.0.0.1:loopback" {
		t.Fatalf("6379 scope: %+v", scopes[6379])
	}
	if scopes[19000][0] != "0.0.0.0:public" {
		t.Fatalf("resolved ephemeral port: %+v", scopes[19000])
	}
	if len(f.Notes) != 0 {
		t.Fatalf("unexpected notes: %+v", f.Notes)
	}
}

func TestCollectDockerMissingHostconfigFallsBackToResolved(t *testing.T) {
	root := t.TempDir()
	config := `{
	  "Name":"/web",
	  "State":{"Running":true},
	  "Config":{"Image":"nginx:alpine"},
	  "NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}
	}`
	writeDockerContainer(t, root, "/var/lib/docker", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "", config)
	f := collectDocker(root)
	if !f.Present || !f.Readable || len(f.Containers) != 1 {
		t.Fatalf("unexpected facts: %+v", f)
	}
	if len(f.Containers[0].Ports) != 1 || f.Containers[0].Ports[0].HostPort != 8080 {
		t.Fatalf("resolved ports not used: %+v", f.Containers[0].Ports)
	}
	if len(f.Notes) == 0 {
		t.Fatal("expected note about missing hostconfig.json")
	}
}

func TestCollectDockerMalformedHostconfigFallsBack(t *testing.T) {
	root := t.TempDir()
	config := `{
	  "Name":"/web",
	  "State":{"Running":true},
	  "NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}
	}`
	writeDockerContainer(t, root, "/var/lib/docker", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "{not json", config)
	f := collectDocker(root)
	if !f.Present || !f.Readable || len(f.Containers) != 1 || len(f.Containers[0].Ports) != 1 {
		t.Fatalf("fallback should work with malformed hostconfig: %+v", f)
	}
	if len(f.Notes) == 0 {
		t.Fatal("expected note about unreadable hostconfig")
	}
}

func TestCollectDockerMalformedConfigMarksUnreadable(t *testing.T) {
	root := t.TempDir()
	writeDockerContainer(t, root, "/var/lib/docker", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", `{"PortBindings":{}}`, "{not json")
	f := collectDocker(root)
	if !f.Present || f.Readable {
		t.Fatalf("malformed config.v2.json must mark facts unreadable: %+v", f)
	}
	if len(f.Notes) == 0 {
		t.Fatal("expected note for malformed config")
	}
}

func TestCollectDockerUnresolvedHostPortMarksUnreadable(t *testing.T) {
	root := t.TempDir()
	hostconfig := `{"NetworkMode":"bridge","PortBindings":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":""}]}}`
	config := `{"Name":"/broken","State":{"Running":true},"NetworkSettings":{"Ports":{"80/tcp":null}}}`
	writeDockerContainer(t, root, "/var/lib/docker", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", hostconfig, config)
	f := collectDocker(root)
	if !f.Present || f.Readable {
		t.Fatalf("unresolved binding must mark facts unreadable: %+v", f)
	}
	if len(f.Notes) == 0 {
		t.Fatal("expected unresolved host port note")
	}
}

func TestCollectDockerStoppedContainerAndInvalidPortSpec(t *testing.T) {
	root := t.TempDir()
	hostconfig := `{"NetworkMode":"bridge","PortBindings":{"bad/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}]}}`
	config := `{"Name":"/stopped","State":{"Running":false}}`
	writeDockerContainer(t, root, "/var/lib/docker", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", hostconfig, config)
	f := collectDocker(root)
	if !f.Present || f.Readable || len(f.Containers) != 1 || f.Containers[0].Running {
		t.Fatalf("invalid port spec should be flagged and stopped state preserved: %+v", f)
	}
}

func TestCollectDockerSocketWithoutContainerDir(t *testing.T) {
	root := t.TempDir()
	sock := filepath.Join(root, "var", "run", "docker.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	// A regular file is not a socket and should be ignored.
	writeRootFile(t, root, "/var/run/docker.sock", "", 0o600)
	if f := collectDocker(root); f.Present {
		t.Fatalf("regular file should not count as Docker socket: %+v", f)
	}
}
