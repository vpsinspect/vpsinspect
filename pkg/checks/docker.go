package checks

import (
	"fmt"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func runDockerEscapeRisks(f facts.Facts) Result {
	if !f.Docker.Present {
		return result(StatusNotApplicable,
			"Docker was not detected on this host.",
			"",
			"no Docker data-root or docker.sock found")
	}
	if !f.Docker.Readable {
		ev := append([]string{}, f.Docker.Notes...)
		if f.Docker.PrivilegeDenied {
			return result(StatusSkippedPrivilege,
				"Docker container metadata is not readable without root.",
				"Run `sudo vpsinspect` to inspect privileged containers and socket mounts.",
				ev...)
		}
		return result(StatusUnknown,
			"Docker is present but container metadata could not be fully read.",
			"Re-run with root and review `docker ps` manually.",
			ev...)
	}

	var ev []string
	critical := false
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		if c.MountDocker {
			critical = true
			ev = append(ev, fmt.Sprintf("container %s: mounts docker.sock (root-equivalent on compromise)", c.Name))
		}
		if c.Privileged {
			ev = append(ev, fmt.Sprintf("container %s: runs --privileged", c.Name))
		}
		if strings.EqualFold(strings.TrimSpace(c.NetworkMode), "host") {
			ev = append(ev, fmt.Sprintf("container %s: uses host network namespace", c.Name))
		}
	}
	if len(ev) == 0 {
		passEv := append([]string{"running containers inspected from Docker local state"}, f.Docker.Notes...)
		return result(StatusPass,
			"No running containers use docker.sock mounts, privileged mode, or host networking.",
			"Keep new stacks off --privileged and never mount /var/run/docker.sock into app containers.",
			passEv...)
	}
	rec := "Remove docker.sock mounts and --privileged unless strictly required; prefer bridge networks and capability drops."
	if critical {
		rec = "Urgently remove docker.sock bind-mounts from running containers — anyone who breaks in can own the host."
	}
	res := result(StatusFail,
		fmt.Sprintf("Running Docker workload(s) have high host-escape risk (%d finding(s)).", len(ev)),
		rec,
		ev...)
	res.Critical = critical
	return res
}