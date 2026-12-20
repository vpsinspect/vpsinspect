package checks

import (
	"fmt"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func runUpdates(f facts.Facts) Result {
	u := f.Updates
	scopeNote := "scope: OS packages only; Docker images, pip/npm packages, and kernel reboots are not covered by automatic OS updates"
	switch u.Manager {
	case "":
		ev := append([]string{}, u.Notes...)
		return result(StatusUnknown,
			"Automatic update manager could not be determined for this operating system.",
			"Verify unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family) manually.",
			ev...)
	case "apt", "dnf":
	default:
		return result(StatusUnknown,
			"Automatic update configuration is not supported for this update manager.",
			"Verify automatic security updates manually.",
			append([]string{}, u.Notes...)...)
	}
	if !u.ConfigReadable {
		ev := append([]string{}, u.Notes...)
		if u.PrivilegeDenied {
			return result(StatusSkippedPrivilege,
				"Automatic update configuration is not readable without root.",
				"Run `sudo vpsinspect --json` to inspect update configuration and timer state.",
				ev...)
		}
		return result(StatusUnknown,
			"Automatic update configuration could not be read.",
			"Verify unattended-upgrades or dnf-automatic manually.",
			ev...)
	}

	var missing []string
	if !u.PeriodicUpdate {
		missing = append(missing, "periodic package list updates")
	}
	if !u.PeriodicUpgrade {
		missing = append(missing, "automatic upgrade job")
	}
	if !u.SecurityUpdates {
		missing = append(missing, "security update origin")
	}
	ev := []string{
		fmt.Sprintf("update manager: %s", u.Manager),
		fmt.Sprintf("periodic update lists: %t", u.PeriodicUpdate),
		fmt.Sprintf("periodic unattended upgrade: %t", u.PeriodicUpgrade),
		fmt.Sprintf("security origins configured: %t", u.SecurityUpdates),
		fmt.Sprintf("systemd timer state: %s", timerDisplay(u.Timer)),
	}
	if u.RebootRequired {
		ev = append(ev, "reboot is required to finish applying pending updates (/run/reboot-required exists)")
	}
	ev = append(ev, u.Notes...)
	ev = append(ev, scopeNote)

	if len(missing) > 0 {
		rec := "On Debian/Ubuntu install and enable unattended-upgrades with security origins enabled (20auto-upgrades: Update-Package-Lists \"1\", Unattended-Upgrade \"1\"; 50unattended-upgrades security origins). On RHEL-family systems configure dnf-automatic with upgrade_type=security and apply_updates=yes, then enable its timer."
		return result(StatusFail,
			fmt.Sprintf("Automatic security updates are not fully configured (missing: %s).", strings.Join(missing, ", ")),
			rec,
			ev...)
	}
	if u.Timer == "disabled" || u.Timer == "masked" {
		return result(StatusFail,
			fmt.Sprintf("Automatic security updates are configured, but the systemd timer is %s.", u.Timer),
			"Enable the update timer (for example `systemctl enable --now apt-daily-upgrade.timer` on Debian/Ubuntu or the dnf-automatic timer on RHEL family) and verify with `systemctl list-timers`.",
			ev...)
	}
	if u.Timer != "enabled" {
		return result(StatusWarn,
			fmt.Sprintf("Automatic security updates are configured, but the systemd timer state is %s; verify that the schedule actually runs.", u.Timer),
			"Check `systemctl list-timers` and enable the appropriate unattended-upgrade timer if it is not scheduled.",
			ev...)
	}
	return result(StatusPass,
		"Automatic security updates are enabled for operating system packages, and the update timer is enabled.",
		"Keep the systemd timer enabled and plan reboots when /run/reboot-required appears. Update container images and language packages separately.",
		ev...)
}

func timerDisplay(t string) string {
	if t == "" {
		return "unknown"
	}
	return t
}
