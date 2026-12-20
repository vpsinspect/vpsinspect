package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func runSSHPasswordAuth(f facts.Facts) Result {
	if !f.SSH.Available {
		return sshUnavailable(f)
	}
	password, ok := sshSetting(f, "passwordauthentication")
	if !ok {
		return result(StatusUnknown,
			"PasswordAuthentication could not be determined from the effective SSH configuration.",
			"Check /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/ manually or run `sshd -T` as root.",
			fmt.Sprintf("effective settings source: %s", f.SSH.Source))
	}
	kbd, kbdOK := sshSetting(f, "kbdinteractiveauthentication")
	ev := []string{
		fmt.Sprintf("PasswordAuthentication %s", password),
		fmt.Sprintf("effective settings source: %s", f.SSH.Source),
	}
	if kbdOK {
		ev = append(ev, fmt.Sprintf("KbdInteractiveAuthentication %s", kbd))
	}
	ev = append(ev, f.SSH.Notes...)
	if password != "no" {
		return result(StatusFail,
			fmt.Sprintf("SSH password authentication is enabled (effective PasswordAuthentication %s).", password),
			"Disable password and keyboard-interactive logins in a first-match drop-in such as /etc/ssh/sshd_config.d/00-securemyvps.conf, run `sshd -t`, and keep an active root/sudo session open while testing key login.",
			ev...)
	}
	if kbdOK && kbd != "no" {
		return result(StatusWarn,
			"PasswordAuthentication is off, but KbdInteractiveAuthentication is enabled and may still allow PAM password-style prompts.",
			"Set KbdInteractiveAuthentication no as well, validate with `sshd -t`, and test key-only login in a second session.",
			ev...)
	}
	if !kbdOK {
		return result(StatusWarn,
			"PasswordAuthentication is off, but keyboard-interactive authentication could not be confirmed as disabled.",
			"Set KbdInteractiveAuthentication no explicitly and verify with `sshd -T`.",
			ev...)
	}
	return result(StatusPass,
		"SSH password authentication is disabled (PasswordAuthentication no and KbdInteractiveAuthentication no).",
		"",
		ev...)
}

func runSSHRootLogin(f facts.Facts) Result {
	if !f.SSH.Available {
		return sshUnavailable(f)
	}
	permit, ok := sshSetting(f, "permitrootlogin")
	if !ok {
		return result(StatusUnknown,
			"PermitRootLogin could not be determined from the effective SSH configuration.",
			"Check the effective `sshd -T` value or /etc/ssh config files manually.",
			fmt.Sprintf("effective settings source: %s", f.SSH.Source))
	}
	ev := []string{
		fmt.Sprintf("PermitRootLogin %s", permit),
		fmt.Sprintf("effective settings source: %s", f.SSH.Source),
	}
	ev = append(ev, f.SSH.Notes...)
	switch permit {
	case "no":
		return result(StatusPass,
			"Direct root SSH login is disabled (PermitRootLogin no).",
			"",
			ev...)
	case "yes":
		return result(StatusFail,
			"Direct root SSH login is allowed (PermitRootLogin yes).",
			"Set PermitRootLogin no after confirming a separate sudo user can log in with an SSH key and run sudo. Keep a second session or provider console open while testing.",
			ev...)
	case "prohibit-password", "without-password", "forced-commands-only":
		return result(StatusWarn,
			fmt.Sprintf("Root SSH login is restricted but not disabled (PermitRootLogin %s).", permit),
			"Set PermitRootLogin no and use a separate non-root sudo user with an SSH key instead.",
			ev...)
	default:
		return result(StatusUnknown,
			fmt.Sprintf("PermitRootLogin has an unrecognized value (%s).", permit),
			"Verify the effective setting with `sshd -T` and set PermitRootLogin no.",
			ev...)
	}
}

func runSSHPublicKey(f facts.Facts) Result {
	if !f.SSH.Available {
		return sshUnavailable(f)
	}
	pubkey, ok := sshSetting(f, "pubkeyauthentication")
	if !ok {
		return result(StatusUnknown,
			"PubkeyAuthentication could not be determined from the effective SSH configuration.",
			"Check the effective `sshd -T` value or /etc/ssh config files manually.",
			fmt.Sprintf("effective settings source: %s", f.SSH.Source))
	}
	if pubkey == "no" {
		return result(StatusFail,
			"SSH public-key authentication is disabled (PubkeyAuthentication no).",
			"Set PubkeyAuthentication yes, install a valid SSH public key for a non-root sudo user, and test key login before closing the current session.",
			fmt.Sprintf("PubkeyAuthentication %s", pubkey),
			fmt.Sprintf("effective settings source: %s", f.SSH.Source))
	}

	var nonRootKeys, rootKeys, unreadable, insecure []string
	var evidence []string
	for _, uk := range f.SSH.AuthorizedKeys {
		line := fmt.Sprintf("user %s: %d valid key(s) in %d file(s)", uk.User, uk.Keys, uk.Files)
		if uk.Keys > 0 {
			evidence = append(evidence, line)
		}
		if uk.Unreadable {
			unreadable = append(unreadable, uk.User)
			evidence = append(evidence, fmt.Sprintf("user %s: authorized_keys not readable without root", uk.User))
		}
		if uk.InsecurePerms {
			insecure = append(insecure, uk.User)
			evidence = append(evidence, fmt.Sprintf("user %s: authorized_keys is group/world-writable", uk.User))
		}
		if uk.Keys > 0 {
			if uk.User == "root" {
				rootKeys = append(rootKeys, uk.User)
			} else if uk.Admin || uk.Login {
				nonRootKeys = append(nonRootKeys, uk.User)
			}
		}
	}
	sort.Strings(nonRootKeys)
	sort.Strings(rootKeys)
	sort.Strings(unreadable)
	sort.Strings(insecure)
	evidence = append(evidence, fmt.Sprintf("PubkeyAuthentication %s", pubkey))
	evidence = append(evidence, fmt.Sprintf("effective settings source: %s", f.SSH.Source))
	evidence = append(evidence, f.SSH.Notes...)

	if len(nonRootKeys) > 0 {
		if len(insecure) > 0 {
			return result(StatusWarn,
				fmt.Sprintf("SSH keys are configured for non-root user(s): %s, but some authorized_keys files are group/world-writable.", strings.Join(nonRootKeys, ", ")),
				"Fix permissions: chmod 700 ~/.ssh and chmod 600 ~/.ssh/authorized_keys for each affected user.",
				evidence...)
		}
		return result(StatusPass,
			fmt.Sprintf("SSH public-key authentication is enabled and valid keys were found for non-root login user(s): %s.", strings.Join(nonRootKeys, ", ")),
			"Keep private keys off the server and consider removing unused public keys from authorized_keys.",
			evidence...)
	}
	if len(rootKeys) > 0 && len(unreadable) == 0 {
		return result(StatusWarn,
			"SSH keys were found only for root; no valid key was found for a non-root login user.",
			"Create a non-root sudo user with an SSH key, verify login and sudo in a second session, then set PermitRootLogin no.",
			evidence...)
	}
	if len(unreadable) > 0 {
		return result(StatusSkippedPrivilege,
			fmt.Sprintf("No valid SSH keys were found for non-root login users in readable files, and authorized_keys for %d user(s) could not be read without root.", len(unreadable)),
			"Run `sudo vpsinspect --json` so authorized_keys can be inspected.",
			evidence...)
	}
	return result(StatusFail,
		"Public-key authentication is enabled, but no valid SSH public keys were found in authorized_keys for login users.",
		"Install a valid SSH public key for a non-root sudo user before disabling password/root login; otherwise you could lock yourself out.",
		evidence...)
}

func runAccounts(f facts.Facts) Result {
	if !f.Users.Readable {
		ev := append([]string{}, f.Users.Notes...)
		return result(StatusSkippedPrivilege,
			"Local account information (/etc/passwd, /etc/group) is not readable.",
			"Run `sudo vpsinspect --json` to inspect sudo-capable users.",
			ev...)
	}
	ev := []string{fmt.Sprintf("non-root sudo-capable login users: %d", len(f.Users.SudoUsers))}
	if len(f.Users.SudoUsers) > 0 {
		ev = append(ev, "users: "+strings.Join(f.Users.SudoUsers, ", "))
		return result(StatusPass,
			fmt.Sprintf("Separate non-root sudo-capable login user(s) found: %s.", strings.Join(f.Users.SudoUsers, ", ")),
			"",
			ev...)
	}
	ev = append(ev, f.Users.Notes...)
	if f.Users.SudoersUnreadable {
		ev = append(ev, "/etc/sudoers or /etc/sudoers.d is not readable without root")
		return result(StatusSkippedPrivilege,
			"No sudo-group member was found, and sudoers rules could not be read without root to check direct grants.",
			"Run `sudo vpsinspect --json` to inspect /etc/sudoers and /etc/sudoers.d.",
			ev...)
	}
	return result(StatusFail,
		"No separate non-root sudo-capable login user was found.",
		"Create a non-root user, add it to the sudo (or wheel) group, install a validated SSH public key, and test login plus `sudo -v` before disabling root SSH login.",
		ev...)
}
