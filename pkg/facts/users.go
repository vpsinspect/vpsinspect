package facts

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// UserKeys summarizes authorized_keys found for a login or admin user.
// Key material is never included in facts.
type UserKeys struct {
	User          string `json:"user"`
	Admin         bool   `json:"admin,omitempty"`
	Login         bool   `json:"login,omitempty"`
	Keys          int    `json:"keys"`
	Files         int    `json:"files"`
	Unreadable    bool   `json:"unreadable,omitempty"`
	InsecurePerms bool   `json:"insecure_permissions,omitempty"`
}

// UsersFacts holds local account and sudo-capability facts.
type UsersFacts struct {
	Readable          bool     `json:"readable"`
	SudoUsers         []string `json:"sudo_users"`
	SudoersUnreadable bool     `json:"sudoers_unreadable,omitempty"`
	Notes             []string `json:"notes,omitempty"`
}

type userAccount struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
	Login bool
	Sudo  bool
}

var nologinShells = map[string]bool{
	"false": true, "nologin": true, "sync": true, "shutdown": true, "halt": true,
}

func isLoginShell(shell string) bool {
	if shell == "" {
		return false
	}
	base := filepath.Base(shell)
	return !nologinShells[base]
}

// parsePasswd parses /etc/passwd content into accounts.
func parsePasswd(text string) []userAccount {
	var out []userAccount
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		gid, err := strconv.Atoi(fields[3])
		if err != nil {
			gid = 0
		}
		out = append(out, userAccount{
			Name:  fields[0],
			UID:   uid,
			GID:   gid,
			Home:  fields[5],
			Shell: fields[6],
			Login: isLoginShell(fields[6]),
		})
	}
	return out
}

// parseGroupMembers returns group name -> member usernames.
func parseGroupMembers(text string) map[string][]string {
	out := make(map[string][]string)
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		if fields[3] == "" {
			out[name] = nil
			continue
		}
		members := strings.Split(fields[3], ",")
		for i := range members {
			members[i] = strings.TrimSpace(members[i])
		}
		out[name] = members
	}
	return out
}

var sudoGroupNames = map[string]bool{"sudo": true, "wheel": true, "admin": true}

// parseSudoers extracts direct user and %group grants from sudoers text.
func parseSudoers(text string) (users []string, groups []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments unless escaped (a simple, conservative rule).
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "Defaults") || strings.HasPrefix(line, "User_Alias") ||
			strings.HasPrefix(line, "Runas_Alias") || strings.HasPrefix(line, "Host_Alias") ||
			strings.HasPrefix(line, "Cmnd_Alias") || strings.HasPrefix(line, "Cmd_Alias") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		subject := fields[0]
		if strings.HasPrefix(subject, "%") {
			if len(subject) > 1 {
				groups = append(groups, subject[1:])
			}
			continue
		}
		// User specs may be comma-separated.
		for _, u := range strings.Split(subject, ",") {
			u = strings.TrimSpace(u)
			if u != "" && !strings.HasPrefix(u, "#") {
				users = append(users, u)
			}
		}
	}
	return users, groups
}

// collectUsers reads account, group, and sudoers data. Accounting data is
// world-readable on normal Linux systems; sudoers is often root-only, which is
// tracked so checks can report a privilege skip instead of a false failure.
func collectUsers(root string) (UsersFacts, []userAccount) {
	var factsOut UsersFacts
	factsOut.SudoUsers = []string{}

	passwdData, err := readSystemFile(root, "/etc/passwd")
	if err != nil {
		factsOut.Readable = false
		factsOut.Notes = append(factsOut.Notes, "cannot read /etc/passwd")
		return factsOut, nil
	}
	accounts := parsePasswd(string(passwdData))
	factsOut.Readable = true

	groupData, err := readSystemFile(root, "/etc/group")
	groups := map[string][]string{}
	if err == nil {
		groups = parseGroupMembers(string(groupData))
	}

	sudoNames := map[string]bool{}
	for groupName := range sudoGroupNames {
		for _, member := range groups[groupName] {
			sudoNames[member] = true
		}
	}

	directUsers, directGroups := readSudoers(root, &factsOut)
	for _, u := range directUsers {
		sudoNames[u] = true
	}
	for _, g := range directGroups {
		for _, member := range groups[g] {
			sudoNames[member] = true
		}
	}

	byName := map[string]int{}
	for i, acct := range accounts {
		byName[acct.Name] = i
	}
	for name := range sudoNames {
		i, ok := byName[name]
		if !ok {
			continue
		}
		acct := &accounts[i]
		// Only non-root users with a usable login shell count as an alternative
		// administrative account.
		if acct.UID == 0 || acct.UID >= 65534 || !acct.Login {
			continue
		}
		acct.Sudo = true
	}
	for i := range accounts {
		if accounts[i].Sudo {
			factsOut.SudoUsers = append(factsOut.SudoUsers, accounts[i].Name)
		}
	}
	sort.Strings(factsOut.SudoUsers)
	return factsOut, accounts
}

func readSudoers(root string, out *UsersFacts) (users []string, groups []string) {
	seen := map[string]bool{}
	var userSet, groupSet []string
	addUsers := func(u []string) {
		for _, name := range u {
			if !seen["u:"+name] {
				seen["u:"+name] = true
				userSet = append(userSet, name)
			}
		}
	}
	addGroups := func(g []string) {
		for _, name := range g {
			if !seen["g:"+name] {
				seen["g:"+name] = true
				groupSet = append(groupSet, name)
			}
		}
	}

	var parseFile func(abs string)
	parseFile = func(abs string) {
		data, err := readSystemFile(root, abs)
		if err != nil {
			if isPermission(err) || errorsIsNotExist(err) {
				if isPermission(err) {
					out.SudoersUnreadable = true
				}
				return
			}
			return
		}
		u, g := parseSudoers(string(data))
		addUsers(u)
		addGroups(g)
		// Follow #includedir inside a readable sudoers file.
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#includedir") || strings.HasPrefix(line, "@includedir") {
				dir := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "#includedir"), "@includedir"))
				if dir == "" {
					continue
				}
				entries, err := os.ReadDir(rootJoin(root, dir))
				if err != nil {
					if isPermission(err) {
						out.SudoersUnreadable = true
					}
					continue
				}
				for _, e := range entries {
					if e.IsDir() || strings.ContainsAny(e.Name(), ".~") {
						continue
					}
					parseFile(filepath.Join(dir, e.Name()))
				}
			}
		}
	}

	parseFile("/etc/sudoers")
	entries, err := os.ReadDir(rootJoin(root, "/etc/sudoers.d"))
	if err != nil {
		if isPermission(err) {
			out.SudoersUnreadable = true
		}
	} else {
		for _, e := range entries {
			if e.IsDir() || strings.ContainsAny(e.Name(), ".~") {
				continue
			}
			parseFile(filepath.Join("/etc/sudoers.d", e.Name()))
		}
	}
	return userSet, groupSet
}

func errorsIsNotExist(err error) bool {
	return os.IsNotExist(err)
}
