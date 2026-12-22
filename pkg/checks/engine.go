// Package checks contains the read-only audit rules evaluated against facts.
package checks

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// Status is the outcome of a single check.
type Status string

const (
	StatusPass             Status = "PASS"
	StatusFail             Status = "FAIL"
	StatusWarn             Status = "WARN"
	StatusNotApplicable    Status = "NOT_APPLICABLE"
	StatusSkippedPrivilege Status = "SKIPPED_PRIVILEGE"
	StatusUnknown          Status = "UNKNOWN"
)

// Result is the user-facing outcome of one check.
type Result struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Category       string   `json:"category"`
	Weight         int      `json:"weight"`
	Status         Status   `json:"status"`
	Critical       bool     `json:"critical,omitempty"`
	Summary        string   `json:"summary"`
	Evidence       []string `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
}

// Definition describes a static rule and how to evaluate it.
type Definition struct {
	ID       string
	Title    string
	Category string
	Weight   int
	Run      func(facts.Facts) Result
}

// All returns the registered checks in stable ID order.
func All() []Definition {
	defs := []Definition{
		{
			ID:       "VPS-ACC-001",
			Title:    "Separate non-root sudo user exists",
			Category: "accounts",
			Weight:   10,
			Run:      runAccounts,
		},
		{
			ID:       "VPS-FW-001",
			Title:    "Inbound default-deny firewall with IPv4 and IPv6",
			Category: "firewall",
			Weight:   15,
			Run:      runFirewallDefaultDeny,
		},
		{
			ID:       "VPS-FW-002",
			Title:    "Docker published ports do not bypass the firewall",
			Category: "firewall",
			Weight:   10,
			Run:      runDockerFirewall,
		},
		{
			ID:       "VPS-SSH-001",
			Title:    "SSH public-key authentication in use",
			Category: "ssh",
			Weight:   10,
			Run:      runSSHPublicKey,
		},
		{
			ID:       "VPS-SSH-002",
			Title:    "SSH password authentication disabled",
			Category: "ssh",
			Weight:   15,
			Run:      runSSHPasswordAuth,
		},
		{
			ID:       "VPS-SSH-003",
			Title:    "Direct root SSH login disabled",
			Category: "ssh",
			Weight:   10,
			Run:      runSSHRootLogin,
		},
		{
			ID:       "VPS-SVC-001",
			Title:    "Databases, caches, and admin panels not publicly exposed",
			Category: "services",
			Weight:   15,
			Run:      runSensitiveServices,
		},
		{
			ID:       "VPS-UPD-001",
			Title:    "Automatic security updates enabled",
			Category: "updates",
			Weight:   10,
			Run:      runUpdates,
		},
		{
			ID:       "VPS-WEB-001",
			Title:    "Web traffic protected behind Cloudflare",
			Category: "web",
			Weight:   10,
			Run:      runWebCloudflare,
		},
		{
			ID:       "VPS-DRK-001",
			Title:    "Docker host-escape risks contained",
			Category: "docker",
			Weight:   10,
			Run:      runDockerEscapeRisks,
		},
		{
			ID:       "VPS-BF-001",
			Title:    "SSH brute-force protection active",
			Category: "auth",
			Weight:   10,
			Run:      runBruteforceProtection,
		},
		{
			ID:       "VPS-DRF-001",
			Title:    "No drift since saved baseline",
			Category: "monitoring",
			Weight:   5,
			Run:      runDriftBaseline,
		},
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].ID < defs[j].ID })
	return defs
}

// Evaluate runs every registered check against facts.
func Evaluate(f facts.Facts) []Result {
	defs := All()
	out := make([]Result, 0, len(defs))
	for _, def := range defs {
		res := def.Run(f)
		res.ID = def.ID
		res.Title = def.Title
		res.Category = def.Category
		res.Weight = def.Weight
		if res.Evidence == nil {
			res.Evidence = []string{}
		}
		out = append(out, res)
	}
	return out
}

// Summary aggregates check results into an honest weighted score.
type Summary struct {
	Score         int    `json:"score"`
	Grade         string `json:"grade"`
	Passed        int    `json:"passed"`
	Warnings      int    `json:"warnings"`
	Failed        int    `json:"failed"`
	NotApplicable int    `json:"not_applicable"`
	Skipped       int    `json:"skipped"`
	Unknown       int    `json:"unknown"`
	Total         int    `json:"total"`
	ScoreCapped   bool   `json:"score_capped,omitempty"`
	CapReason     string `json:"cap_reason,omitempty"`
	Note          string `json:"note,omitempty"`
}

// Summarize computes counts, weighted score, grade, and critical score caps.
func Summarize(results []Result) Summary {
	var s Summary
	s.Total = len(results)
	applicableWeight := 0.0
	earned := 0.0
	sshPasswordFail := false
	sshRootFail := false
	criticalFail := false
	for _, r := range results {
		switch r.Status {
		case StatusPass:
			s.Passed++
			applicableWeight += float64(r.Weight)
			earned += float64(r.Weight)
		case StatusWarn:
			s.Warnings++
			applicableWeight += float64(r.Weight)
			earned += float64(r.Weight) * 0.5
		case StatusFail:
			s.Failed++
			applicableWeight += float64(r.Weight)
			if r.Critical {
				criticalFail = true
			}
			if r.ID == "VPS-SSH-002" {
				sshPasswordFail = true
			}
			if r.ID == "VPS-SSH-003" {
				sshRootFail = true
			}
		case StatusNotApplicable:
			s.NotApplicable++
		case StatusSkippedPrivilege:
			s.Skipped++
		case StatusUnknown:
			s.Unknown++
		}
	}
	if s.Skipped > 0 || s.Unknown > 0 {
		s.Note = "Skipped and unknown checks are excluded from the score so missing data cannot inflate it"
	}
	if applicableWeight > 0 {
		s.Score = int(math.Round(100 * earned / applicableWeight))
	} else {
		s.Score = 0
	}
	if criticalFail && s.Score > 49 {
		s.Score = 49
		s.ScoreCapped = true
		s.CapReason = "a sensitive service is exposed to the public internet"
	} else if sshPasswordFail && sshRootFail && s.Score > 65 {
		s.Score = 65
		s.ScoreCapped = true
		s.CapReason = "SSH root login with password authentication appears allowed"
	} else if (s.Skipped > 0 || s.Unknown > 0) && s.Score > 89 {
		s.Score = 89
		s.ScoreCapped = true
		s.CapReason = "some checks were skipped or unknown, so the score covers only evaluated checks"
	}
	s.Grade = gradeFor(s.Score, applicableWeight == 0)
	return s
}

func gradeFor(score int, noData bool) string {
	if noData {
		return "N/A"
	}
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func result(status Status, summary, recommendation string, evidence ...string) Result {
	if evidence == nil {
		evidence = []string{}
	}
	return Result{
		Status:         status,
		Summary:        summary,
		Evidence:       evidence,
		Recommendation: recommendation,
	}
}

func sshUnavailable(f facts.Facts) Result {
	if f.SSH.PrivilegeDenied {
		return result(StatusSkippedPrivilege,
			"SSH configuration is not readable without root; run the audit as root to check this.",
			"Run `sudo vpsinspect --json` so /etc/ssh and authorized_keys can be inspected.")
	}
	return result(StatusUnknown,
		"SSH configuration could not be collected on this system.",
		"Confirm an OpenSSH server is installed and /etc/ssh/sshd_config exists.")
}

func sshSetting(f facts.Facts, key string) (string, bool) {
	if !f.SSH.Available {
		return "", false
	}
	v, ok := f.SSH.Settings[key]
	if !ok || v == "" {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(v)), true
}

func policyDenies(policy string) bool {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "drop", "reject", "deny":
		return true
	default:
		return false
	}
}

func testPublicAddr(family string) string {
	if family == "ipv6" {
		return "2001:db8::10"
	}
	return "198.51.100.10"
}

func shortList(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(items[:max], "; "), len(items)-max)
}
