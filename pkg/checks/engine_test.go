package checks

import (
	"testing"
)

func TestAllChecksRegisteredAndSorted(t *testing.T) {
	defs := All()
	wantIDs := []string{
		"VPS-ACC-001", "VPS-BF-001", "VPS-DRF-001", "VPS-DRK-001", "VPS-FW-001", "VPS-FW-002",
		"VPS-SSH-001", "VPS-SSH-002", "VPS-SSH-003", "VPS-SVC-001", "VPS-UPD-001", "VPS-WEB-001",
	}
	if len(defs) != len(wantIDs) {
		t.Fatalf("got %d checks, want %d", len(defs), len(wantIDs))
	}
	for i, def := range defs {
		if def.ID != wantIDs[i] {
			t.Fatalf("check %d: got ID %s want %s (not sorted?)", i, def.ID, wantIDs[i])
		}
		if def.Title == "" || def.Category == "" || def.Weight <= 0 || def.Run == nil {
			t.Fatalf("incomplete definition: %+v", def)
		}
	}
}

func TestEvaluateGoodFacts(t *testing.T) {
	results := Evaluate(goodFacts())
	wantStatus := map[string]Status{
		"VPS-ACC-001": StatusPass,
		"VPS-BF-001":  StatusPass,
		"VPS-DRF-001": StatusNotApplicable,
		"VPS-DRK-001": StatusNotApplicable,
		"VPS-FW-001":  StatusPass,
		"VPS-FW-002":  StatusNotApplicable,
		"VPS-SSH-001": StatusPass,
		"VPS-SSH-002": StatusPass,
		"VPS-SSH-003": StatusPass,
		"VPS-SVC-001": StatusPass,
		"VPS-UPD-001": StatusPass,
		"VPS-WEB-001": StatusNotApplicable,
	}
	if len(results) != len(wantStatus) {
		t.Fatalf("got %d results", len(results))
	}
	for _, r := range results {
		if r.Status != wantStatus[r.ID] {
			t.Errorf("%s: got %s want %s (%s)", r.ID, r.Status, wantStatus[r.ID], r.Summary)
		}
		if r.Evidence == nil {
			t.Errorf("%s: evidence must be non-nil for JSON output", r.ID)
		}
		if r.Title == "" || r.Category == "" || r.Weight <= 0 {
			t.Errorf("%s: missing metadata: %+v", r.ID, r)
		}
	}
	s := Summarize(results)
	if s.Total != 12 || s.Passed != 8 || s.NotApplicable != 4 || s.Score != 100 || s.Grade != "A" || s.ScoreCapped {
		t.Fatalf("unexpected summary: %+v", s)
	}
}

func TestSummarizeScoringAndCaps(t *testing.T) {
	allPass := []Result{
		{ID: "A", Weight: 10, Status: StatusPass},
		{ID: "B", Weight: 15, Status: StatusPass},
	}
	if s := Summarize(allPass); s.Score != 100 || s.Grade != "A" || s.ScoreCapped {
		t.Fatalf("all pass: %+v", s)
	}

	mixed := []Result{
		{ID: "A", Weight: 10, Status: StatusWarn},
		{ID: "B", Weight: 10, Status: StatusPass},
	}
	if s := Summarize(mixed); s.Score != 75 || s.Grade != "C" || s.Warnings != 1 {
		t.Fatalf("warn half weight: %+v", s)
	}

	skipped := []Result{
		{ID: "A", Weight: 10, Status: StatusPass},
		{ID: "B", Weight: 15, Status: StatusSkippedPrivilege},
	}
	s := Summarize(skipped)
	if s.Score != 89 || s.Grade != "B" || !s.ScoreCapped || s.Skipped != 1 || s.CapReason == "" || s.Note == "" {
		t.Fatalf("skipped cap: %+v", s)
	}
	unknown := []Result{
		{ID: "A", Weight: 10, Status: StatusPass},
		{ID: "B", Weight: 15, Status: StatusUnknown},
	}
	if s := Summarize(unknown); s.Score != 89 || s.Unknown != 1 || !s.ScoreCapped {
		t.Fatalf("unknown cap: %+v", s)
	}

	critical := []Result{
		{ID: "A", Weight: 55, Status: StatusPass},
		{ID: "B", Weight: 15, Status: StatusFail, Critical: true},
	}
	s = Summarize(critical)
	if s.Score != 49 || s.Grade != "F" || !s.ScoreCapped || s.Failed != 1 {
		t.Fatalf("critical cap: %+v", s)
	}

	sshBoth := []Result{
		{ID: "P1", Weight: 70, Status: StatusPass},
		{ID: "VPS-SSH-002", Weight: 15, Status: StatusFail},
		{ID: "VPS-SSH-003", Weight: 10, Status: StatusFail},
	}
	s = Summarize(sshBoth)
	if s.Score != 65 || s.Grade != "D" || !s.ScoreCapped {
		t.Fatalf("ssh cap: %+v", s)
	}
	sshOne := []Result{
		{ID: "P1", Weight: 70, Status: StatusPass},
		{ID: "VPS-SSH-002", Weight: 15, Status: StatusFail},
	}
	s = Summarize(sshOne)
	if s.Score != 82 || s.ScoreCapped {
		t.Fatalf("single ssh failure should not trigger cap: %+v", s)
	}

	noData := []Result{
		{ID: "A", Weight: 10, Status: StatusSkippedPrivilege},
		{ID: "B", Weight: 15, Status: StatusNotApplicable},
	}
	s = Summarize(noData)
	if s.Score != 0 || s.Grade != "N/A" || s.NotApplicable != 1 || s.Skipped != 1 {
		t.Fatalf("no data: %+v", s)
	}
}

func TestGradeThresholds(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{100, "A"}, {90, "A"}, {89, "B"}, {80, "B"}, {79, "C"}, {70, "C"},
		{69, "D"}, {60, "D"}, {59, "F"}, {0, "F"},
	}
	for _, tc := range cases {
		if got := gradeFor(tc.score, false); got != tc.want {
			t.Errorf("score %d: got %s want %s", tc.score, got, tc.want)
		}
	}
	if got := gradeFor(100, true); got != "N/A" {
		t.Errorf("no-data grade: %s", got)
	}
}

func TestCloudflareRanges(t *testing.T) {
	if len(cloudflarePrefixes) != len(cloudflareCIDRs) || len(cloudflarePrefixes) == 0 {
		t.Fatalf("parsed %d prefixes from %d CIDRs", len(cloudflarePrefixes), len(cloudflareCIDRs))
	}
	has4, has6 := false, false
	for _, p := range cloudflarePrefixes {
		if !p.IsValid() {
			t.Fatalf("invalid prefix %s", p)
		}
		if p.Addr().Is4() {
			has4 = true
		}
		if p.Addr().Is6() {
			has6 = true
		}
	}
	if !has4 || !has6 {
		t.Fatal("embedded list must contain IPv4 and IPv6 ranges")
	}
	trues := []string{"104.16.0.1", "173.245.48.10", "2606:4700:4700::1111", "2400:cb00::1", "::ffff:104.16.0.1"}
	for _, s := range trues {
		if !IsCloudflareAddr(mustParseAddr(s)) {
			t.Errorf("%s should be Cloudflare", s)
		}
	}
	falses := []string{"198.51.100.10", "8.8.8.8", "2001:db8::10", "127.0.0.1", "::1"}
	for _, s := range falses {
		if IsCloudflareAddr(mustParseAddr(s)) {
			t.Errorf("%s should not be Cloudflare", s)
		}
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		if !IsCloudflareAddr(mustParseAddr(cloudflareSampleAddr(family))) {
			t.Errorf("sample addr for %s must be in embedded list", family)
		}
	}
	if CloudflareListDate == "" {
		t.Fatal("Cloudflare list date must be documented")
	}
}
