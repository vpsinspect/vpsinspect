package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/report"
)

func TestMainVersionJSON(t *testing.T) {
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"vpsinspect", "--json"}

	oldOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	main()
	_ = w.Close()
	os.Stdout = oldOut

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if out == "" || out[0] != '{' {
		t.Fatalf("expected JSON object, got %q", out)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"facts"`)) {
		t.Fatalf("expected facts in JSON, got %q", out)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"checks"`)) || !bytes.Contains(buf.Bytes(), []byte(`"summary"`)) {
		t.Fatalf("expected checks and summary in JSON, got %q", out)
	}
}

func TestRenderText(t *testing.T) {
	f := facts.Facts{
		OS:   facts.OSInfo{ID: "ubuntu", PrettyName: "Ubuntu 24.04 LTS"},
		Host: facts.HostInfo{Hostname: "test-host", EffectiveUID: 1000, Root: false},
	}
	results := checks.Evaluate(f)
	summary := checks.Summarize(results)

	oldOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	report.Render(os.Stdout, f, results, summary, report.Options{Plain: true})
	_ = w.Close()
	os.Stdout = oldOut

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	out := buf.String()
	for _, want := range []string{"test-host", "Ubuntu 24.04 LTS", "Privilege: non-root", "Score:", "Read-only audit: no changes were made to this system."} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output:\n%s", want, out)
		}
	}
}
