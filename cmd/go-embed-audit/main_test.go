package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func project(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":         "module example.com/p\n\ngo 1.22\n",
		"p.go":           "package p\n\nimport \"embed\"\n\n//go:embed web\nvar Web embed.FS\n",
		"web/index.html": "<p>hi</p>",
		"web/.env":       "TOKEN=1",
	}
	if cfg != "" {
		files[".go-embed-audit.yaml"] = cfg
	}
	for n, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(n))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func cli(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := run(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestScanDefaultsToReportOnly(t *testing.T) {
	dir := project(t, "")
	code, out, errOut := cli("scan", "-C", dir, "-context", "linux/amd64")
	if code != 0 || !strings.Contains(out, "web/index.html") || errOut != "" {
		t.Fatalf("code=%d out=%s err=%s", code, out, errOut)
	}
	// .env is hidden and therefore not embedded by a plain directory pattern.
	if strings.Contains(out, "web/.env") {
		t.Fatal(out)
	}
}

func TestConfigFailOnAndFormats(t *testing.T) {
	dir := project(t, "version: 1\ncontexts: [{goos: linux, goarch: amd64}]\npolicy:\n  deny: ['web/*.html']\nfailOn: error\n")
	code, out, _ := cli("scan", "-C", dir, "-format", "json")
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
	var rep struct{ Diagnostics []struct{ RuleID string } }
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Diagnostics[0].RuleID != "GEA001" {
		t.Fatalf("%v %s", err, out)
	}
	sarif := filepath.Join(t.TempDir(), "r.sarif")
	if code, _, _ := cli("scan", "-C", dir, "-format", "sarif", "-o", sarif, "-fail-on", "none"); code != 0 {
		t.Fatalf("code=%d", code)
	}
	b, _ := os.ReadFile(sarif)
	if !strings.Contains(string(b), `"version": "2.1.0"`) {
		t.Fatal(string(b))
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"scan", "-format", "xml", "-C", project(t, "")}, {"scan", "-context", "linux"}, {"scan", "-config", "missing.yaml"}} {
		if code, _, _ := cli(args...); code != 2 {
			t.Errorf("%v: code=%d", args, code)
		}
	}
	if code, out, _ := cli("version"); code != 0 || out != "dev\n" {
		t.Fatal(out)
	}
}
