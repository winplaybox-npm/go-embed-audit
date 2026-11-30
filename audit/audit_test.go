package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const mainGo = `package fx

import "embed"

//go:embed static
var Static embed.FS

//go:embed all:assets
var Assets embed.FS

//go:embed "config/*.json"
var Config embed.FS
`

func fixture(t *testing.T) string {
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod":              "module example.com/fx\n\ngo 1.22\n",
		"fx.go":               mainGo,
		"linux.go":            "//go:build linux\n\npackage fx\n\nimport _ \"embed\"\n\n//go:embed linux.txt\nvar Linux string\n",
		"pro.go":              "//go:build pro\n\npackage fx\n\nimport _ \"embed\"\n\n//go:embed pro.txt\nvar Pro string\n",
		"fx_test.go":          "package fx\n\nimport _ \"embed\"\n\n//go:embed testdata/golden.txt\nvar golden string\n",
		"static/index.html":   "<h1>hi</h1>",
		"static/server.pem":   "-----BEGIN CERT-----",
		"static/.hidden":      "x",
		"static/_draft.html":  "x",
		"static/css/site.css": "body{}",
		"assets/.keep":        "",
		"assets/logo.svg":     strings.Repeat("a", 2048),
		"config/app.json":     "{}",
		"config/notes.txt":    "not embedded",
		"linux.txt":           "linux",
		"pro.txt":             "pro",
		"testdata/golden.txt": "golden",
	})
	return root
}

func analyze(t *testing.T, cfg Config) Report {
	t.Helper()
	cfg.Version = ConfigVersion
	r, err := Analyze(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func paths(r Report) []string {
	var out []string
	for _, f := range r.Files {
		out = append(out, f.Path)
	}
	return out
}

func ids(r Report) []string {
	var out []string
	for _, d := range r.Diagnostics {
		out = append(out, d.RuleID+":"+d.Path)
	}
	return out
}

var linux = BuildContext{GOOS: "linux", GOARCH: "amd64"}
var windows = BuildContext{GOOS: "windows", GOARCH: "arm64"}

func TestFileSetMatchesToolchainSemantics(t *testing.T) {
	r := analyze(t, Config{Dir: fixture(t), Contexts: []BuildContext{linux}, Policy: Policy{SensitiveNames: new(bool)}})
	want := []string{"assets/.keep", "assets/logo.svg", "config/app.json", "linux.txt", "static/css/site.css", "static/index.html", "static/server.pem"}
	if got := paths(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	if len(r.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics %v", r.Diagnostics)
	}
	f := r.Files[5]
	if f.Directive != "fx.go" || f.Line != 5 || !reflect.DeepEqual(f.Patterns, []string{"static"}) || f.Size != 11 || f.Package != "example.com/fx" {
		t.Fatalf("attribution = %+v", f)
	}
	if r.Files[0].Patterns[0] != "all:assets" {
		t.Fatalf("all: pattern not attributed: %+v", r.Files[0])
	}
	d := r.Contexts[0].Packages[0].Directives
	if len(d) != 4 || d[2].Patterns[0] != "config/*.json" {
		t.Fatalf("directives = %+v", d)
	}
}

func TestBuildContextsAndTags(t *testing.T) {
	pro := BuildContext{GOOS: "windows", GOARCH: "arm64", Tags: []string{"pro"}}
	r := analyze(t, Config{Dir: fixture(t), Contexts: []BuildContext{linux, windows, pro}, Policy: Policy{SensitiveNames: new(bool)}})
	got := ids(r)
	want := []string{"GEA008:linux.txt", "GEA008:pro.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnostics = %v", got)
	}
	if r.Diagnostics[1].Message != "pro.txt is embedded only in windows/arm64,pro" {
		t.Fatal(r.Diagnostics[1].Message)
	}
	for _, f := range r.Files {
		if f.Path == "config/app.json" && len(f.Contexts) != 3 {
			t.Fatalf("contexts = %v", f.Contexts)
		}
	}
}

func TestPolicy(t *testing.T) {
	root := fixture(t)
	r := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, Policy: Policy{
		Deny:         []string{"**/*.html"},
		Allow:        []string{"static/**", "assets/*"},
		MaxFileBytes: 1024,
		Rules:        map[string]Severity{"not-allowlisted": SeverityWarning},
	}})
	want := []string{"GEA001:static/index.html", "GEA002:static/server.pem", "GEA003:assets/logo.svg", "GEA004:config/app.json", "GEA004:linux.txt"}
	if got := ids(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnostics = %v", got)
	}
	d := r.Diagnostics[0]
	if d.File != "fx.go" || d.Line != 5 || d.Severity != SeverityError || d.Rule != "denied-path" {
		t.Fatalf("diag = %+v", d)
	}
	if r.Diagnostics[3].Severity != SeverityWarning {
		t.Fatal("severity override ignored")
	}
	if !r.Failed(SeverityError) || r.Failed(SeverityNone) || r.Failed("") {
		t.Fatal("Failed threshold wrong")
	}
	off := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, Policy: Policy{Rules: map[string]Severity{"GEA002": SeverityOff}}})
	if len(off.Diagnostics) != 0 {
		t.Fatal("rule not disabled")
	}
}

func TestBaselineAndTests(t *testing.T) {
	root := fixture(t)
	first := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}})
	var buf bytes.Buffer
	if err := WriteJSON(&buf, first); err != nil {
		t.Fatal(err)
	}
	write(t, root, map[string]string{"baseline.json": buf.String(), "static/new.txt": "new"})
	r := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, Baseline: "baseline.json", IncludeTests: true, Policy: Policy{SensitiveNames: new(bool)}})
	want := []string{"GEA005:static/new.txt", "GEA005:testdata/golden.txt"}
	if got := ids(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnostics = %v", got)
	}
	for _, f := range r.Files {
		if f.Path == "testdata/golden.txt" && (f.Scope != "test" || f.Directive != "fx_test.go") {
			t.Fatalf("test embed = %+v", f)
		}
	}
}

func TestErrorsAreDiagnostics(t *testing.T) {
	root := fixture(t)
	write(t, root, map[string]string{"bad/bad.go": "package bad\n\nimport _ \"embed\"\n\n//go:embed missing*\nvar X string\n"})
	r := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux, {GOOS: "plan10", GOARCH: "z80"}}, Policy: Policy{SensitiveNames: new(bool)}})
	got := ids(r)
	if !reflect.DeepEqual(got, []string{"GEA007:", "GEA009:"}) {
		t.Fatalf("diagnostics = %v", got)
	}
	d := r.Diagnostics[0]
	if d.Package != "example.com/fx/bad" || d.File != "bad/bad.go" || d.Line != 5 || !strings.Contains(d.Message, "no matching files") {
		t.Fatalf("package error = %+v", d)
	}
	if r.Diagnostics[1].Context != "plan10/z80" {
		t.Fatal(r.Diagnostics[1])
	}
}

func TestHashInspectorLimitsAndDeterminism(t *testing.T) {
	root := fixture(t)
	var seen []string
	c2 := Config{Dir: root, Contexts: []BuildContext{linux}, Hash: true, MaxReadBytes: 1024, Policy: Policy{SensitiveNames: new(bool)},
		Inspector: func(_ context.Context, f EmbeddedFile, r io.Reader) ([]Diagnostic, error) {
			seen = append(seen, f.Path)
			b, _ := io.ReadAll(r)
			if bytes.Contains(b, []byte("BEGIN")) {
				return []Diagnostic{{Message: "looks like PEM"}}, nil
			}
			return nil, nil
		}}
	r1 := analyze(t, c2)
	if got := ids(r1); !reflect.DeepEqual(got, []string{"GEA010:assets/logo.svg", "GEA011:static/server.pem"}) {
		t.Fatalf("diagnostics = %v", got)
	}
	if r1.Files[2].SHA256 != "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Fatalf("hash = %s", r1.Files[2].SHA256)
	}
	if len(seen) != 6 {
		t.Fatalf("inspected %v", seen)
	}
	seen = nil
	r2 := analyze(t, c2)
	j1, _ := json.Marshal(r1)
	j2, _ := json.Marshal(r2)
	if !bytes.Equal(j1, j2) {
		t.Fatal("report not deterministic")
	}
	lim := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, MaxFiles: 2, Policy: Policy{SensitiveNames: new(bool)}})
	if len(lim.Files) != 2 || lim.Diagnostics[0].RuleID != "GEA010" {
		t.Fatalf("limit = %v %v", paths(lim), ids(lim))
	}
}

func TestWorkspaceAndModules(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.work":      "go 1.22\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod":     "module example.com/a\n\ngo 1.22\n",
		"a/a.go":       "package a\n\nimport _ \"embed\"\n\n//go:embed a.txt\nvar A string\n",
		"a/a.txt":      "a",
		"b/go.mod":     "module example.com/b\n\ngo 1.22\n",
		"b/b.go":       "package b\n\nimport _ \"embed\"\n\n//go:embed b.txt\nvar B string\n",
		"b/b.txt":      "b",
		"other/go.mod": "module example.com/other\n\ngo 1.22\n",
		"other/o.go":   "package o\n\nimport _ \"embed\"\n\n//go:embed o.txt\nvar O string\n",
		"other/o.txt":  "o",
	})
	r := analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, Modules: []string{"a", "b"}})
	if got := paths(r); !reflect.DeepEqual(got, []string{"a/a.txt", "b/b.txt"}) {
		t.Fatalf("workspace files = %v", got)
	}
	os.Remove(filepath.Join(root, "go.work"))
	r = analyze(t, Config{Dir: root, Contexts: []BuildContext{linux}, Modules: []string{"a", "other"}})
	if got := paths(r); !reflect.DeepEqual(got, []string{"a/a.txt", "other/o.txt"}) {
		t.Fatalf("multi-module files = %v", got)
	}
}

func TestSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	write(t, outside, map[string]string{"x": "x"})
	write(t, root, map[string]string{"x": "x"})
	if !within(filepath.Join(root, "x"), root) {
		t.Fatal("inside path reported as escape")
	}
	if within(filepath.Join(root, "link", "x"), root) {
		t.Fatal("escape not detected")
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Analyze(ctx, Config{Version: 1, Dir: fixture(t)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestConfig(t *testing.T) {
	c, err := ParseConfig([]byte("version: 1\ncontexts:\n  - {goos: linux, goarch: arm64, tags: [prod]}\npolicy:\n  deny: ['**/.env*']\n  maxFileBytes: 10\nfailOn: warning\n"))
	if err != nil || c.Contexts[0].String() != "linux/arm64,prod" || c.FailOn != SeverityWarning {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"version: 2\n", "version: 1\nunknown: x\n", "version: 1\npolicy: {rules: {nope: error}}\n", "version: 1\nfailOn: loud\n", "version: 1\npolicy: {deny: ['[']}\n", ""} {
		if _, err := ParseConfig([]byte(bad)); !errors.Is(err, ErrConfig) {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
	bc, err := ParseBuildContext("darwin/arm64,a,cgo")
	if err != nil || !bc.CGO || bc.Tags[0] != "a" {
		t.Fatal(bc, err)
	}
	if _, err := ParseBuildContext("linux"); err == nil {
		t.Fatal("want error")
	}
}

func TestGlobAndPatterns(t *testing.T) {
	cases := []struct {
		g, n string
		ok   bool
	}{
		{"**/*.pem", "a/b/c.pem", true}, {"**/*.pem", "c.pem", true}, {"*.pem", "deep/x.pem", true},
		{"static/**", "static/a/b", true}, {"static/*", "static/a/b", false}, {"a/**/z", "a/z", true},
	}
	for _, c := range cases {
		if MatchGlob(c.g, c.n) != c.ok {
			t.Errorf("MatchGlob(%q,%q) != %v", c.g, c.n, c.ok)
		}
	}
	if got := splitPatterns(` a "b c" ` + "`d`"); !reflect.DeepEqual(got, []string{"a", "b c", "d"}) {
		t.Fatal(got)
	}
	if !embedPatternMatches("all:assets", "assets/x/.y") || embedPatternMatches("static", "staticx") {
		t.Fatal("embedPatternMatches")
	}
	if !sensitiveName("x/ID_RSA", nil) || sensitiveName("x/readme.md", nil) || !sensitiveName("x/prod.secret", []string{"*.secret"}) {
		t.Fatal("sensitiveName")
	}
}

func TestFormats(t *testing.T) {
	r := analyze(t, Config{Dir: fixture(t), Contexts: []BuildContext{linux}, Policy: Policy{Deny: []string{"*.html"}}})
	var text, sarif bytes.Buffer
	if err := WriteText(&text, r); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"context linux/amd64", "fx.go:5 //go:embed static", "ERROR   GEA001 denied-path", "(fx.go:5)"} {
		if !strings.Contains(text.String(), s) {
			t.Errorf("text missing %q:\n%s", s, text.String())
		}
	}
	if strings.Contains(text.String(), "<h1>") || strings.Contains(text.String(), "BEGIN CERT") {
		t.Fatal("report leaked file contents")
	}
	if err := WriteSARIF(&sarif, r, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID    string
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(sarif.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	res := log.Runs[0].Results
	if log.Version != "2.1.0" || len(log.Runs[0].Tool.Driver.Rules) != len(Rules) || len(res) != 2 || res[0].RuleID != "GEA001" || res[0].Level != "error" ||
		res[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "fx.go" || res[0].Locations[0].PhysicalLocation.Region.StartLine != 5 {
		t.Fatalf("sarif = %s", sarif.String())
	}
}
