package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ReportSchemaVersion is the version of the JSON report format.
const ReportSchemaVersion = 1

// Directive is one //go:embed line.
type Directive struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Patterns []string `json:"patterns"`
	Scope    string   `json:"scope"`
}

// PackageEmbeds is the embed inventory of one package in one context.
type PackageEmbeds struct {
	ImportPath string      `json:"importPath"`
	Directives []Directive `json:"directives,omitempty"`
	Files      []string    `json:"files,omitempty"`
}

// ContextReport lists packages with embeds for one build context.
type ContextReport struct {
	Context  BuildContext    `json:"context"`
	Packages []PackageEmbeds `json:"packages,omitempty"`
}

// EmbeddedFile is one file selected by at least one directive.
type EmbeddedFile struct {
	Path      string   `json:"path"`
	Package   string   `json:"package"`
	Scope     string   `json:"scope"`
	Size      int64    `json:"size"`
	SHA256    string   `json:"sha256,omitempty"`
	Patterns  []string `json:"patterns,omitempty"`
	Directive string   `json:"directive,omitempty"`
	Line      int      `json:"line,omitempty"`
	Contexts  []string `json:"contexts"`
}

// Diagnostic is a policy finding. It never contains file contents.
type Diagnostic struct {
	RuleID   string   `json:"ruleId"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Path     string   `json:"path,omitempty"`
	Package  string   `json:"package,omitempty"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
	Context  string   `json:"context,omitempty"`
}

// Report is the deterministic result of Analyze.
type Report struct {
	SchemaVersion int             `json:"schemaVersion"`
	GoVersion     string          `json:"goVersion"`
	Contexts      []ContextReport `json:"contexts"`
	Files         []EmbeddedFile  `json:"files"`
	Diagnostics   []Diagnostic    `json:"diagnostics"`
}

// Failed reports whether any diagnostic is at least min severe.
func (r Report) Failed(min Severity) bool {
	for _, d := range r.Diagnostics {
		if d.Severity.AtLeast(min) {
			return true
		}
	}
	return false
}

type listPkg struct {
	ImportPath         string
	ForTest            string
	Dir                string
	Module             *struct{ Path, Dir string }
	EmbedFiles         []string
	TestEmbedFiles     []string
	XTestEmbedFiles    []string
	EmbedPatterns      []string
	TestEmbedPatterns  []string
	XTestEmbedPatterns []string
	GoFiles            []string
	CgoFiles           []string
	TestGoFiles        []string
	XTestGoFiles       []string
	Error              *struct{ Pos, Err string }
}

type analyzer struct {
	cfg   Config
	root  string
	diags []Diagnostic
	files map[string]*EmbeddedFile
	count int
}

// Analyze inventories embedded files for every configured build context and
// evaluates the policy. Toolchain or package errors become diagnostics; the
// returned error is reserved for configuration, I/O and cancellation.
func Analyze(ctx context.Context, cfg Config) (Report, error) {
	if err := cfg.validate(); err != nil {
		return Report{}, err
	}
	if cfg.Dir == "" {
		cfg.Dir = "."
	}
	if cfg.GoCommand == "" {
		cfg.GoCommand = "go"
	}
	if len(cfg.Modules) == 0 {
		cfg.Modules = []string{"."}
	}
	if len(cfg.Patterns) == 0 {
		cfg.Patterns = []string{"./..."}
	}
	if cfg.MaxFiles == 0 {
		cfg.MaxFiles = 100000
	}
	if cfg.MaxReadBytes == 0 {
		cfg.MaxReadBytes = 64 << 20
	}
	root, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return Report{}, err
	}
	// go list reports symlink-resolved directories (e.g. /private/var on macOS).
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	a := &analyzer{cfg: cfg, root: root, files: map[string]*EmbeddedFile{}}
	rep := Report{SchemaVersion: ReportSchemaVersion}
	if rep.GoVersion, err = a.goOutput(ctx, nil, "env", "GOVERSION"); err != nil {
		return Report{}, fmt.Errorf("running go: %w", err)
	}
	if len(cfg.Contexts) == 0 {
		hostOS, err1 := a.goOutput(ctx, nil, "env", "GOOS")
		hostArch, err2 := a.goOutput(ctx, nil, "env", "GOARCH")
		if err := errors.Join(err1, err2); err != nil {
			return Report{}, err
		}
		cfg.Contexts = []BuildContext{{GOOS: hostOS, GOARCH: hostArch}}
	}
	dist, err := a.goOutput(ctx, nil, "tool", "dist", "list")
	if err != nil {
		return Report{}, err
	}
	supported := map[string]bool{}
	for _, l := range strings.Fields(dist) {
		supported[l] = true
	}
	var checked []string
	for _, bc := range cfg.Contexts {
		if !supported[bc.GOOS+"/"+bc.GOARCH] {
			a.add(Diagnostic{RuleID: "GEA009", Context: bc.String(), Message: fmt.Sprintf("%s/%s is not in `go tool dist list` for %s; context skipped", bc.GOOS, bc.GOARCH, rep.GoVersion)})
			continue
		}
		cr, err := a.context(ctx, bc)
		if err != nil {
			return Report{}, err
		}
		rep.Contexts = append(rep.Contexts, cr)
		checked = append(checked, bc.String())
	}
	if err := a.policy(ctx, checked); err != nil {
		return Report{}, err
	}
	rep.Files = make([]EmbeddedFile, 0, len(a.files))
	for _, f := range a.files {
		sort.Strings(f.Contexts)
		rep.Files = append(rep.Files, *f)
	}
	sort.Slice(rep.Files, func(i, j int) bool { return rep.Files[i].Path < rep.Files[j].Path })
	rep.Diagnostics = a.diags
	if rep.Diagnostics == nil {
		rep.Diagnostics = []Diagnostic{}
	}
	sort.SliceStable(rep.Diagnostics, func(i, j int) bool {
		x, y := rep.Diagnostics[i], rep.Diagnostics[j]
		if x.RuleID != y.RuleID {
			return x.RuleID < y.RuleID
		}
		if x.Path != y.Path {
			return x.Path < y.Path
		}
		if x.Package != y.Package {
			return x.Package < y.Package
		}
		return x.Context < y.Context
	})
	return rep, nil
}

func (a *analyzer) add(d Diagnostic) {
	r, _ := ruleByName(d.RuleID)
	d.Rule = r.Name
	if d.Severity == "" {
		d.Severity = r.Severity
	}
	if s, ok := a.cfg.Policy.Rules[r.ID]; ok {
		d.Severity = s
	} else if s, ok := a.cfg.Policy.Rules[r.Name]; ok {
		d.Severity = s
	}
	if d.Severity == SeverityOff {
		return
	}
	a.diags = append(a.diags, d)
}

func (a *analyzer) goEnv(bc *BuildContext) []string {
	env := append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=")
	if bc != nil {
		cgo := "0"
		if bc.CGO {
			cgo = "1"
		}
		env = append(env, "GOOS="+bc.GOOS, "GOARCH="+bc.GOARCH, "CGO_ENABLED="+cgo)
	}
	return env
}

func (a *analyzer) goOutput(ctx context.Context, bc *BuildContext, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, a.cfg.GoCommand, args...)
	cmd.Dir = a.root
	cmd.Env = a.goEnv(bc)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("go %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

const listFields = "ImportPath,ForTest,Dir,Module,EmbedFiles,TestEmbedFiles,XTestEmbedFiles,EmbedPatterns,TestEmbedPatterns,XTestEmbedPatterns,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,Error"

func (a *analyzer) context(ctx context.Context, bc BuildContext) (ContextReport, error) {
	cr := ContextReport{Context: bc}
	for _, mod := range a.cfg.Modules {
		args := []string{"list", "-e", "-json=" + listFields}
		if a.cfg.IncludeTests {
			args = append(args, "-test")
		}
		if len(bc.Tags) > 0 {
			args = append(args, "-tags", strings.Join(bc.Tags, ","))
		}
		args = append(args, "--")
		args = append(args, a.cfg.Patterns...)
		cmd := exec.CommandContext(ctx, a.cfg.GoCommand, args...)
		cmd.Dir = filepath.Join(a.root, filepath.FromSlash(mod))
		cmd.Env = a.goEnv(&bc)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if ctx.Err() != nil {
			return cr, ctx.Err()
		}
		if err != nil && len(out) == 0 {
			a.add(Diagnostic{RuleID: "GEA007", Context: bc.String(), Path: mod, Message: "go list failed: " + firstLine(stderr.String())})
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		for {
			var p listPkg
			if err := dec.Decode(&p); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return cr, fmt.Errorf("decoding go list output: %w", err)
			}
			if p.ForTest != "" || strings.HasSuffix(p.ImportPath, ".test") {
				continue
			}
			pe, err := a.pkg(ctx, bc, p, cmd.Dir)
			if err != nil {
				return cr, err
			}
			if len(pe.Directives) > 0 || len(pe.Files) > 0 {
				cr.Packages = append(cr.Packages, pe)
			}
		}
	}
	sort.Slice(cr.Packages, func(i, j int) bool { return cr.Packages[i].ImportPath < cr.Packages[j].ImportPath })
	return cr, nil
}

func (a *analyzer) rel(p string) string {
	r, err := filepath.Rel(a.root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(r)
}

func (a *analyzer) pkg(ctx context.Context, bc BuildContext, p listPkg, cwd string) (PackageEmbeds, error) {
	pe := PackageEmbeds{ImportPath: p.ImportPath}
	if p.Error != nil {
		d := Diagnostic{RuleID: "GEA007", Package: p.ImportPath, Context: bc.String(), Message: p.Error.Err}
		d.File, d.Line = a.splitPos(cwd, p.Error.Pos)
		a.add(d)
	}
	modRoot := a.root
	if p.Module != nil && p.Module.Dir != "" {
		modRoot = p.Module.Dir
	}
	scopes := []struct {
		name  string
		srcs  []string
		files []string
	}{
		{"package", append(append([]string{}, p.GoFiles...), p.CgoFiles...), p.EmbedFiles},
		{"test", p.TestGoFiles, p.TestEmbedFiles},
		{"xtest", p.XTestGoFiles, p.XTestEmbedFiles},
	}
	for _, s := range scopes {
		if s.name != "package" && !a.cfg.IncludeTests {
			continue
		}
		var dirs []Directive
		for _, src := range s.srcs {
			ds, err := scanDirectives(filepath.Join(p.Dir, src))
			if err != nil {
				return pe, err
			}
			for _, d := range ds {
				d.File, d.Scope = a.rel(filepath.Join(p.Dir, src)), s.name
				dirs = append(dirs, d)
			}
		}
		pe.Directives = append(pe.Directives, dirs...)
		for _, f := range s.files {
			if err := ctx.Err(); err != nil {
				return pe, err
			}
			full := filepath.Join(p.Dir, filepath.FromSlash(f))
			rp := a.rel(full)
			pe.Files = append(pe.Files, rp)
			if ef, ok := a.files[rp]; ok {
				ef.Contexts = appendUnique(ef.Contexts, bc.String())
				continue
			}
			a.count++
			if a.count > a.cfg.MaxFiles {
				if a.count == a.cfg.MaxFiles+1 {
					a.add(Diagnostic{RuleID: "GEA010", Message: fmt.Sprintf("more than %d embedded files; remaining files were not inventoried", a.cfg.MaxFiles)})
				}
				continue
			}
			ef := &EmbeddedFile{Path: rp, Package: p.ImportPath, Scope: s.name, Contexts: []string{bc.String()}}
			slashRel := filepath.ToSlash(f)
			for _, d := range dirs {
				for _, pat := range d.Patterns {
					if embedPatternMatches(pat, slashRel) {
						ef.Patterns = appendUnique(ef.Patterns, pat)
						if ef.Directive == "" {
							ef.Directive, ef.Line = d.File, d.Line
						}
					}
				}
			}
			if !within(full, modRoot) {
				a.add(Diagnostic{RuleID: "GEA006", Path: rp, Package: p.ImportPath, File: ef.Directive, Line: ef.Line, Message: "embedded path resolves outside the module root"})
			}
			if st, err := os.Stat(full); err == nil {
				ef.Size = st.Size()
			}
			a.files[rp] = ef
		}
	}
	sort.Strings(pe.Files)
	return pe, nil
}

func (a *analyzer) splitPos(dir, pos string) (string, int) {
	if pos == "" {
		return "", 0
	}
	parts := strings.Split(pos, ":")
	file := pos
	line := 0
	if len(parts) >= 3 {
		file = strings.Join(parts[:len(parts)-2], ":")
		line, _ = strconv.Atoi(parts[len(parts)-2])
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	return a.rel(file), line
}

func within(p, root string) bool {
	rp, err1 := filepath.EvalSymlinks(p)
	rr, err2 := filepath.EvalSymlinks(root)
	if err1 != nil || err2 != nil {
		return true
	}
	r, err := filepath.Rel(rr, rp)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

func scanDirectives(path string) ([]Directive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Directive
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for line := 1; sc.Scan(); line++ {
		t := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(t, "//go:embed") {
			continue
		}
		rest := strings.TrimPrefix(t, "//go:embed")
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		out = append(out, Directive{Line: line, Patterns: splitPatterns(rest)})
	}
	return out, sc.Err()
}

func splitPatterns(s string) []string {
	var out []string
	s = strings.TrimSpace(s)
	for s != "" {
		var p string
		switch s[0] {
		case '"', '`':
			end := strings.IndexByte(s[1:], s[0])
			if end < 0 {
				return append(out, s)
			}
			q := s[:end+2]
			if u, err := strconv.Unquote(q); err == nil {
				p = u
			} else {
				p = q
			}
			s = s[end+2:]
		default:
			i := strings.IndexAny(s, " \t")
			if i < 0 {
				i = len(s)
			}
			p, s = s[:i], s[i:]
		}
		out = append(out, p)
		s = strings.TrimSpace(s)
	}
	return out
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (a *analyzer) policy(ctx context.Context, contexts []string) error {
	pol := a.cfg.Policy
	sensitive := pol.SensitiveNames == nil || *pol.SensitiveNames
	var baseline map[string]bool
	if a.cfg.Baseline != "" {
		b, err := os.ReadFile(filepath.Join(a.root, filepath.FromSlash(a.cfg.Baseline)))
		if err != nil && !filepath.IsAbs(a.cfg.Baseline) {
			return fmt.Errorf("reading baseline: %w", err)
		}
		if err != nil {
			if b, err = os.ReadFile(a.cfg.Baseline); err != nil {
				return fmt.Errorf("reading baseline: %w", err)
			}
		}
		var prev Report
		if err := json.Unmarshal(b, &prev); err != nil {
			return fmt.Errorf("parsing baseline %s: %w", a.cfg.Baseline, err)
		}
		baseline = map[string]bool{}
		for _, f := range prev.Files {
			baseline[f.Path] = true
		}
	}
	paths := make([]string, 0, len(a.files))
	for p := range a.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := a.files[p]
		base := Diagnostic{Path: p, Package: f.Package, File: f.Directive, Line: f.Line}
		with := func(id, msg string) {
			d := base
			d.RuleID, d.Message = id, msg
			a.add(d)
		}
		for _, g := range pol.Deny {
			if MatchGlob(g, p) {
				with("GEA001", fmt.Sprintf("%s matches denied glob %q", p, g))
				break
			}
		}
		if sensitive && sensitiveName(p, pol.ExtraSensitive) {
			with("GEA002", fmt.Sprintf("%s has a secret-like file name", p))
		}
		if pol.MaxFileBytes > 0 && f.Size > pol.MaxFileBytes {
			with("GEA003", fmt.Sprintf("%s is %d bytes, above the %d byte limit", p, f.Size, pol.MaxFileBytes))
		}
		if len(pol.Allow) > 0 {
			ok := false
			for _, g := range pol.Allow {
				if MatchGlob(g, p) {
					ok = true
					break
				}
			}
			if !ok {
				with("GEA004", fmt.Sprintf("%s is not matched by any allow glob", p))
			}
		}
		if baseline != nil && !baseline[p] {
			with("GEA005", fmt.Sprintf("%s is newly embedded since the baseline", p))
		}
		if len(contexts) > 1 && len(f.Contexts) < len(contexts) {
			sort.Strings(f.Contexts)
			with("GEA008", fmt.Sprintf("%s is embedded only in %s", p, strings.Join(f.Contexts, "; ")))
		}
		if a.cfg.Hash || a.cfg.Inspector != nil {
			if err := a.read(ctx, f, base); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *analyzer) read(ctx context.Context, f *EmbeddedFile, base Diagnostic) error {
	if f.Size > a.cfg.MaxReadBytes {
		d := base
		d.RuleID, d.Severity = "GEA010", SeverityWarning
		d.Message = fmt.Sprintf("%s is larger than maxReadBytes (%d); not hashed or inspected", f.Path, a.cfg.MaxReadBytes)
		a.add(d)
		return nil
	}
	fh, err := os.Open(filepath.Join(a.root, filepath.FromSlash(f.Path)))
	if err != nil {
		return nil
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, a.cfg.MaxReadBytes))
	if err != nil {
		return nil
	}
	if a.cfg.Hash {
		sum := sha256.Sum256(data)
		f.SHA256 = hex.EncodeToString(sum[:])
	}
	if a.cfg.Inspector != nil {
		ds, err := a.cfg.Inspector(ctx, *f, bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("inspector on %s: %w", f.Path, err)
		}
		for _, d := range ds {
			if d.RuleID == "" {
				d.RuleID = "GEA011"
			}
			if d.Path == "" {
				d.Path, d.Package, d.File, d.Line = base.Path, base.Package, base.File, base.Line
			}
			a.add(d)
		}
	}
	return nil
}
