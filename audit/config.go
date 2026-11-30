// Package audit inventories the files selected by //go:embed directives and
// evaluates them against a policy. It resolves file sets with the Go
// toolchain (go list) and never executes, edits or uploads the analyzed code.
package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigVersion is the only supported configuration schema version.
const ConfigVersion = 1

// BuildContext is one GOOS/GOARCH/build-tag combination to evaluate.
type BuildContext struct {
	GOOS   string   `yaml:"goos" json:"goos"`
	GOARCH string   `yaml:"goarch" json:"goarch"`
	Tags   []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	CGO    bool     `yaml:"cgo,omitempty" json:"cgo,omitempty"`
}

// String renders the context as goos/goarch[,tag...].
func (c BuildContext) String() string {
	s := c.GOOS + "/" + c.GOARCH
	if len(c.Tags) > 0 {
		s += "," + strings.Join(c.Tags, ",")
	}
	if c.CGO {
		s += ",cgo"
	}
	return s
}

// ParseBuildContext parses "goos/goarch[,tag...]" as used by the CLI.
func ParseBuildContext(s string) (BuildContext, error) {
	parts := strings.Split(s, ",")
	osArch := strings.Split(parts[0], "/")
	if len(osArch) != 2 || osArch[0] == "" || osArch[1] == "" {
		return BuildContext{}, fmt.Errorf("invalid build context %q: want goos/goarch[,tag...]", s)
	}
	c := BuildContext{GOOS: osArch[0], GOARCH: osArch[1]}
	for _, t := range parts[1:] {
		switch t {
		case "":
		case "cgo":
			c.CGO = true
		default:
			c.Tags = append(c.Tags, t)
		}
	}
	return c, nil
}

// Policy configures which embedded files are reported as violations.
type Policy struct {
	// Deny lists path globs (relative to the root, "/" separated, "**" allowed)
	// that must never be embedded. A glob without "/" matches the base name.
	Deny []string `yaml:"deny,omitempty"`
	// Allow, when non-empty, requires every embedded file to match one glob.
	Allow []string `yaml:"allow,omitempty"`
	// SensitiveNames enables the built-in list of secret-like file names.
	// Nil means enabled.
	SensitiveNames *bool `yaml:"sensitiveNames,omitempty"`
	// ExtraSensitive adds base-name globs to the built-in sensitive list.
	ExtraSensitive []string `yaml:"extraSensitive,omitempty"`
	// MaxFileBytes reports files larger than this size. 0 disables the rule.
	MaxFileBytes int64 `yaml:"maxFileBytes,omitempty"`
	// Rules overrides rule severities: off, info, warning or error.
	Rules map[string]Severity `yaml:"rules,omitempty"`
}

// ContentInspector is an opt-in hook that receives the bounded contents of
// each embedded file. Diagnostics it returns must not include file contents.
type ContentInspector func(ctx context.Context, file EmbeddedFile, r io.Reader) ([]Diagnostic, error)

// Config controls a single Analyze run.
type Config struct {
	Version int `yaml:"version"`
	// Dir is the repository, module or workspace root. Defaults to ".".
	Dir string `yaml:"dir,omitempty"`
	// Modules lists module directories (relative to Dir) for multi-module
	// repositories without go.work. Defaults to ["."].
	Modules []string `yaml:"modules,omitempty"`
	// Patterns are go list package patterns. Defaults to ["./..."].
	Patterns []string `yaml:"patterns,omitempty"`
	// Contexts to evaluate. Defaults to the host GOOS/GOARCH.
	Contexts []BuildContext `yaml:"contexts,omitempty"`
	// IncludeTests also inventories embeds in _test.go files.
	IncludeTests bool `yaml:"includeTests,omitempty"`
	// Hash adds a SHA-256 of each file to the report.
	Hash   bool   `yaml:"hash,omitempty"`
	Policy Policy `yaml:"policy,omitempty"`
	// FailOn is the minimum severity that makes the CLI exit non-zero.
	// Defaults to "none" (report-only).
	FailOn Severity `yaml:"failOn,omitempty"`
	// Baseline is a previous JSON report; files absent from it are reported.
	Baseline string `yaml:"baseline,omitempty"`
	// MaxFiles bounds enumeration. Defaults to 100000.
	MaxFiles int `yaml:"maxFiles,omitempty"`
	// MaxReadBytes bounds hashing and inspection per file. Defaults to 64 MiB.
	MaxReadBytes int64 `yaml:"maxReadBytes,omitempty"`

	// GoCommand overrides the go binary. Defaults to "go" on PATH.
	GoCommand string `yaml:"-"`
	// Inspector is an opt-in content hook, disabled by default.
	Inspector ContentInspector `yaml:"-"`
}

// ErrConfig marks configuration errors.
var ErrConfig = errors.New("invalid configuration")

// LoadConfig reads a YAML configuration file, rejecting unknown keys.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseConfig(b)
}

// ParseConfig parses YAML configuration bytes, rejecting unknown keys.
func ParseConfig(b []byte) (Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: %v", ErrConfig, err)
	}
	if c.Version != ConfigVersion {
		return Config{}, fmt.Errorf("%w: version must be %d, got %d", ErrConfig, ConfigVersion, c.Version)
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	for id, s := range c.Policy.Rules {
		if _, ok := ruleByName(id); !ok {
			return fmt.Errorf("%w: unknown rule %q in policy.rules", ErrConfig, id)
		}
		if s != SeverityOff && s.rank() < 0 {
			return fmt.Errorf("%w: invalid severity %q for rule %q", ErrConfig, s, id)
		}
	}
	if c.FailOn != "" && c.FailOn != SeverityNone && c.FailOn.rank() < 0 {
		return fmt.Errorf("%w: invalid failOn %q", ErrConfig, c.FailOn)
	}
	for _, g := range append(append([]string{}, c.Policy.Deny...), c.Policy.Allow...) {
		if err := validGlob(g); err != nil {
			return fmt.Errorf("%w: %v", ErrConfig, err)
		}
	}
	if c.MaxFiles < 0 || c.MaxReadBytes < 0 || c.Policy.MaxFileBytes < 0 {
		return fmt.Errorf("%w: limits must not be negative", ErrConfig)
	}
	return nil
}
