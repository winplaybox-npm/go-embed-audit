// Command go-embed-audit reports the exact files selected by //go:embed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/winplaybox-npm/go-embed-audit/audit"
)

var version = "dev"

const usage = `usage: go-embed-audit scan [flags] [packages]
       go-embed-audit version

Flags:
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "scan":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "config file (default .go-embed-audit.yaml if present)")
	format := fs.String("format", "text", "output format: text, json or sarif")
	output := fs.String("o", "", "write the report to this file instead of stdout")
	dir := fs.String("C", "", "run in this directory")
	failOn := fs.String("fail-on", "", "exit 1 when a diagnostic is at least this severe: info, warning, error or none")
	baseline := fs.String("baseline", "", "previous JSON report; new files are reported")
	hash := fs.Bool("hash", false, "include SHA-256 of each file")
	tests := fs.Bool("tests", false, "include _test.go embeds")
	var contexts multi
	fs.Var(&contexts, "context", "build context goos/goarch[,tag...] (repeatable)")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }

	var patterns []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		patterns = append(patterns, rest[0])
		rest = rest[1:]
	}

	cfg := audit.Config{Version: audit.ConfigVersion}
	path := *configPath
	if path == "" {
		def := ".go-embed-audit.yaml"
		if *dir != "" {
			def = *dir + string(os.PathSeparator) + def
		}
		if _, err := os.Stat(def); err == nil {
			path = def
		}
	}
	if path != "" {
		c, err := audit.LoadConfig(path)
		if err != nil {
			fmt.Fprintf(stderr, "go-embed-audit: %v\n", err)
			return 2
		}
		cfg = c
	}
	if *dir != "" {
		cfg.Dir = *dir
	}
	if len(patterns) > 0 {
		cfg.Patterns = patterns
	}
	if len(contexts) > 0 {
		cfg.Contexts = nil
		for _, s := range contexts {
			bc, err := audit.ParseBuildContext(s)
			if err != nil {
				fmt.Fprintf(stderr, "go-embed-audit: %v\n", err)
				return 2
			}
			cfg.Contexts = append(cfg.Contexts, bc)
		}
	}
	if *failOn != "" {
		cfg.FailOn = audit.Severity(*failOn)
	}
	if *baseline != "" {
		cfg.Baseline = *baseline
	}
	cfg.Hash = cfg.Hash || *hash
	cfg.IncludeTests = cfg.IncludeTests || *tests

	rep, err := audit.Analyze(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "go-embed-audit: %v\n", err)
		return 2
	}
	w := stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "go-embed-audit: %v\n", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "text":
		err = audit.WriteText(w, rep)
	case "json":
		err = audit.WriteJSON(w, rep)
	case "sarif":
		err = audit.WriteSARIF(w, rep, version)
	default:
		fmt.Fprintf(stderr, "go-embed-audit: unknown format %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "go-embed-audit: %v\n", err)
		return 2
	}
	if rep.Failed(cfg.FailOn) {
		return 1
	}
	return 0
}
