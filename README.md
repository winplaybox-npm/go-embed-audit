# go-embed-audit

[![CI](https://github.com/winplaybox-npm/go-embed-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/go-embed-audit/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/winplaybox-npm/go-embed-audit.svg)](https://pkg.go.dev/github.com/winplaybox-npm/go-embed-audit/audit)

Know exactly which files end up inside your Go binaries through `//go:embed`, for every build context you ship, and fail CI when a secret, a huge asset or an unexpected file sneaks in.

- Uses the Go toolchain (`go list`) for file selection, so directory, wildcard, hidden-file and `all:` semantics match `go build` exactly.
- Audits several `GOOS/GOARCH[,tags]` contexts in one run and flags files embedded only in some of them.
- Policy rules: denied globs, secret-like names, max file size, allowlist, new-file-vs-baseline.
- Text, JSON (stable schema) and SARIF 2.1.0 output for GitHub code scanning.
- Read-only and offline: never runs your code, never edits files, never uploads anything, never prints file contents. `GOPROXY=off` and `GOTOOLCHAIN=local` are forced.

## Install

```sh
go install github.com/winplaybox-npm/go-embed-audit/cmd/go-embed-audit@latest
```

Prebuilt binaries are attached to each [GitHub release](https://github.com/winplaybox-npm/go-embed-audit/releases). Requires Go 1.22+ on `PATH`.

## Usage

```sh
go-embed-audit scan                                  # host context, ./...
go-embed-audit scan -context linux/amd64 -context windows/arm64,pro ./cmd/...
go-embed-audit scan -format sarif -o embed.sarif -fail-on error
go-embed-audit scan -format json -o embed-baseline.json   # create a baseline
go-embed-audit scan -baseline embed-baseline.json         # report new files
```

| Flag | Meaning |
| --- | --- |
| `-C dir` | Run in `dir` |
| `-config file` | Config file (default `.go-embed-audit.yaml` if present) |
| `-context goos/goarch[,tag...][,cgo]` | Build context, repeatable |
| `-format text\|json\|sarif`, `-o file` | Output |
| `-fail-on info\|warning\|error\|none` | Exit 1 at this severity (default: report only) |
| `-baseline file`, `-hash`, `-tests` | Baseline diff, SHA-256 per file, include `_test.go` embeds |

Exit codes: `0` ok, `1` policy failure, `2` usage/config/toolchain error.

## Config

```yaml
version: 1
modules: [., tools]            # module or workspace dirs, relative to -C
patterns: ["./..."]
contexts:
  - { goos: linux, goarch: amd64 }
  - { goos: windows, goarch: arm64, tags: [pro] }
includeTests: false
hash: true
failOn: error
baseline: embed-baseline.json
maxFiles: 100000
maxReadBytes: 67108864
policy:
  deny: ["**/*.pem", "internal/testdata/**"]
  allow: ["web/dist/**", "migrations/*.sql"]
  sensitiveNames: true          # built-in list: .env, *.key, id_rsa, .npmrc, *.tfstate, ...
  extraSensitive: ["*.secret"]
  maxFileBytes: 5242880
  rules:
    not-allowlisted: warning    # override by name or id; "off" disables
```

Unknown keys are rejected.

## Rules

| ID | Name | Default |
| --- | --- | --- |
| GEA001 | denied-path | error |
| GEA002 | sensitive-name | warning |
| GEA003 | oversized-file | error |
| GEA004 | not-allowlisted | error |
| GEA005 | new-embedded-file | warning |
| GEA006 | path-escape | error |
| GEA007 | package-error | error |
| GEA008 | context-specific | info |
| GEA009 | unsupported-context | error |
| GEA010 | limit-exceeded | error (warning for files over `maxReadBytes`) |
| GEA011 | inspector | warning |

Run `go doc github.com/winplaybox-npm/go-embed-audit/audit Rules` for descriptions.

## Library

```go
rep, err := audit.Analyze(ctx, audit.Config{
	Version:  audit.ConfigVersion,
	Dir:      ".",
	Contexts: []audit.BuildContext{{GOOS: "linux", GOARCH: "amd64"}},
	Policy:   audit.Policy{Deny: []string{"**/*.key"}},
	// Optional, disabled by default. Receives at most MaxReadBytes per file.
	Inspector: func(ctx context.Context, f audit.EmbeddedFile, r io.Reader) ([]audit.Diagnostic, error) {
		return nil, nil
	},
})
if err != nil { /* config, I/O or toolchain failure */ }
_ = audit.WriteSARIF(os.Stdout, rep, "1.0.0")
if rep.Failed(audit.SeverityError) { os.Exit(1) }
```

## GitHub Actions

```yaml
- uses: actions/setup-go@v7
  with: { go-version: stable }
- run: go install github.com/winplaybox-npm/go-embed-audit/cmd/go-embed-audit@latest
- run: go-embed-audit scan -format sarif -o embed.sarif -fail-on error
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with: { sarif_file: embed.sarif }
```

## Limitations

- Dependencies must already be in the module cache (or vendored); the tool never downloads.
- `GOFLAGS` from the environment is cleared for reproducibility; pass tags through contexts.
- Only reports what `go list` selects; it does not evaluate code generated after the scan.

## License

MIT
