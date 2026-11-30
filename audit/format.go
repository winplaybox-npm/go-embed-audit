package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes a plain-text report that does not rely on colour.
func WriteText(w io.Writer, r Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "go-embed-audit (%s): %d embedded file(s), %d diagnostic(s)\n", r.GoVersion, len(r.Files), len(r.Diagnostics))
	for _, c := range r.Contexts {
		fmt.Fprintf(&b, "\ncontext %s\n", c.Context)
		for _, p := range c.Packages {
			fmt.Fprintf(&b, "  %s\n", p.ImportPath)
			for _, d := range p.Directives {
				fmt.Fprintf(&b, "    %s:%d //go:embed %s\n", d.File, d.Line, strings.Join(d.Patterns, " "))
			}
			for _, f := range p.Files {
				fmt.Fprintf(&b, "      %s\n", f)
			}
		}
	}
	if len(r.Diagnostics) > 0 {
		b.WriteString("\ndiagnostics\n")
	}
	for _, d := range r.Diagnostics {
		fmt.Fprintf(&b, "  %-7s %s %s: %s", strings.ToUpper(string(d.Severity)), d.RuleID, d.Rule, d.Message)
		if d.File != "" {
			fmt.Fprintf(&b, " (%s:%d)", d.File, d.Line)
		}
		if d.Context != "" {
			fmt.Fprintf(&b, " [%s]", d.Context)
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteSARIF writes a SARIF 2.1.0 log for code scanning.
func WriteSARIF(w io.Writer, r Report, version string) error {
	type msg struct {
		Text string `json:"text"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type physical struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region *region `json:"region,omitempty"`
	}
	type location struct {
		PhysicalLocation physical `json:"physicalLocation"`
		Message          *msg     `json:"message,omitempty"`
	}
	type result struct {
		RuleID           string     `json:"ruleId"`
		Level            string     `json:"level"`
		Message          msg        `json:"message"`
		Locations        []location `json:"locations,omitempty"`
		RelatedLocations []location `json:"relatedLocations,omitempty"`
	}
	type rule struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ShortDescription msg    `json:"shortDescription"`
		DefaultConfig    struct {
			Level string `json:"level"`
		} `json:"defaultConfiguration"`
	}
	loc := func(uri string, line int) location {
		var l location
		l.PhysicalLocation.ArtifactLocation.URI = uri
		if line > 0 {
			l.PhysicalLocation.Region = &region{StartLine: line}
		}
		return l
	}
	rules := make([]rule, 0, len(Rules))
	for _, ru := range Rules {
		x := rule{ID: ru.ID, Name: ru.Name, ShortDescription: msg{ru.Description}}
		x.DefaultConfig.Level = sarifLevel(ru.Severity)
		rules = append(rules, x)
	}
	results := make([]result, 0, len(r.Diagnostics))
	for _, d := range r.Diagnostics {
		res := result{RuleID: d.RuleID, Level: sarifLevel(d.Severity), Message: msg{d.Message}}
		switch {
		case d.File != "":
			res.Locations = []location{loc(d.File, d.Line)}
			if d.Path != "" {
				l := loc(d.Path, 0)
				l.Message = &msg{"embedded file"}
				res.RelatedLocations = []location{l}
			}
		case d.Path != "":
			res.Locations = []location{loc(d.Path, 0)}
		}
		results = append(results, res)
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "go-embed-audit",
				"version":        version,
				"informationUri": "https://github.com/winplaybox-npm/go-embed-audit",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	}
	return "note"
}
