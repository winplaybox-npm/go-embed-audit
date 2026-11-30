package audit

// Severity of a diagnostic.
type Severity string

// Severities, from least to most severe.
const (
	SeverityNone    Severity = "none"
	SeverityOff     Severity = "off"
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

func (s Severity) rank() int {
	switch s {
	case SeverityInfo:
		return 0
	case SeverityWarning:
		return 1
	case SeverityError:
		return 2
	}
	return -1
}

// AtLeast reports whether s is at least as severe as min. It is always false
// when min is "none" or empty.
func (s Severity) AtLeast(min Severity) bool {
	return min.rank() >= 0 && s.rank() >= min.rank()
}

// Rule describes a diagnostic rule with a stable ID.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"defaultSeverity"`
	Description string   `json:"description"`
}

// Rules lists every rule in ID order.
var Rules = []Rule{
	{"GEA001", "denied-path", SeverityError, "Embedded file matches a denied path glob."},
	{"GEA002", "sensitive-name", SeverityWarning, "Embedded file has a secret-like name (key, certificate, env file, credentials)."},
	{"GEA003", "oversized-file", SeverityError, "Embedded file exceeds policy.maxFileBytes."},
	{"GEA004", "not-allowlisted", SeverityError, "Embedded file is not matched by any policy.allow glob."},
	{"GEA005", "new-embedded-file", SeverityWarning, "Embedded file is not present in the baseline report."},
	{"GEA006", "path-escape", SeverityError, "Embedded path resolves outside the module root (symlink)."},
	{"GEA007", "package-error", SeverityError, "The Go toolchain reported an error for the package (for example an embed pattern with no matches)."},
	{"GEA008", "context-specific", SeverityInfo, "File is embedded only in some of the evaluated build contexts."},
	{"GEA009", "unsupported-context", SeverityError, "GOOS/GOARCH pair is not supported by the installed Go toolchain."},
	{"GEA010", "limit-exceeded", SeverityError, "Enumeration or read limit reached; the report is incomplete."},
	{"GEA011", "inspector", SeverityWarning, "Finding reported by the opt-in content inspector."},
}

func ruleByName(nameOrID string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == nameOrID || r.Name == nameOrID {
			return r, true
		}
	}
	return Rule{}, false
}
