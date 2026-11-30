package audit

import (
	"fmt"
	"path"
	"strings"
)

// MatchGlob matches a "/"-separated path against a glob where "**" matches
// zero or more path segments and other segments use path.Match syntax.
// A glob without "/" matches the base name only.
func MatchGlob(glob, name string) bool {
	if !strings.Contains(glob, "/") {
		ok, _ := path.Match(glob, path.Base(name))
		return ok
	}
	return matchSegs(strings.Split(strings.TrimPrefix(glob, "./"), "/"), strings.Split(name, "/"))
}

func matchSegs(g, n []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			for i := 0; i <= len(n); i++ {
				if matchSegs(g[1:], n[i:]) {
					return true
				}
			}
			return false
		}
		if len(n) == 0 {
			return false
		}
		if ok, _ := path.Match(g[0], n[0]); !ok {
			return false
		}
		g, n = g[1:], n[1:]
	}
	return len(n) == 0
}

func validGlob(g string) error {
	for _, seg := range strings.Split(g, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("bad glob %q: %v", g, err)
		}
	}
	return nil
}

var defaultSensitive = []string{
	".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.kdbx", "credentials.json",
	"credentials", ".npmrc", ".netrc", ".pgpass", "*.tfstate", "secrets.*",
	"service-account*.json", ".htpasswd",
}

func sensitiveName(p string, extra []string) bool {
	base := strings.ToLower(path.Base(p))
	for _, g := range append(defaultSensitive, extra...) {
		if ok, _ := path.Match(strings.ToLower(g), base); ok {
			return true
		}
	}
	return false
}

// embedPatternMatches reports whether an embed pattern (relative to the
// package directory) selects rel, either directly or through a directory.
func embedPatternMatches(pattern, rel string) bool {
	pattern = strings.TrimPrefix(pattern, "all:")
	if ok, _ := path.Match(pattern, rel); ok {
		return true
	}
	for d := path.Dir(rel); d != "." && d != "/"; d = path.Dir(d) {
		if ok, _ := path.Match(pattern, d); ok {
			return true
		}
	}
	return false
}
