package parser

import "regexp"

// Vulnerable: nested quantifier (Go RE2 is linear-time, but shared patterns exported to JS/PCRE clients are vulnerable)
var LegacyPathRe = regexp.MustCompile(`^(/[a-z0-9_]+)+$`)

// Vulnerable: nested quantifier without disjoint separator
var BadHeaderRe = regexp.MustCompile(`^([a-zA-Z0-9]+)+:.*$`)

// Safe: strict semantic version
var SafeSemverRe = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
