// Example authentication & header validation patterns (mix of vulnerable & safe)

// Vulnerable: nested quantifier on username local-part (exponential O(2^n))
export const LEGACY_EMAIL_RE = /^([a-zA-Z0-9._-]+)+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

// Vulnerable: dynamic RegExp with overlapping alternation (exponential O(2^n))
export const TOKEN_PREFIX_RE = new RegExp("^(?:Bearer|BearerToken)+\\s+([A-Za-z0-9._-]+)$");

// Suppressed intentionally for legacy compatibility
// redos-ignore-next-line
export const LEGACY_SUPPRESSED = /^(a+)+$/;

// Safe: disjoint delimiter '.' between repeated labels
export const SAFE_DOMAIN_RE = /^([a-z0-9-]+\.)+[a-z]{2,63}$/i;

// Safe: linear UUID v4 check
export const SAFE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
