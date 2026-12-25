// TypeScript API route & query normalization helpers

export interface RouteRule {
  name: string;
  matcher: RegExp;
}

// Vulnerable: overlapping adjacent quantifiers (polynomial O(n^2))
export const WHITESPACE_NORMALIZER = /\s+\s+$/;

// Vulnerable: overlapping character class chain [a-z]+[a-z0-9]+
export const SLUG_CHECK = /^[a-z]+[a-z0-9]+$/;

// Safe: anchored single-pass slug
export const SAFE_SLUG = /^[a-z][a-z0-9-]{1,62}$/;
