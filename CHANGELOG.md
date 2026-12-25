# Changelog

## 1.1.0 (2026-12-26)

- Severity now follows evidence: a pattern is critical only if an attack string really makes it backtrack.
- Go files are counted but not reported, because Go's RE2 engine always runs in linear time.
- New check for repeated groups made only of optional parts, such as `(?:a?b?)*`.
- Runs without cloning: `npx github:AI-GrandFather/regex-dos-auditor`.

## 1.0.0 (2026-12-25)

- First release.
