# Contributing to regex-dos-auditor

Contributions are welcome. Keep changes focused, zero-dependency, and covered by tests.

## Requirements

- Node.js 20+
- Zero runtime dependencies (`"dependencies": {}` in `package.json`)

## Workflow

1. Fork the repository and create a branch for your change.
2. Run `npm test` to verify the full test suite passes.
3. Add unit or integration tests in `test/run.mjs` for every new rule, parser feature, or bug fix.
4. Open a pull request describing the root cause and verification steps.
