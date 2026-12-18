# Changelog

## 0.2.0 · 2026-12-18

- Added six defensive checks for image digests, timeouts, checkout credentials, scoped writes, package hashes and out-of-scope pip options.
- Added trusted TOML policy, exact-file exceptions with rationale, per-rule severity and CLI threshold overrides.
- Added Markdown reports, rule discovery, policy-matched baselines and new/existing/not-seen counters.
- Marked incomplete runs explicitly in SARIF and hardened workflow validation and file limits.
- Added a synthetic demo and sample policy, plus 12 regression tests (21 total).


## 0.1.0 · 2026-12-18

- Added offline workflow, requirement-pin and pytest configuration checks.
- Added deterministic findings with remediation, JSON and SARIF output, and baseline comparison.
- Added CI exit codes that distinguish policy violations from incomplete audits.
- Added bounded YAML parsing, symlink checks, and nine regression tests.
