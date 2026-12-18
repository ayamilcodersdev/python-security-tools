# 🛡️ Ayamil Coders · Python Security Tools

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0552DF?style=flat-square)
![Local analysis](https://img.shields.io/badge/Runtime-offline-0F3CB0?style=flat-square)
![Scope](https://img.shields.io/badge/Scope-defensive-17191F?style=flat-square)

**Tools for hardening your own codebase.** Each tool ships with setup, tested examples, an explicit audit scope, and its own version history.

[Tool catalog](#tool-catalog) · [Quality gates](#quality-gates) · [Working safely](#working-safely)

## Tool catalog

| Tool | Version | Use it to | Output |
| --- | --- | --- | --- |
| [Ayamil Repo Guard](tools/repo-guard/) | 0.1.0 | Review CI permissions, dependency pins and related local repository configuration. | Text, JSON, SARIF |

## Quality gates

1. A new tool must address a distinct defensive problem and include reproducible examples.
2. Test valid, invalid and boundary cases using synthetic fixtures. Run the documented CLI before publishing.
3. Update each tool's README and changelog when behavior changes; do not bump a version without a substantive change.
4. Check that reports, secrets, private repositories, customer data and local build artifacts never enter the public history.

## Working safely

> [!IMPORTANT]
> Use this collection on repositories and data you own or have permission to assess. Current tools perform local analysis. No network probing, exploitation, credential collection, or remote action is included.

Use each tool's documentation to check what it covers and what a clean report does **not** prove.

Developed by [Ayamil Coders](https://ayamilcoders.com/).
