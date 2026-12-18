# 🔎 Ayamil Repo Guard

![Version 0.2.0](https://img.shields.io/badge/version-0.2.0-0552DF?style=flat-square)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0F3CB0?style=flat-square)
![Local read-only audit](https://img.shields.io/badge/audit-local%20%26%20read--only-17191F?style=flat-square)

**Turn repository hardening into a repeatable CI check.** Review actionable findings, capture a trusted baseline, and fail a pipeline only when its policy threshold is met.

[Quick start](#quick-start) · [Policy checks](#policy-checks) · [Policy setup](#configure-a-trusted-policy) · [CI workflow](#ci-workflow) · [Limits](#limits) · [Changelog](CHANGELOG.md) · [Sample policy](examples/policy.toml)

> [!NOTE]
> Repo Guard only reads supported configuration inside a local project. It does not run workflows or package installs, contact external services during the audit, or apply fixes.

## Quick start

1. Clone this toolkit and enter `tools/repo-guard`. Use Python **3.11 or newer**.
2. Create a virtual environment and install the declared dependency. The installation step may access PyPI; the audit itself is offline.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, replace the activation command with `.\.venv\Scripts\Activate.ps1`. If execution policy blocks it, call `.\.venv\Scripts\python.exe` directly.

3. Point the CLI at a repository you own. Start in report-only mode to review findings:

```bash
python repo_guard.py /path/to/owned-repo --fail-on none
python repo_guard.py /path/to/owned-repo --format json --fail-on none > repo-report.json
```

If you prefer an installed command, run `python -m pip install .` in the tool folder, then use `repo-guard` in place of `python repo_guard.py`.

## Policy checks

| Rule | Level | Check | What to do |
| --- | --- | --- | --- |
| CI001 | Error | External actions or reusable workflows do not use a full commit SHA. | Select and review an immutable upstream commit. |
| CI002 | Error | A workflow or job grants broad token write access. | Grant only the individual permissions a job needs. |
| CI003 | Warning | Workflow token permissions are not explicitly declared. | Define a least-privilege default at the workflow level. |
| CI004 | Warning | A runner job omits an explicit timeout. | Set a timeout based on expected job duration. |
| DEP001 | Warning | A named entry in a root requirements file is not an exact pin. | Prefer reviewed, reproducible pins for application deploys. |
| CONFIG001 | Warning | Pytest addopts enables local-variable display. | Disable that default for automated or shared logs. |
| CI005 | Warning | A workflow step, runner container, or service image uses a mutable image reference. | Use a reviewed SHA-256 image digest. |
| CI006 | Warning | A job timeout is invalid or above the policy limit. | Set a positive integer within the configured cap. |
| CI007 | Warning | Checkout has not explicitly disabled token persistence. | Opt out when subsequent steps do not require authenticated Git operations. |
| CI008 | Error | A token write scope is not in the trusted policy's allowlist. | Narrow the permission or document the approved scope in policy. |
| DEP002 | Warning | A pinned requirement has no SHA-256 artifact hash when required by policy. | Generate and review a hashed lock for deployments that require it. |
| DEP003 | Warning | A requirements option or include won't be evaluated. | Audit referenced files independently; includes and indexes are never followed. |
| IO001 | Error | Input could not be read safely or parsed. | Fix the input; the audit is incomplete until re-run. |

GitHub explains least privilege and immutable action references in its [Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use).

## Configure a trusted policy

Repo Guard does **not** auto-load a policy from the repository being scanned. Pass a TOML file you control with `--policy` and keep it protected from unreviewed edits. It can set the maximum job timeout, explicitly allow a list of write scopes, require SHA-256 package hashes, override rule severities, and document **exact-file** exceptions. Input errors cannot be suppressed.

```bash
python repo_guard.py --list-rules
python repo_guard.py examples/demo --policy examples/policy.toml --format markdown --fail-on none > review.md
python repo_guard.py /path/to/owned-repo --policy examples/policy.toml --format json --fail-on none > baseline.json
python repo_guard.py /path/to/owned-repo --policy examples/policy.toml --baseline baseline.json --show-existing --format sarif > review.sarif
```

The example commands assume you are inside `tools/repo-guard`. The demo uses synthetic files; do not install its sample requirements. Omit `--fail-on` to use the policy default, or override it explicitly for CI. Use `--show-existing` to see baseline findings without making them fail the gate.

| Policy setting | Example | Meaning |
| --- | --- | --- |
| `fail_on` | `"error"` | Fail only errors; CLI may override. |
| `ci.max_timeout_minutes` | `45` | Flag longer or invalid runner-job timeouts. |
| `ci.allowed_write_scopes` | `["id-token"]` | Allow only reviewed write scopes. An empty list allows none. Omit to skip this check. |
| `dependencies.require_hashes` | `true` | Flag exact requirement pins without a SHA-256 hash. Off by default. |
| `severity.DEP001` | `"error"` | Raise or lower an individual rule's threshold impact. |
| `[[exceptions]]` | rule, relative path, reason | Document and waive one rule for one exact file; no glob patterns. |

**Reports:** Text for the terminal, Markdown for a human review, JSON for tooling and baselines, SARIF for compatible code-analysis platforms. JSON includes counts for new, existing and baseline findings not seen in this scan. “Not seen” is **not** proof of remediation, and is omitted as a count for incomplete scans.

> [!IMPORTANT]
> Regenerate a trusted baseline after moving from v0.1.0 or after changing policy. v0.2.0 refuses to compare reports made under a different policy. Review any existing findings before accepting the new baseline.

## CI workflow

```mermaid
flowchart LR
    A[Authorized local checkout] --> B[Read bounded configuration]
    B --> C[Evaluate policy rules]
    C --> D[Optional trusted baseline]
    D --> E[Text, JSON or SARIF]
    E --> F[Exit status drives CI gate]
```

**1. Capture and review a baseline.** Keep it in a trusted location where unreviewed changes cannot replace it. Use a complete report for the same project; do not publish it by default.

```bash
python repo_guard.py /path/to/owned-repo --format json --fail-on none > baseline.json
```

**2. Gate new findings.** Start with errors; move to warnings after existing findings have been reviewed. Reports are written to stdout, so CI can save them as artifacts without automatically uploading anywhere.

```bash
python repo_guard.py /path/to/owned-repo --baseline baseline.json --fail-on error --format sarif > repo.sarif
```

| Exit | Meaning |
| --- | --- |
| 0 | Audit completed and no finding crossed the selected threshold. |
| 1 | A finding crossed the threshold. |
| 2 | The audit could not complete safely, or there were no supported inputs. Fix the input before trusting the result. |

Baseline fingerprints are rule- and path-specific and do not depend directly on line number. Moving an unchanged finding within a file normally keeps it in the baseline; renames or reordering duplicate findings can change the result. An incomplete audit is never suppressed by a baseline.

## Limits

<details>
<summary><strong>What Repo Guard reads and what it does not certify</strong></summary>

- Reads root `requirements*.txt`, root `pyproject.toml`, and direct YAML files in `.github/workflows/`. It does not follow requirements includes or resolve transitive dependencies.
- Workflow checks cover GitHub Actions YAML using bounded, data-only parsing. YAML aliases, duplicate keys, symlink inputs, and oversized files are reported as unsupported or unsafe. Run on a stable checkout, not a directory being modified concurrently.
- It does not validate an action commit against an upstream release, resolve CVEs, fetch packages during a scan, inspect live GitHub settings, or prove an entire repository is secure.
- Reports use relative paths and fixed remediation text, not raw configuration. Treat paths and reports as potentially private.

</details>

## Run the tests

```bash
python -m compileall -q repo_guard.py tests
python -m unittest discover -s tests -v
```

Developed by [Ayamil Coders](https://ayamilcoders.com/).
