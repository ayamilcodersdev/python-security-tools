# 🔎 Ayamil Repo Guard

![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-0552DF?style=flat-square)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0F3CB0?style=flat-square)
![Local read-only audit](https://img.shields.io/badge/audit-local%20%26%20read--only-17191F?style=flat-square)

**Turn repository hardening into a repeatable CI check.** Review actionable findings, capture a trusted baseline, and fail a pipeline only when its policy threshold is met.

[Quick start](#quick-start) · [Policy checks](#policy-checks) · [CI workflow](#ci-workflow) · [Limits](#limits) · [Changelog](CHANGELOG.md)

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
| IO001 | Error | Input could not be read safely or parsed. | Fix the input; the audit is incomplete until re-run. |

GitHub explains least privilege and immutable action references in its [Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use).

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
