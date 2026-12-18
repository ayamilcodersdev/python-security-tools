# 🛡️ Ayamil Coders · Python Security Tools

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0552DF?style=flat-square)
![Local analysis](https://img.shields.io/badge/Runtime-offline-0F3CB0?style=flat-square)
![Scope](https://img.shields.io/badge/Scope-defensive-17191F?style=flat-square)

**Tools for hardening your own codebase.** Each tool ships with setup, tested examples, an explicit audit scope, and its own version history.

[Tool catalog](#tool-catalog) · [Repo Guard usage](#repo-guard-v010) · [Quality gates](#quality-gates) · [Working safely](#working-safely)

## Tool catalog

| Tool | Version | Use it to | Output |
| --- | --- | --- | --- |
| [Ayamil Repo Guard](#repo-guard-v010) | 0.1.0 | Review CI permissions, dependency pins and related local repository configuration. | Text, JSON, SARIF |

## Repo Guard v0.1.0

**Repo Guard checks the dependency and workflow configuration of a local repository.** It flags broad CI permissions and moving action references, reports unpinned dependencies and selected unsafe configuration defaults, and can compare new findings against a baseline.

[Quick start](#quick-start) · [Policy checks](#policy-checks) · [CI usage](#ci-workflow) · [Limits](#limits) · [Tests](#run-the-tests) · [Tool README](tools/repo-guard/README.md) · [Changelog](tools/repo-guard/CHANGELOG.md)

> [!NOTE]
> The audit itself works offline and only reads supported local files. It does not execute workflows, install packages in the project being checked, apply fixes, or look up CVEs.

### Quick start

1. Clone the toolkit and enter the Repo Guard folder. Use Python **3.11 or newer**.

   ```bash
   git clone https://github.com/516hackers/python-security-tools.git
   cd python-security-tools/tools/repo-guard
   ```
2. Create a virtual environment and install the declared dependency. The installation step may access PyPI; the audit itself is offline.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, you can skip activation and use the virtual environment’s Python directly:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe repo_guard.py C:\path\to\owned-repo --fail-on none
```

3. Point the CLI at a repository you own. Start in report-only mode to review findings:

```bash
python repo_guard.py /path/to/owned-repo --fail-on none
python repo_guard.py /path/to/owned-repo --format json --fail-on none > repo-report.json
```

If you prefer an installed command, run `python -m pip install .` in the tool folder, then use `repo-guard` in place of `python repo_guard.py`.

### Policy checks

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

### CI workflow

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

### Limits

<details>
<summary><strong>What Repo Guard reads and what it does not certify</strong></summary>

- Reads root `requirements*.txt`, root `pyproject.toml`, and direct YAML files in `.github/workflows/`. It does not follow requirements includes or resolve transitive dependencies.
- Workflow checks cover GitHub Actions YAML using bounded, data-only parsing. YAML aliases, duplicate keys, symlink inputs, and oversized files are reported as unsupported or unsafe. Run on a stable checkout, not a directory being modified concurrently.
- It does not validate an action commit against an upstream release, resolve CVEs, fetch packages during a scan, inspect live GitHub settings, or prove an entire repository is secure.
- Reports use relative paths and fixed remediation text, not raw configuration. Treat paths and reports as potentially private.

</details>

### Run the tests

```bash
python -m compileall -q repo_guard.py tests
python -m unittest discover -s tests -v
```

## Quality gates

1. A new tool must address a distinct defensive problem and include reproducible examples.
2. Keep every tool's complete setup and usage in this root README, and retain its standalone README and changelog. Update both guides in the same commit when behavior changes.
3. Test valid, invalid and boundary cases using synthetic fixtures. Run the documented CLI before publishing.
4. Update each tool's README and changelog when behavior changes; do not bump a version without a substantive change.
5. Check that reports, secrets, private repositories, customer data and local build artifacts never enter the public history.

## Working safely

> [!IMPORTANT]
> Use this collection on repositories and data you own or have permission to assess. Current tools perform local analysis. No network probing, exploitation, credential collection, or remote action is included.

Use each tool's documentation to check what it covers and what a clean report does **not** prove.

Developed by [Ayamil Coders](https://ayamilcoders.com/).
