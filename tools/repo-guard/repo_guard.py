"""Audit CI and dependency policy in an authorized local repository."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib
from urllib.parse import quote

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

VERSION = "0.2.0"
MAX_BYTES = 256 * 1024
MAX_FILES = 256
RANK = {"warning": 1, "error": 2}
RULES = {
    "CI001": ("error", "An external action or reusable workflow is not pinned to a full commit SHA.", "Choose a reviewed full commit SHA from the upstream project; record and routinely review the release it represents."),
    "CI002": ("error", "A workflow or job grants broad token write access.", "Start with an empty or read-only permission map, then grant each necessary write scope explicitly to the job that needs it."),
    "CI003": ("warning", "Workflow token permissions are not explicit.", "Declare workflow-level permissions explicitly; prefer an empty map or narrowly scoped read permissions."),
    "CI004": ("warning", "A runner job has no explicit timeout.", "Set a realistic job timeout-minutes based on successful run duration."),
    "DEP001": ("warning", "A requirements entry is not pinned to one exact release.", "If this is an application deployment, generate and review a lock or exact pins; document intentional exceptions for libraries."),
    "CONFIG001": ("warning", "A pytest config enables a risky debug display.", "Disable showlocals for CI or ensure test output never includes sensitive variables."),
    "CI005": ("warning", "A container image is not pinned to a SHA-256 digest.", "Use a reviewed immutable image digest and document how it is updated."),
    "CI006": ("warning", "The runner timeout is outside the supported policy.", "Set a positive integer timeout within the configured maximum; review expressions manually."),
    "CI007": ("warning", "Checkout token persistence is not disabled explicitly.", "Set persist-credentials to false when the job does not need authenticated Git operations."),
    "CI008": ("error", "A token write scope is outside the configured allowlist.", "Replace the write grant with read access, or approve the specific scope in a trusted policy file."),
    "DEP002": ("warning", "A pinned requirements entry has no SHA-256 artifact hash.", "Generate and review a lockfile with hashes for the approved distributions."),
    "DEP003": ("warning", "A requirements include or option is out of this audit's scope.", "Audit referenced inputs separately; this tool never follows include directives or package indexes."),
    "IO001": ("error", "An audit input could not be read safely or parsed within the supported limits.", "Inspect the input locally. Check syntax, unsupported YAML constructs and file bounds; do not treat an incomplete result as a pass."),
}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str
    remediation: str
    fingerprint: str


def is_reparse(mode: os.stat_result) -> bool:
    return bool(getattr(mode, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def safe_read(root: Path, path: Path, limit: int = MAX_BYTES) -> str:
    rel = path.relative_to(root)
    cur = root
    for component in rel.parts:
        cur /= component
        info = cur.lstat()
        if stat.S_ISLNK(info.st_mode) or is_reparse(info):
            raise ValueError("linked input")
    prior = path.lstat()
    if not stat.S_ISREG(prior.st_mode) or not path.resolve().is_relative_to(root):
        raise ValueError("not a regular in-scope file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (prior.st_dev, prior.st_ino):
            raise ValueError("input changed")
        block = source.read(limit + 1)
    if len(block) > limit:
        raise ValueError("input size")
    return block.decode("utf-8-sig")


class BoundedLoader(yaml.SafeLoader):
    """Compose data nodes only; aliases, duplicate keys and deep input are rejected."""

    def __init__(self, text):
        super().__init__(text)
        self.depth = self.nodes = 0

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent) or self.depth >= 24 or self.nodes >= 6000:
            raise ValueError("unsupported YAML structure")
        self.depth += 1
        self.nodes += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


def mapping(node):
    if not isinstance(node, MappingNode):
        raise ValueError("expected mapping")
    out = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value in out or key.value == "<<":
            raise ValueError("unsupported mapping key")
        out[key.value] = value
    return out


def scalar(node):
    return node.value if isinstance(node, ScalarNode) else ""


@dataclass(frozen=True)
class Policy:
    max_timeout_minutes: int = 360
    require_hashes: bool = False
    write_scopes: frozenset[str] | None = None
    levels: tuple[tuple[str, str], ...] = ()
    exceptions: tuple[tuple[str, str], ...] = ()
    fail_on: str = "error"

    @classmethod
    def parse(cls, data):
        if set(data) - {"ci", "dependencies", "severity", "exceptions", "fail_on"}:
            raise ValueError("unknown policy key")
        ci, deps, levels = (data.get(k, {}) for k in ("ci", "dependencies", "severity"))
        if not all(isinstance(v, dict) for v in (ci, deps, levels)):
            raise ValueError("invalid policy table")
        if set(ci) - {"max_timeout_minutes", "allowed_write_scopes"} or set(deps) - {"require_hashes"}:
            raise ValueError("unknown policy setting")
        timeout = ci.get("max_timeout_minutes", 360)
        need_hash = deps.get("require_hashes", False)
        scopes = ci.get("allowed_write_scopes")
        gate = data.get("fail_on", "error")
        if type(timeout) is not int or not 1 <= timeout <= 360 or type(need_hash) is not bool:
            raise ValueError("invalid policy value")
        if not isinstance(gate, str) or gate not in {"warning", "error", "none"}:
            raise ValueError("invalid gate")
        if scopes is not None and (not isinstance(scopes, list) or any(not isinstance(x, str) or not re.fullmatch(r"[a-z][a-z-]{0,31}", x) for x in scopes)):
            raise ValueError("invalid scopes")
        for rule, level in levels.items():
            if rule not in RULES or rule == "IO001" or not isinstance(level, str) or level not in RANK:
                raise ValueError("invalid severity")
        exceptions = []
        opt = data.get("exceptions", [])
        if not isinstance(opt, list) or len(opt) > 128:
            raise ValueError("invalid exception list")
        for x in opt:
            if not isinstance(x, dict) or set(x) != {"rule", "path", "reason"}:
                raise ValueError("invalid exception")
            if not all(isinstance(x[k], str) for k in x):
                raise ValueError("invalid exception value")
            path, rule, reason = x["path"], x["rule"], x["reason"].strip()
            if rule not in RULES or rule == "IO001" or not (12 <= len(reason) <= 400):
                raise ValueError("invalid exception reason or rule")
            if (not path or len(path)>240 or any(part in ("", ".", "..") for part in path.split("/"))
                    or any(ch in path for ch in "*?[]:\\") or any(ord(ch)<32 for ch in path)):
                raise ValueError("exception requires exact relative path")
            exceptions.append((path, rule))
        if len(set(exceptions)) != len(exceptions):
            raise ValueError("duplicate exceptions")
        return cls(timeout, need_hash, None if scopes is None else frozenset(scopes),
                   tuple(sorted(levels.items())), tuple(sorted(exceptions)), gate)


def audit_workflow(content, add, policy=Policy()):
    top = mapping(yaml.compose(content, Loader=BoundedLoader))
    if "jobs" not in top:
        raise ValueError("jobs missing")
    if "permissions" not in top:
        add("CI003", 1, "workflow")
    for is_workflow, role, job in [(True, "workflow", top)] + [
        (False, name, mapping(node)) for name, node in mapping(top["jobs"]).items()
    ]:
        if "permissions" in job:
            perms = job["permissions"]
            if isinstance(perms, ScalarNode):
                if perms.value == "write-all":
                    add("CI002", perms.start_mark.line + 1, role)
                elif perms.value != "read-all":
                    raise ValueError("invalid permissions")
            else:
                for scope, grant in mapping(perms).items():
                    level = scalar(grant)
                    if level not in {"none", "read", "write"}:
                        raise ValueError("invalid scope permission")
                    if level == "write" and policy.write_scopes is not None and scope not in policy.write_scopes:
                        add("CI008", grant.start_mark.line + 1, role + ":" + scope)
        if is_workflow:
            continue
        if "runs-on" in job:
            timeout = job.get("timeout-minutes")
            if timeout is None:
                add("CI004", job["runs-on"].start_mark.line + 1, role)
            else:
                raw = scalar(timeout)
                if not re.fullmatch(r"[1-9][0-9]{0,2}", raw) or not 1 <= int(raw) <= policy.max_timeout_minutes:
                    add("CI006", timeout.start_mark.line + 1, role)
        uses = []
        images = []
        if "container" in job:
            images.append(job["container"])
        if "services" in job:
            images.extend(mapping(job["services"]).values())
        if "uses" in job:
            uses.append((job["uses"], {}))
        if "steps" in job:
            steps = job["steps"]
            if not isinstance(steps, SequenceNode):
                raise ValueError("steps must be a list")
            for node in steps.value:
                step = mapping(node)
                if "uses" in step:
                    uses.append((step["uses"], step))
        for node, step in uses:
            value = scalar(node)
            if not value:
                raise ValueError("invalid uses")
            if value.startswith("./"):
                continue
            if value.startswith("docker://"):
                images.append(node)
                continue
            name, _, ref = value.partition("@")
            if "/" in name and not re.fullmatch(r"[A-Fa-f0-9]{40}", ref):
                add("CI001", node.start_mark.line + 1, role + ":" + name)
            elif "/" not in name:
                raise ValueError("unsupported uses")
            if name.lower() == "actions/checkout" and step:
                opts = mapping(step["with"]) if "with" in step else {}
                if scalar(opts.get("persist-credentials")).lower() != "false":
                    add("CI007", node.start_mark.line + 1, role + ":checkout")
        for n in images:
            source = n if isinstance(n, ScalarNode) else mapping(n).get("image")
            image = scalar(source).removeprefix("docker://")
            if not image:
                raise ValueError("invalid container image")
            if not re.search(r"@sha256:[a-fA-F0-9]{64}$", image):
                add("CI005", source.start_mark.line + 1, role + ":container")


PACKAGE = re.compile(r"^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]*\])?(.*)$")
EXACT = re.compile(r"^===?\s*[0-9][a-zA-Z0-9.!+_-]*$")


def audit_requirements(content, add, policy=Policy()):
    contiguous = ""
    marker_line = 1
    for i, line in enumerate(content.splitlines(), 1):
        if not contiguous:
            marker_line = i
        contiguous += line.strip()
        if contiguous.endswith("\\"):
            contiguous = contiguous[:-1] + " "
            continue
        entry = re.split(r"\s+#", contiguous, maxsplit=1)[0].strip()
        contiguous = ""
        if entry.startswith("-"):
            if entry != "--require-hashes":
                add("DEP003", marker_line, "directive")
            continue
        spec = re.split(r"\s+--hash(?:=|\s)", entry, maxsplit=1)[0].split(";", 1)[0].strip()
        match = PACKAGE.fullmatch(spec)
        if match:
            name = re.sub("[-_.]+", "-", match[1]).lower()
            if not EXACT.fullmatch(match[2].strip()):
                add("DEP001", marker_line, name)
            elif policy.require_hashes and not re.search(r"(?:^|\s)--hash(?:=|\s+)sha256:[a-fA-F0-9]{64}(?=\s|$)", entry):
                add("DEP002", marker_line, name)
    if contiguous:
        raise ValueError("unfinished requirements line")


def audit(root: Path, policy=Policy()):
    root = root.absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("repository must be an ordinary directory")
    root = root.resolve(strict=True)
    findings = []
    tokens = Counter()
    files_seen = 0
    levels = dict(policy.levels)
    exceptions = set(policy.exceptions)

    def finding(relative, rule, line, key=""):
        sev, message, fix = RULES[rule]
        if (relative, rule) in exceptions:
            return
        sev = levels.get(rule, sev)
        token = (relative, rule, key)
        tokens[token] += 1
        fp = hashlib.sha256(json.dumps([*token, tokens[token]], ensure_ascii=True).encode()).hexdigest()
        findings.append(Finding(relative, line, rule, sev, message, fix, fp))

    def visit(path, check):
        nonlocal files_seen
        rel = path.relative_to(root).as_posix()
        files_seen += 1
        previous = len(findings)
        try:
            check(safe_read(root, path), lambda r, l, k="": finding(rel, r, l, k))
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            del findings[previous:]
            finding(rel, "IO001", 1)

    wf = root / ".github" / "workflows"
    try:
        for entry in (wf.parent, wf):
            if entry.is_symlink() or (entry.exists() and is_reparse(entry.lstat())):
                raise ValueError("linked workflow path")
        items = [(p, lambda data, add: audit_requirements(data, add, policy)) for p in root.glob("requirements*.txt")]
        if wf.parent.exists() and not wf.parent.is_dir():
            raise ValueError("invalid workflow directory")
        if wf.is_dir():
            items += [(p, lambda data, add: audit_workflow(data, add, policy)) for p in wf.iterdir() if p.suffix in (".yaml", ".yml")]
        elif wf.exists():
            raise ValueError("workflow path is not directory")
        config = root / "pyproject.toml"
        if len(items) + int(config.exists() or config.is_symlink()) > MAX_FILES:
            raise ValueError("input count")
        for path, check in sorted(items, key=lambda pair: pair[0]):
            visit(path, check)
        if config.exists() or config.is_symlink():
            def check_config(content, add):
                tool = tomllib.loads(content).get("tool", {})
                pytest = tool.get("pytest", {}).get("ini_options", {})
                if isinstance(pytest, dict) and re.search(r"(?:^|\s)--showlocals(?:\s|$)", " ".join(pytest["addopts"]) if isinstance(pytest.get("addopts"), list) and all(isinstance(x, str) for x in pytest["addopts"]) else str(pytest.get("addopts", ""))):
                    line = next((i for i, x in enumerate(content.splitlines(), 1) if "addopts" in x and "--showlocals" in x), 1)
                    add("CONFIG001", line, "pytest")
            visit(config, check_config)
    except (OSError, ValueError, AttributeError):
        finding(".", "IO001", 1, "inputs")
    return files_seen, sorted(findings, key=lambda x: (x.path, x.line, x.rule, x.fingerprint))


def report_sarif(rows, incomplete=False):
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      "runs": [{"invocations": [{"executionSuccessful": not incomplete}], "tool": {"driver": {"name": "Ayamil Repo Guard", "version": VERSION, "rules": [
        {"id": k, "shortDescription": {"text": v[1]}, "help": {"text": v[2]}} for k, v in sorted(RULES.items())]}},
        "results": [{"ruleId": f.rule, "level": f.severity, "message": {"text": f.message},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f.path)}, "region": {"startLine": f.line}}}],
          "partialFingerprints": {"repoGuard/v1": f.fingerprint}} for f in rows]}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    parser.add_argument("--fail-on", choices=["warning", "error", "none"], help="Override the policy threshold (default: error).")
    parser.add_argument("--policy", type=Path, help="Explicitly load a trusted TOML policy; never auto-loaded from the target.")
    parser.add_argument("--show-existing", action="store_true", help="Include baseline findings in output, while gating only on new ones.")
    parser.add_argument("--list-rules", action="store_true", help="List rule IDs, default severities, and remedies without reading a target.")
    parser.add_argument("--baseline", type=Path, help="Use a complete JSON report from the same project as a baseline.")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    if args.list_rules:
        for key, (level, message, fix) in sorted(RULES.items()):
            print(f"{key} [{level}] {message} {fix}")
        return 0
    try:
        policy = Policy()
        if args.policy:
            p = args.policy.absolute()
            policy = Policy.parse(tomllib.loads(safe_read(p.parent.resolve(), p.parent.resolve() / p.name, 64 * 1024)))
        fail_on = args.fail_on or policy.fail_on
        scope = asdict(policy)
        scope.pop("fail_on")
        if scope["write_scopes"] is not None:
            scope["write_scopes"] = sorted(scope["write_scopes"])
        policy_id = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
        count, findings = audit(args.root, policy)
        incomplete = count == 0 or any(f.rule == "IO001" for f in findings)
        rows = findings
        old = set()
        if args.baseline:
            p = args.baseline.absolute()
            data = json.loads(safe_read(p.parent.resolve(), p.parent.resolve() / p.name, 8 * 1024 * 1024))
            if (not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1
                    or data.get("baseline_applied") is not False or data.get("incomplete") is not False
                    or not isinstance(data.get("findings"), list)):
                raise ValueError("baseline must be complete")
            if data.get("policy_id") != policy_id:
                raise ValueError("baseline policy changed; create a fresh baseline after review")
            old = {f["fingerprint"] for f in data["findings"]}
            if any(not isinstance(x, str) or not re.fullmatch(r"[a-f0-9]{64}", x) for x in old):
                raise ValueError("invalid baseline fingerprint")
            rows = [f for f in findings if f.rule == "IO001" or f.fingerprint not in old]
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("repo-guard: invalid or unsafe audit input/baseline", file=sys.stderr)
        return 2
    current = {x.fingerprint for x in findings}
    summary = {"new": len(rows), "existing": len(findings)-len(rows), "not_seen": len(old-current) if not incomplete else None}
    displayed = findings if args.show_existing else rows
    if args.format == "json":
        print(json.dumps({"schema": 1, "version": VERSION, "inputs": count, "incomplete": incomplete,
              "baseline_applied": bool(args.baseline), "policy_id": policy_id, "summary": summary, "findings": [asdict(x) for x in displayed]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(report_sarif(displayed, incomplete), indent=2))
    elif args.format == "markdown":
        print("# Repo Guard report")
        print(f"\nInputs: {count} · New: {summary['new']} · Existing: {summary['existing']}")
        if incomplete:
            print("\n> Audit incomplete. Do not interpret missing findings as security fixes.")
        print("\n| Severity | Rule | File and line | Remediation |\n| --- | --- | --- | --- |")
        for f in displayed:
            location = quote(f.path, safe="/.-_") + ":" + str(f.line)
            print(f"| {f.severity} | {f.rule} | {location} | {f.remediation} |")
    else:
        for f in displayed:
            print(f"{ascii(f.path)}:{f.line}: {f.severity.upper()} {f.rule}: {f.message}\n  Fix: {f.remediation}")
        print(f"{count} input(s), {len(rows)} finding(s)." + (" Audit incomplete; review scope or inputs." if incomplete else ""))
    if not count:
        print("repo-guard: no supported audit inputs found", file=sys.stderr)
    if incomplete:
        return 2
    return int(fail_on != "none" and any(RANK[f.severity] >= RANK[fail_on] for f in rows))


if __name__ == "__main__":
    raise SystemExit(main())
