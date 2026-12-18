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

VERSION = "0.1.0"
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


def audit_workflow(content, add):
    top = mapping(yaml.compose(content, Loader=BoundedLoader))
    if "permissions" not in top:
        add("CI003", 1, "workflow")
    for is_workflow, role, job in [(True, "workflow", top)] + [
        (False, name, mapping(node)) for name, node in mapping(top["jobs"]).items()
    ]:
        perms = job.get("permissions")
        if scalar(perms).lower() == "write-all":
            add("CI002", perms.start_mark.line + 1, role)
        if is_workflow:
            continue
        if "runs-on" in job and not scalar(job.get("timeout-minutes")).strip():
            add("CI004", job["runs-on"].start_mark.line + 1, role)
        uses = []
        if "uses" in job:
            uses.append(job["uses"])
        steps = job.get("steps")
        if isinstance(steps, SequenceNode):
            for node in steps.value:
                step = mapping(node)
                if "uses" in step:
                    uses.append(step["uses"])
        for node in uses:
            value = scalar(node)
            if value.startswith(("./", "docker://")):
                continue
            name, _, ref = value.partition("@")
            if "/" in name and not re.fullmatch(r"[A-Fa-f0-9]{40}", ref):
                # Raw configuration is never included in output.
                add("CI001", node.start_mark.line + 1, role + ":" + name)


PACKAGE = re.compile(r"^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]*\])?(.*)$")
EXACT = re.compile(r"^===?\s*[0-9][a-zA-Z0-9.!+_-]*$")


def audit_requirements(content, add):
    contiguous = ""
    marker_line = 1
    for i, line in enumerate(content.splitlines(), 1):
        if not contiguous:
            marker_line = i
        contiguous += line.strip()
        if contiguous.endswith("\\"):
            contiguous = contiguous[:-1] + " "
            continue
        spec = re.split(r"\s+(?:#|--hash=)", contiguous, maxsplit=1)[0].split(";", 1)[0].strip()
        contiguous = ""
        match = PACKAGE.fullmatch(spec)
        if match and not EXACT.fullmatch(match[2].strip()):
            add("DEP001", marker_line, re.sub("[-_.]+", "-", match[1]).lower())
    if contiguous:
        raise ValueError("unfinished requirements line")


def audit(root: Path):
    root = root.absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("repository must be an ordinary directory")
    root = root.resolve(strict=True)
    findings = []
    tokens = Counter()
    files_seen = 0

    def finding(relative, rule, line, key=""):
        sev, message, fix = RULES[rule]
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
        items = [(p, audit_requirements) for p in root.glob("requirements*.txt")]
        if wf.is_dir():
            items += [(p, audit_workflow) for p in wf.iterdir() if p.suffix in (".yaml", ".yml")]
        elif wf.exists():
            raise ValueError("workflow path is not directory")
        if len(items) > MAX_FILES:
            raise ValueError("input count")
        for path, check in sorted(items, key=lambda pair: pair[0]):
            visit(path, check)
        config = root / "pyproject.toml"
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


def report_sarif(rows):
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      "runs": [{"tool": {"driver": {"name": "Ayamil Repo Guard", "version": VERSION, "rules": [
        {"id": k, "shortDescription": {"text": v[1]}, "help": {"text": v[2]}} for k, v in sorted(RULES.items())]}},
        "results": [{"ruleId": f.rule, "level": f.severity, "message": {"text": f.message},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f.path)}, "region": {"startLine": f.line}}}],
          "partialFingerprints": {"repoGuard/v1": f.fingerprint}} for f in rows]}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--fail-on", choices=["warning", "error", "none"], default="error")
    parser.add_argument("--baseline", type=Path, help="Use a complete JSON report from the same project as a baseline.")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        count, findings = audit(args.root)
        incomplete = count == 0 or any(f.rule == "IO001" for f in findings)
        rows = findings
        if args.baseline:
            p = args.baseline.absolute()
            data = json.loads(safe_read(p.parent.resolve(), p.parent.resolve() / p.name, 8 * 1024 * 1024))
            if data["schema"] != 1 or data["baseline_applied"] is not False or data["incomplete"] is not False:
                raise ValueError("baseline must be complete")
            old = {f["fingerprint"] for f in data["findings"]}
            rows = [f for f in findings if f.rule == "IO001" or f.fingerprint not in old]
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("repo-guard: invalid or unsafe audit input/baseline", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"schema": 1, "version": VERSION, "inputs": count, "incomplete": incomplete,
              "baseline_applied": bool(args.baseline), "findings": [asdict(x) for x in rows]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(report_sarif(rows), indent=2))
    else:
        for f in rows:
            print(f"{ascii(f.path)}:{f.line}: {f.severity.upper()} {f.rule}: {f.message}\n  Fix: {f.remediation}")
        print(f"{count} input(s), {len(rows)} finding(s)." + (" Audit incomplete; review scope or inputs." if incomplete else ""))
    if not count:
        print("repo-guard: no supported audit inputs found", file=sys.stderr)
    if incomplete:
        return 2
    return int(args.fail_on != "none" and any(RANK[f.severity] >= RANK[args.fail_on] for f in rows))


if __name__ == "__main__":
    raise SystemExit(main())
