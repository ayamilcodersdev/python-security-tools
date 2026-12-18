import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from repo_guard import audit, main, report_sarif


class RepoGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def put(self, name, contents):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contents, encoding="utf-8")
        return p

    def run_cli(self, *opts):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(self.root), *opts])
        return code, out.getvalue()

    def test_deterministic_findings_and_fixes(self):
        self.put("requirements.txt", "requests>=2\nPyYAML==6.0.3\n")
        self.put(".github/workflows/check.yml", """name: Check
permissions: write-all
jobs:
  workflow:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
""")
        count, rows = audit(self.root)
        self.assertEqual(count, 2)
        self.assertEqual({f.rule for f in rows}, {"CI001", "CI002", "CI004", "CI007", "DEP001"})
        self.assertTrue(all(f.remediation and len(f.fingerprint) == 64 for f in rows))
        self.assertEqual(rows, audit(self.root)[1])
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(report_sarif(rows)["version"], "2.1.0")

    def test_pin_continuation_with_hash_and_marker(self):
        self.put("requirements.txt", "safe==1.0 " + chr(92) + "\n  --hash=sha256:abc\nsecond==2.4; python_version > '3'\nthird==1.*\n")
        self.assertEqual([(f.line, f.rule) for f in audit(self.root)[1]], [(4, "DEP001")])

    def test_baseline_ignores_line_move_but_detects_new_risk(self):
        self.put("requirements.txt", "example>=1\n")
        code, report = self.run_cli("--format", "json", "--fail-on", "none")
        self.assertEqual(code, 0)
        baseline = self.put("baseline.json", report)
        self.put("requirements.txt", "# moved\nexample>=1\nanother>=2\n")
        code, report = self.run_cli("--baseline", str(baseline), "--format", "json", "--fail-on", "warning")
        self.assertEqual(code, 1)
        self.assertEqual([x["line"] for x in json.loads(report)["findings"]], [3])

    def test_clean_workflow_and_reusable_workflow(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.put(".github/workflows/check.yml", f"""permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
    - uses: actions/checkout@{sha}
      with:
        persist-credentials: false
  reusable:
    uses: owner/repo/.github/workflows/test.yml@{sha}
""")
        self.assertEqual(self.run_cli("--format", "json")[0], 0)
        self.assertEqual(audit(self.root)[1], [])

    def test_yaml_alias_duplicate_and_size_fail_closed(self):
        for text in ("jobs: &a {a: *a}", "jobs: {}\njobs: {}", "x: " + "x" * (300 * 1024)):
            with self.subTest(length=len(text)):
                self.put(".github/workflows/check.yml", text)
                code, output = self.run_cli("--format", "json", "--fail-on", "none")
                self.assertEqual(code, 2)
                self.assertTrue(json.loads(output)["incomplete"])

    def test_does_not_read_symlink(self):
        outside = self.root.parent / (self.root.name + "-outside.txt")
        outside.write_text("sentinel-contents", encoding="utf-8")
        self.addCleanup(outside.unlink)
        try:
            (self.root / "requirements.txt").symlink_to(outside)
        except OSError:
            self.skipTest("symlink not permitted")
        code, output = self.run_cli("--format", "json")
        self.assertEqual(code, 2)
        self.assertNotIn("sentinel", output)
        self.assertEqual(json.loads(output)["findings"][0]["rule"], "IO001")

    def test_empty_scope_is_not_success(self):
        code, output = self.run_cli("--format", "json")
        self.assertEqual(code, 2)
        self.assertTrue(json.loads(output)["incomplete"])

    def test_pytest_debug_config(self):
        self.put("pyproject.toml", """[tool.pytest.ini_options]
addopts = ["-q", "--showlocals"]
""")
        self.assertEqual([f.rule for f in audit(self.root)[1]], ["CONFIG001"])

    def test_sarif_relative_urls_and_locations(self):
        self.put(".github/workflows/my job.yml", "jobs: {}\n")
        code, output = self.run_cli("--format", "sarif")
        self.assertEqual(code, 0)
        result = json.loads(output)["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".github/workflows/my%20job.yml")
        self.assertNotIn(str(self.root), output)


if __name__ == "__main__":
    unittest.main()
