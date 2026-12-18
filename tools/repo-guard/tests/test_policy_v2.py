import json
from test_repo_guard import RepoGuardTests as Base


# Reuse fixtures without inheriting and repeating the v0.1 regression tests.
import unittest
class PolicyTests(unittest.TestCase):
    setUp = Base.setUp
    put = Base.put
    run_cli = Base.run_cli

    def findings(self, *flags):
        code, data = self.run_cli("--format", "json", *flags)
        return code, json.loads(data)

    def test_container_pins_cover_steps_jobs_and_services(self):
        self.put(".github/workflows/check.yml", """permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    container: image:stable
    services:
      db:
        image: db@sha256:""" + "0" * 64 + """
    steps:
    - uses: docker://other:latest
    - uses: ./local
""")
        _, report = self.findings()
        self.assertEqual([x["rule"] for x in report["findings"]], ["CI005", "CI005"])

    def test_checkout_and_timeouts(self):
        self.put(".github/workflows/a.yml", """permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 0
    steps:
    - uses: actions/checkout@stable
""")
        _, report = self.findings()
        self.assertEqual({x["rule"] for x in report["findings"]}, {"CI001","CI006","CI007"})

    def test_policy_limits_timeout_and_grants(self):
        f = self.put("policy.toml", """fail_on = "warning"
[ci]
max_timeout_minutes = 20
allowed_write_scopes = ["id-token"]
""")
        self.put(".github/workflows/a.yml", """permissions: {}
jobs:
  test:
    permissions:
      id-token: write
      contents: write
    runs-on: ubuntu-latest
    timeout-minutes: 25
""")
        code, report = self.findings("--policy", str(f))
        self.assertEqual(code, 1)
        self.assertEqual({x["rule"] for x in report["findings"]}, {"CI006","CI008"})
        code, report = self.findings("--policy", str(f), "--fail-on", "none")
        self.assertEqual(code, 0)

    def test_hashes_and_unfollowed_includes(self):
        f = self.put("policy.toml", "[dependencies]\nrequire_hashes = true\n")
        self.put("requirements.txt", "pkg==1.0 --hash sha256:" + "a"*64 + "\npkg2==2.0\n-r other.txt\n")
        _, report = self.findings("--policy", str(f))
        self.assertEqual([(x["rule"], x["line"]) for x in report["findings"]], [("DEP002",2),("DEP003",3)])
        self.assertEqual(report["inputs"], 1)

    def test_exact_exception_and_severity(self):
        f = self.put("policy.toml", """[severity]
DEP001 = "error"
[[exceptions]]
rule = "DEP001"
path = "requirements-dev.txt"
reason = "Local development tools intentionally float."
""")
        self.put("requirements-dev.txt", "a>=1\n")
        self.put("requirements.txt", "b>=1\n")
        code, report = self.findings("--policy", str(f))
        self.assertEqual(code, 1)
        self.assertEqual([(x["path"],x["severity"]) for x in report["findings"]], [("requirements.txt","error")])

    def test_policy_validation(self):
        values = ("typo = true","[ci]\nmax_timeout_minutes = true","[severity]\nIO001 = 'warning'",
                  '[[exceptions]]\npath="../a"\nrule="CI001"\nreason="This is outside the root."')
        self.put("requirements.txt", "pkg==1")
        for value in values:
            f = self.put("policy.toml", value)
            with self.subTest(value=value):
                self.assertEqual(self.run_cli("--policy", str(f), "--fail-on", "none")[0], 2)

    def test_configuration_never_auto_loads(self):
        self.put("requirements.txt", "example>=1\n")
        self.put(".repo-guard.toml","deliberately_invalid")
        self.assertEqual(self.findings()[0], 0)

    def test_baseline_rejects_different_policy(self):
        self.put("requirements.txt", "pkg>=1")
        _, data = self.findings()
        prior = self.put("baseline.json", json.dumps(data))
        f = self.put("policy.toml","[dependencies]\nrequire_hashes=true\n")
        self.assertEqual(self.run_cli("--policy",str(f),"--baseline",str(prior))[0],2)

    def test_baseline_summary_review_and_display_existing(self):
        self.put("requirements.txt","a>=1\nb>=2\n")
        _, data = self.findings()
        prior = self.put("baseline.json",json.dumps(data))
        self.put("requirements.txt","a>=1\nc>=3\n")
        _, data = self.findings("--baseline",str(prior),"--show-existing")
        self.assertEqual(data["summary"],{"new":1,"existing":1,"not_seen":1})
        self.assertEqual(len(data["findings"]),2)

    def test_invalid_maps_do_not_hide_next_workflow(self):
        self.put(".github/workflows/a.yml","permissions: null\njobs: {}\n")
        self.put(".github/workflows/b.yml","jobs: {}\n")
        code, data = self.findings()
        self.assertEqual(code,2)
        self.assertEqual({x["rule"] for x in data["findings"]},{"IO001","CI003"})

    def test_sarif_reports_incomplete_and_markdown_escapes_paths(self):
        self.put(".github/workflows/first | second.yml","jobs: {}\n")
        code, md = self.run_cli("--format","markdown")
        self.assertEqual(code,0)
        self.assertIn("first%20%7C%20second.yml", md)
        self.put(".github/workflows/p.yaml","words: not a workflow\n")
        code, sarif = self.run_cli("--format","sarif")
        self.assertEqual(code,2)
        self.assertFalse(json.loads(sarif)["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_list_rules_with_no_inputs(self):
        code, body = self.run_cli("--list-rules")
        self.assertEqual(code,0)
        self.assertIn("CI008",body)

del Base  # prevent unittest from collecting the imported suite twice

if __name__ == "__main__":
    unittest.main()
