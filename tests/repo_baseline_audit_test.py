"""Tests for scripts/repo-baseline-audit.py with a fake gh. Run: python3 -m unittest discover -s tests -p '*_test.py'"""
import datetime as dt
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "repo-baseline-audit.py"
spec = importlib.util.spec_from_file_location("audit", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

NOW = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc)
O = "MnemoShare"
CALLER = "uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1"
SCAN = "gitleaks and trivy run here"


class FakeGh:
    def __init__(self, data):
        self.data = data

    def get(self, path, raw=False, paginate=False):
        if path not in self.data:
            raise audit.GhError(404, "Not Found")
        v = self.data[path]
        if isinstance(v, Exception):
            raise v
        return v


def repo(name="r", pushed="2026-11-20T00:00:00Z", **kw):
    return {"name": name, "default_branch": "main", "visibility": "private", "pushed_at": pushed,
            "archived": False, **kw}


def ruleset_rules(approvals=1, stale=True, checks=("ci",)):
    return [
        {"type": "pull_request", "ruleset_id": 7, "parameters": {
            "required_approving_review_count": approvals, "dismiss_stale_reviews_on_push": stale,
            "require_code_owner_review": False}},
        {"type": "required_status_checks", "ruleset_id": 7,
         "parameters": {"required_status_checks": [{"context": c} for c in checks]}},
        {"type": "non_fast_forward", "ruleset_id": 7}, {"type": "deletion", "ruleset_id": 7}]


def world(name="r", rules=None, review=True, scans=True):
    base = f"repos/{O}/{name}"
    files = {}
    if review:
        files[".github/workflows/claude-code-review.yml"] = CALLER
    if scans:
        files[".github/workflows/ci.yml"] = SCAN
    d = {f"{base}/contents/.github/workflows?ref=main": [
        {"type": "file", "name": p.split("/")[-1], "path": p} for p in files]}
    for p, t in files.items():
        d[f"{base}/contents/{p}?ref=main"] = t
    if rules is not None:
        d[f"{base}/rules/branches/main"] = rules
        d[f"{base}/rulesets/7"] = {"bypass_actors": []}
    return d


def inspect(data, r=None, change=("r",)):
    return audit.inspect(FakeGh(data), r or repo(), set(change), NOW)


class Verdicts(unittest.TestCase):
    def test_provisioner_shaped_is_standard(self):
        res = inspect(world(rules=ruleset_rules()))
        self.assertEqual(res["verdict"], "standard", res["reasons"])

    def test_classic_protection_is_standard(self):
        d = world()
        d[f"repos/{O}/r/branches/main/protection"] = {
            "required_pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": True},
            "required_status_checks": {"contexts": ["ci"]}, "enforce_admins": {"enabled": True},
            "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False}}
        res = inspect(d)
        self.assertEqual(res["verdict"], "standard", res["reasons"])

    def test_no_protection_is_below(self):
        res = inspect(world())
        self.assertEqual(res["verdict"], "below")
        self.assertIn("no branch protection", res["reasons"])

    def test_ruleset_with_zero_approvals_is_below(self):
        res = inspect(world(rules=ruleset_rules(approvals=0)))
        self.assertEqual(res["verdict"], "below")
        self.assertEqual(res["reasons"], ["approvals 0 < 1"])

    def test_ruleset_with_bypass_actor_does_not_enforce_admins(self):
        d = world(rules=ruleset_rules())
        d[f"repos/{O}/r/rulesets/7"] = {"bypass_actors": [{"actor_type": "RepositoryRole"}]}
        self.assertEqual(inspect(d)["reasons"], ["admins not enforced"])

    def test_only_missing_review_caller(self):
        res = inspect(world(rules=ruleset_rules(), review=False))
        self.assertEqual(res["verdict"], "below")
        self.assertEqual(res["reasons"], ["no claude-review caller"])

    def test_workflow_call_counts_as_review_caller(self):
        d = world(rules=ruleset_rules(), review=False)
        d[f"repos/{O}/r/contents/.github/workflows?ref=main"].append(
            {"type": "file", "name": "ci2.yml", "path": ".github/workflows/ci2.yml"})
        d[f"repos/{O}/r/contents/.github/workflows/ci2.yml?ref=main"] = CALLER
        self.assertEqual(inspect(d)["verdict"], "standard")

    def test_missing_scanners_and_change_report(self):
        res = inspect(world(rules=ruleset_rules(), scans=False), change=())
        self.assertEqual(res["reasons"], ["no gitleaks", "no trivy", "not in change report"])

    def test_dormant(self):
        res = inspect({}, repo(pushed="2026-03-01T00:00:00Z"))
        self.assertEqual(res["verdict"], "dormant")

    def test_archived(self):
        self.assertEqual(inspect({}, repo(archived=True))["verdict"], "archived")

    def test_read_failure_is_noted(self):
        d = world(rules=ruleset_rules())
        d[f"repos/{O}/r/branches/main/protection"] = audit.GhError(403, "Upgrade")
        res = inspect(d)
        self.assertEqual(res["verdict"], "standard")
        self.assertTrue(res["notes"])


class Exceptions(unittest.TestCase):
    def results(self, exceptions):
        d = world(rules=ruleset_rules(approvals=0))
        return audit.audit(FakeGh(d), [repo()], {"r"}, exceptions, NOW)

    def test_exception_applied(self):
        res, unused = self.results([{"repo": "r", "reason": "legacy", "ticket": "MCI-9"}])
        self.assertEqual(res[0]["verdict"], "exception")
        self.assertEqual(unused, [])

    def test_unused_exception_fails_the_run(self):
        res, unused = self.results([{"repo": "ghost", "reason": "x", "ticket": "MCI-9"}])
        self.assertEqual(len(unused), 1)
        self.assertEqual(res[0]["verdict"], "below")

    def test_parse_exceptions(self):
        text = "# c\n- repo: a\n  reason: \"why: this\"\n  ticket: MCI-1\n- repo: b\n  reason: r # note\n  ticket: MCI-2\n"
        self.assertEqual(audit.parse_exceptions(text), [
            {"repo": "a", "reason": "why: this", "ticket": "MCI-1"},
            {"repo": "b", "reason": "r", "ticket": "MCI-2"}])

    def test_parse_exceptions_requires_fields(self):
        with self.assertRaises(ValueError):
            audit.parse_exceptions("- repo: a\n  reason: x\n")


class Run(unittest.TestCase):
    def data(self, **kw):
        d = world(rules=ruleset_rules(**kw))
        d[f"orgs/{O}/repos?per_page=100&type=all"] = [repo()]
        d[f"repos/{O}/mnemoshare/contents/.github/scripts/change-report.py?ref=demo/0.x"] = (
            'DEFAULT_REPOS = ["r",\n    "x"]\nOTHER = 1\n')
        return d

    def run_audit(self, d, exc=""):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "e.yml"
            p.write_text(exc)
            return audit.run(FakeGh(d), O, p, False, NOW)

    def test_exit_zero_when_standard(self):
        out, code = self.run_audit(self.data())
        self.assertEqual(code, 0)
        self.assertIn("| r |", out)
        self.assertIn("standard", out)

    def test_exit_one_when_below(self):
        out, code = self.run_audit(self.data(approvals=0))
        self.assertEqual(code, 1)
        self.assertIn("below: approvals 0 < 1", out)

    def test_exit_one_on_unused_exception(self):
        out, code = self.run_audit(self.data(), "- repo: ghost\n  reason: x\n  ticket: MCI-1\n")
        self.assertEqual(code, 1)
        self.assertIn("Unused exceptions", out)

    def test_exception_clears_exit(self):
        _, code = self.run_audit(self.data(approvals=0), "- repo: r\n  reason: x\n  ticket: MCI-1\n")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
