"""Tests for scripts/repo-baseline-audit.py with a fake gh. Run: python3 -m unittest discover -s tests -p '*_test.py'"""
import datetime as dt
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "repo-baseline-audit.py"
spec = importlib.util.spec_from_file_location("audit", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

NOW = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc)
O = "MnemoShare"
CALLER = "jobs:\n  review:\n    uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1\n"
SCAN = ("jobs:\n  scan:\n    steps:\n      - uses: gitleaks/gitleaks-action@v2\n"
        "      - run: |\n          trivy fs .\n")
ACTION = "jobs:\n  r:\n    steps:\n      - uses: anthropics/claude-code-action@abc # v1\n"
REVIEW_PATH = ".github/workflows/claude-code-review.yml"
CI_PATH = ".github/workflows/ci.yml"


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


def rules(approvals=1, stale=True, checks=("ci",), force=True, delete=True, rid=7):
    out = [{"type": "pull_request", "ruleset_id": rid, "parameters": {
        "required_approving_review_count": approvals, "dismiss_stale_reviews_on_push": stale}}]
    if checks:
        out.append({"type": "required_status_checks", "ruleset_id": rid,
                    "parameters": {"required_status_checks": [{"context": c} for c in checks]}})
    if force:
        out.append({"type": "non_fast_forward", "ruleset_id": rid})
    if delete:
        out.append({"type": "deletion", "ruleset_id": rid})
    return out


def classic(approvals=1, stale=True, checks=("ci",), enforce=True, force=False, delete=False):
    d = {"required_pull_request_reviews": {"required_approving_review_count": approvals,
                                           "dismiss_stale_reviews": stale},
         "required_status_checks": {"contexts": list(checks)},
         "allow_force_pushes": {"enabled": force}, "allow_deletions": {"enabled": delete}}
    if enforce is not None:
        d["enforce_admins"] = {"enabled": enforce}
    return d


def world(name="r", rs=None, files=None, states=None, bypass=(), classic_p=None):
    """rs: rule list; files: {path: text} (default review caller + scanners); states: {path: state}."""
    base = f"repos/{O}/{name}"
    if files is None:
        files = {REVIEW_PATH: CALLER, CI_PATH: SCAN}
    d = {f"{base}/contents/.github/workflows?ref=main": [
        {"type": "file", "name": p.split("/")[-1], "path": p} for p in files],
        f"{base}/actions/workflows?per_page=100": [{"workflows": [
            {"path": p, "state": (states or {}).get(p, "active")} for p in files]}]}
    for p, t in files.items():
        d[f"{base}/contents/{p}?ref=main"] = t
    if rs is not None:
        d[f"{base}/rules/branches/main"] = rs
        d[f"{base}/rulesets/7"] = {"bypass_actors": list(bypass)}
    if classic_p is not None:
        d[f"{base}/branches/main/protection"] = classic_p
    return d


def inspect(data, r=None, change=("r",)):
    return audit.inspect(FakeGh(data), r or repo(), set(change), NOW)


class Verdicts(unittest.TestCase):
    def test_provisioner_shaped_is_standard(self):
        res = inspect(world(rs=rules()))
        self.assertEqual(res["verdict"], "standard", res["reasons"] + res["unknowns"])

    def test_classic_protection_is_standard(self):
        res = inspect(world(classic_p=classic()))
        self.assertEqual(res["verdict"], "standard", res["reasons"])

    def test_no_protection_is_below(self):
        res = inspect(world())
        self.assertEqual(res["verdict"], "below")
        self.assertIn("no branch protection", res["reasons"])

    def test_ruleset_with_zero_approvals_is_below(self):
        res = inspect(world(rs=rules(approvals=0)))
        self.assertEqual((res["verdict"], res["reasons"]), ("below", ["approvals < 1"]))

    def test_stale_review_not_dismissed(self):
        self.assertEqual(inspect(world(rs=rules(stale=False)))["reasons"], ["stale reviews not dismissed"])

    def test_no_required_checks(self):
        self.assertEqual(inspect(world(rs=rules(checks=())))["reasons"], ["no required status checks"])

    def test_force_push_allowed(self):
        self.assertEqual(inspect(world(rs=rules(force=False)))["reasons"], ["force push allowed"])
        self.assertEqual(inspect(world(classic_p=classic(force=True)))["reasons"], ["force push allowed"])

    def test_deletion_allowed(self):
        self.assertEqual(inspect(world(rs=rules(delete=False)))["reasons"], ["deletion allowed"])
        self.assertEqual(inspect(world(classic_p=classic(delete=True)))["reasons"], ["deletion allowed"])

    def test_classic_without_enforce_admins_key_is_not_enforced(self):
        res = inspect(world(classic_p=classic(enforce=None)))
        self.assertEqual(res["verdict"], "below")
        self.assertEqual(len(res["reasons"]), 1)
        self.assertTrue(res["reasons"][0].startswith("admins not enforced for:"))

    def test_classic_enforce_admins_false_is_not_enforced(self):
        self.assertEqual(inspect(world(classic_p=classic(enforce=False)))["verdict"], "below")

    def test_ruleset_with_bypass_actor_does_not_enforce_admins(self):
        res = inspect(world(rs=rules(), bypass=[{"actor_type": "RepositoryRole"}]))
        self.assertEqual(res["reasons"], [
            "admins not enforced for: approvals, stale, checks, force_push, deletion"])

    def test_enforcement_is_per_requirement(self):
        # approvals only from classic without enforce_admins; the zero-bypass ruleset holds only a deletion rule
        d = world(rs=[{"type": "deletion", "ruleset_id": 7}], classic_p=classic(enforce=False, delete=False))
        res = inspect(d)
        self.assertEqual(res["verdict"], "below")
        self.assertEqual(res["reasons"], ["admins not enforced for: approvals, stale, checks, force_push"])

    def test_unreadable_ruleset_is_unknown_not_enforced(self):
        for err in (audit.GhError(403, "x"), audit.GhError(500, "x"), audit.GhError(404, "x")):
            d = world(rs=rules())
            d[f"repos/{O}/r/rulesets/7"] = err
            res = inspect(d)
            self.assertEqual(res["verdict"], "unknown", err)
            self.assertIn(audit.UNKNOWN_ADMINS, res["unknowns"])

    def test_ruleset_without_bypass_key_is_unknown(self):
        d = world(rs=rules())
        d[f"repos/{O}/r/rulesets/7"] = {"id": 7}
        res = inspect(d)
        self.assertEqual(res["verdict"], "unknown")
        self.assertIn(audit.UNKNOWN_ADMINS, res["unknowns"])

    def test_enforced_classic_covers_unreadable_ruleset(self):
        d = world(rs=rules(), classic_p=classic())
        d[f"repos/{O}/r/rulesets/7"] = audit.GhError(403, "x")
        res = inspect(d)
        self.assertNotIn(audit.UNKNOWN_ADMINS, res["unknowns"])

    def test_read_failure_makes_unknown(self):
        d = world(rs=rules())
        d[f"repos/{O}/r/branches/main/protection"] = audit.GhError(403, "Upgrade")
        res = inspect(d)
        self.assertEqual(res["verdict"], "unknown")
        self.assertTrue(res["notes"])

    def test_only_missing_review_caller(self):
        res = inspect(world(rs=rules(), files={CI_PATH: SCAN}))
        self.assertEqual((res["verdict"], res["reasons"]), ("below", ["no claude-review caller"]))

    def test_commented_out_caller_is_not_a_caller(self):
        commented = "jobs:\n  review:\n    # uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1\n"
        res = inspect(world(rs=rules(), files={REVIEW_PATH: commented, CI_PATH: SCAN}))
        self.assertEqual(res["reasons"], ["no claude-review caller"])

    def test_placeholder_caller_file_is_not_a_caller(self):
        res = inspect(world(rs=rules(), files={REVIEW_PATH: "name: Review\njobs: {}\n", CI_PATH: SCAN}))
        self.assertEqual(res["reasons"], ["no claude-review caller"])

    def test_disabled_workflow_is_ignored(self):
        res = inspect(world(rs=rules(), states={REVIEW_PATH: "disabled_manually"}))
        self.assertEqual(res["reasons"], ["no claude-review caller"])

    def test_caller_in_ci_workflow_counts(self):
        files = {CI_PATH: SCAN + CALLER.replace("jobs:\n", "")}
        self.assertEqual(inspect(world(rs=rules(), files=files))["verdict"], "standard")

    def test_local_reusable_review_file_counts(self):
        files = {CI_PATH: SCAN + "  review:\n    uses: ./.github/workflows/claude-code-review.yml\n",
                 REVIEW_PATH: ACTION}
        self.assertEqual(inspect(world(rs=rules(), files=files))["verdict"], "standard")

    def test_file_with_review_action_directly_counts(self):
        files = {CI_PATH: SCAN + ACTION.replace("jobs:\n", "")}
        self.assertEqual(inspect(world(rs=rules(), files=files))["verdict"], "standard")

    def test_local_reusable_file_with_commented_action_does_not_count(self):
        files = {CI_PATH: SCAN + "  review:\n    uses: ./.github/workflows/claude-code-review.yml\n",
                 REVIEW_PATH: "jobs:\n  r:\n    steps:\n      # - uses: anthropics/claude-code-action@v1\n"}
        self.assertEqual(inspect(world(rs=rules(), files=files))["reasons"], ["no claude-review caller"])

    def test_local_uses_of_missing_file_does_not_count(self):
        files = {CI_PATH: SCAN + "  review:\n    uses: ./.github/workflows/claude-code-review.yml\n"}
        self.assertEqual(inspect(world(rs=rules(), files=files))["reasons"], ["no claude-review caller"])

    def test_local_uses_of_disabled_file_does_not_count(self):
        files = {CI_PATH: SCAN + "  review:\n    uses: ./.github/workflows/claude-code-review.yml\n",
                 REVIEW_PATH: ACTION}
        res = inspect(world(rs=rules(), files=files, states={REVIEW_PATH: "disabled_manually"}))
        self.assertEqual(res["reasons"], ["no claude-review caller"])

    def test_scanner_named_only_in_comment_name_or_env_does_not_count(self):
        text = ("# gitleaks\njobs:\n  a:\n    name: trivy scan\n    env:\n      TOOL: gitleaks\n"
                "    steps:\n      - run: echo hi # trivy\n      - name: gitleaks\n        run: |\n          # trivy\n"
                "          make\n")
        res = inspect(world(rs=rules(), files={REVIEW_PATH: CALLER, CI_PATH: text}))
        self.assertEqual(res["reasons"], ["no gitleaks", "no trivy"])

    def test_scanner_in_inline_run_counts(self):
        text = "steps:\n  - run: docker run aquasec/trivy image x\n  - uses: gitleaks/gitleaks-action@v2\n"
        res = inspect(world(rs=rules(), files={REVIEW_PATH: CALLER, CI_PATH: text}))
        self.assertEqual(res["verdict"], "standard")

    def test_block_scalar_ends_at_dedent(self):
        text = "steps:\n  - run: |\n      make\n  - name: trivy\n    with:\n      x: trivy\n"
        res = inspect(world(rs=rules(), files={REVIEW_PATH: CALLER, CI_PATH: text}))
        self.assertIn("no trivy", res["reasons"])

    def test_missing_change_report(self):
        res = inspect(world(rs=rules()), change=())
        self.assertEqual(res["reasons"], ["not in change report"])

    def test_dormant_and_archived_are_skipped(self):
        self.assertEqual(inspect({}, repo(pushed="2026-03-01T00:00:00Z"))["verdict"], "dormant")
        self.assertEqual(inspect({}, repo(archived=True))["verdict"], "archived")


class Exceptions(unittest.TestCase):
    def entry(self, repo_name="r", reasons=("approvals < 1",)):
        return {"repo": repo_name, "reason": "legacy", "reasons": list(reasons), "ticket": "MCI-9"}

    def results(self, exceptions, rs=None, change=("r",)):
        d = world(rs=rs if rs is not None else rules(approvals=0))
        return audit.audit(FakeGh(d), [repo()], set(change), exceptions, NOW)

    def test_exception_applied(self):
        res, unused = self.results([self.entry()])
        self.assertEqual((res[0]["verdict"], unused), ("exception", []))

    def test_exception_must_cover_every_finding(self):
        res, unused = self.results([self.entry()], change=())
        self.assertEqual(res[0]["verdict"], "below")
        self.assertEqual(len(unused), 1)

    def test_exception_on_unknown_repo_is_unused(self):
        res, unused = self.results([self.entry("ghost")])
        self.assertEqual((res[0]["verdict"], len(unused)), ("below", 1))

    def test_exception_on_standard_repo_is_unused(self):
        res, unused = self.results([self.entry()], rs=rules())
        self.assertEqual((res[0]["verdict"], len(unused)), ("standard", 1))

    def test_exception_on_dormant_and_archived_is_unused(self):
        for r in (repo(pushed="2026-01-01T00:00:00Z"), repo(archived=True)):
            res = [audit.inspect(FakeGh({}), r, set(), NOW)]
            self.assertEqual(len(audit.apply_exceptions(res, [self.entry()])), 1)
            self.assertNotEqual(res[0]["verdict"], "exception")

    def test_parse_exceptions(self):
        e = self.entry()
        self.assertEqual(audit.parse_exceptions(json.dumps([e])), [e])
        self.assertEqual(audit.parse_exceptions(""), [])

    def test_parse_exceptions_rejects_bad_input(self):
        bad = [self.entry(), dict(self.entry(), extra="x"), dict(self.entry(), reasons=[]),
               dict(self.entry(), ticket=""), "not a list"]
        for b in bad:
            with self.assertRaises(ValueError):
                audit.parse_exceptions(json.dumps([b] if isinstance(b, dict) and b is not bad[0] else b))
        with self.assertRaises(ValueError):
            audit.parse_exceptions(json.dumps([self.entry(), self.entry()]))
        with self.assertRaises(ValueError):
            audit.parse_exceptions("{")


class ChangeReport(unittest.TestCase):
    def parse(self, src):
        key = f"repos/{O}/mnemoshare/contents/.github/scripts/change-report.py?ref=demo/0.x"
        return audit.change_report_repos(FakeGh({key: src}))

    def test_plain_and_annotated(self):
        self.assertEqual(self.parse('DEFAULT_REPOS = ["a",\n "b"]  # c\n'), {"a", "b"})
        self.assertEqual(self.parse('DEFAULT_REPOS: list = ["a"]\n'), {"a"})

    def test_ignores_mention_in_comment_or_docstring(self):
        self.assertEqual(self.parse('"""DEFAULT_REPOS = [x]"""\n# DEFAULT_REPOS = ["z"]\nDEFAULT_REPOS = ["a"]\n'), {"a"})

    def test_reassignment_or_missing_is_an_error(self):
        for src in ('DEFAULT_REPOS = ["a"]\nDEFAULT_REPOS = ["b"]\n', 'DEFAULT_REPOS = ["a"]\nDEFAULT_REPOS += ["b"]\n',
                    "X = 1\n", "DEFAULT_REPOS = [1]\n", "def ("):
            with self.assertRaises((ValueError, SyntaxError)):
                self.parse(src)


class Run(unittest.TestCase):
    def data(self, **kw):
        d = world(rs=rules(**kw))
        d[f"orgs/{O}/repos?per_page=100&type=all"] = [repo()]
        d[f"repos/{O}/mnemoshare/contents/.github/scripts/change-report.py?ref=demo/0.x"] = (
            'DEFAULT_REPOS = ["r",\n    "x"]\nOTHER = 1\n')
        return d

    def run_audit(self, d, exc="[]", required=False, path_exists=True):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "e.json"
            if path_exists:
                p.write_text(exc)
            return audit.run(FakeGh(d), O, p, False, NOW, exceptions_required=required)

    def test_exit_zero_when_standard(self):
        out, code = self.run_audit(self.data())
        self.assertEqual(code, 0)
        self.assertIn("| r |", out)

    def test_exit_one_when_below(self):
        out, code = self.run_audit(self.data(approvals=0))
        self.assertEqual(code, 1)
        self.assertIn("below: approvals < 1", out)

    def test_exit_one_when_unknown(self):
        d = self.data()
        d[f"repos/{O}/r/rulesets/7"] = audit.GhError(403, "x")
        self.assertEqual(self.run_audit(d)[1], 1)

    def test_exit_one_on_unused_exception(self):
        e = [{"repo": "ghost", "reason": "x", "reasons": ["y"], "ticket": "MCI-1"}]
        out, code = self.run_audit(self.data(), json.dumps(e))
        self.assertEqual(code, 1)
        self.assertIn("Unused exceptions", out)

    def test_exception_clears_exit(self):
        e = [{"repo": "r", "reason": "x", "reasons": ["approvals < 1"], "ticket": "MCI-1"}]
        self.assertEqual(self.run_audit(self.data(approvals=0), json.dumps(e))[1], 0)

    def test_explicit_missing_exceptions_file_cannot_run(self):
        with self.assertRaises(ValueError):
            self.run_audit(self.data(), required=True, path_exists=False)
        self.assertEqual(self.run_audit(self.data(), required=False, path_exists=False)[1], 0)

    def test_main_maps_any_failure_to_exit_two(self):
        class Boom:
            def __init__(self, cache=True):
                pass

            def get(self, *a, **k):
                raise KeyError("boom")
        orig = audit.Gh
        audit.Gh = Boom
        try:
            self.assertEqual(audit.main(["--exceptions", "/nonexistent.json"]), 2)
            self.assertEqual(audit.main([]), 2)
        finally:
            audit.Gh = orig


if __name__ == "__main__":
    unittest.main()
