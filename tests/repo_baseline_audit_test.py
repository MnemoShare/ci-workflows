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
CALLER = "on: pull_request\njobs:\n  review:\n    uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1\n"
SCAN = ("on: push\njobs:\n  scan:\n    steps:\n      - uses: gitleaks/gitleaks-action@v2\n"
        "      - run: |\n          trivy fs .\n")
ACTION_STEP = "      - uses: anthropics/claude-code-action@abc # v1\n"
ACTION = "on: pull_request\njobs:\n  r:\n    steps:\n" + ACTION_STEP
REUSABLE = "on:\n  workflow_call:\njobs:\n  r:\n    steps:\n" + ACTION_STEP
LOCAL_CALL = "on:\n  pull_request:\n    branches: [main]\njobs:\n  review:\n    uses: ./.github/workflows/claude-code-review.yml\n"
REVIEW_PATH = ".github/workflows/claude-code-review.yml"
CI_PATH = ".github/workflows/ci.yml"


class Pages(list):
    """A paginated response: flattened like gh --paginate --slurp, or the first page only without paginate."""


class FakeGh:
    def __init__(self, data):
        self.data = data

    def get(self, path, raw=False, paginate=False):
        if path not in self.data:
            raise audit.GhError(404, "Not Found")
        v = self.data[path]
        if isinstance(v, Exception):
            raise v
        if isinstance(v, Pages):
            return [x for page in v for x in (page if isinstance(page, list) else [page])] if paginate else v[0]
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

    def test_classic_zero_approvals_is_below(self):
        res = inspect(world(classic_p=classic(approvals=0)))
        self.assertEqual((res["verdict"], res["reasons"]), ("below", ["approvals < 1"]))

    def test_classic_missing_stale_and_force_push_keys_are_not_met(self):
        c = classic()
        del c["required_pull_request_reviews"]["dismiss_stale_reviews"]
        del c["allow_force_pushes"]
        res = inspect(world(classic_p=c))
        self.assertEqual(res["reasons"], ["stale reviews not dismissed", "force push allowed"])

    def test_actions_workflows_read_failure_is_unknown(self):
        d = world(rs=rules())
        d[f"repos/{O}/r/actions/workflows?per_page=100"] = audit.GhError(403, "x")
        res = inspect(d)
        self.assertEqual((res["verdict"], res["reasons"]), ("unknown", []))
        self.assertTrue(any(u.startswith("unreadable:") for u in res["unknowns"]))

    def test_actions_workflows_pages_are_all_read(self):
        d = world(rs=rules())
        base = f"repos/{O}/r"
        d[f"{base}/actions/workflows?per_page=100"] = Pages([
            [{"workflows": [{"path": CI_PATH, "state": "active"}]}],
            [{"workflows": [{"path": REVIEW_PATH, "state": "active"}]}]])
        self.assertEqual(inspect(d)["verdict"], "standard")

    def test_rules_pages_are_all_read(self):
        r = rules()
        d = world(rs=None)
        d[f"repos/{O}/r/rules/branches/main"] = Pages([r[:1], r[1:]])
        d[f"repos/{O}/r/rulesets/7"] = {"bypass_actors": []}
        self.assertEqual(inspect(d)["verdict"], "standard")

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

    def caller_reasons(self, files, states=None):
        return inspect(world(rs=rules(), files=files, states=states))["reasons"]

    NO_CALLER = ["no claude-review caller"]

    def test_only_missing_review_caller(self):
        res = inspect(world(rs=rules(), files={CI_PATH: SCAN}))
        self.assertEqual((res["verdict"], res["reasons"]), ("below", self.NO_CALLER))

    def test_commented_out_caller_is_not_a_caller(self):
        commented = ("on: pull_request\njobs:\n  review:\n"
                     "    # uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1\n")
        self.assertEqual(self.caller_reasons({REVIEW_PATH: commented, CI_PATH: SCAN}), self.NO_CALLER)

    def test_placeholder_caller_file_is_not_a_caller(self):
        self.assertEqual(self.caller_reasons({REVIEW_PATH: "on: pull_request\njobs: {}\n", CI_PATH: SCAN}),
                         self.NO_CALLER)

    def test_disabled_workflow_is_ignored(self):
        self.assertEqual(self.caller_reasons({REVIEW_PATH: CALLER, CI_PATH: SCAN}, {REVIEW_PATH: "disabled_manually"}),
                         self.NO_CALLER)

    def test_hosted_call_in_pr_workflow_counts(self):
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, REVIEW_PATH: CALLER}), [])

    def test_hosted_call_from_push_only_workflow_does_not_count(self):
        push_only = CALLER.replace("on: pull_request", "on: push")
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, REVIEW_PATH: push_only}), self.NO_CALLER)

    def test_action_in_pr_workflow_counts(self):
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, REVIEW_PATH: ACTION}), [])

    def test_mnemoshare_shape_counts(self):
        ci = SCAN.replace("on: push", "on:\n  pull_request:\n    branches: [main]") + \
            "  review:\n    uses: ./.github/workflows/claude-code-review.yml\n"
        self.assertEqual(self.caller_reasons({CI_PATH: ci, REVIEW_PATH: REUSABLE}), [])

    def test_responder_with_issue_comment_trigger_is_not_a_caller(self):
        claude = ("on:\n  issue_comment:\n    types: [created]\n  pull_request_review_comment:\n"
                  "    types: [created]\njobs:\n  r:\n    steps:\n" + ACTION_STEP)
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, ".github/workflows/claude.yml": claude}), self.NO_CALLER)

    def test_workflow_dispatch_only_local_caller_is_not_a_caller(self):
        dispatch = LOCAL_CALL.replace("pull_request:\n    branches: [main]", "workflow_dispatch:")
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, ".github/workflows/x.yml": dispatch, REVIEW_PATH: REUSABLE}),
                         self.NO_CALLER)

    def test_local_callee_without_workflow_call_does_not_count(self):
        callee = REUSABLE.replace("workflow_call", "workflow_dispatch")
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, ".github/workflows/x.yml": LOCAL_CALL,
                                              REVIEW_PATH: callee}), self.NO_CALLER)

    def test_local_callee_with_commented_action_does_not_count(self):
        callee = REUSABLE.replace("      - uses:", "      # - uses:")
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, ".github/workflows/x.yml": LOCAL_CALL,
                                              REVIEW_PATH: callee}), self.NO_CALLER)

    def test_local_uses_of_missing_file_does_not_count(self):
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, ".github/workflows/x.yml": LOCAL_CALL}), self.NO_CALLER)

    def test_local_uses_of_disabled_file_does_not_count(self):
        files = {CI_PATH: SCAN, ".github/workflows/x.yml": LOCAL_CALL, REVIEW_PATH: REUSABLE}
        self.assertEqual(self.caller_reasons(files, {REVIEW_PATH: "disabled_manually"}), self.NO_CALLER)

    def test_action_or_call_named_in_run_or_block_scalar_does_not_count(self):
        text = ("on: pull_request\njobs:\n  r:\n    steps:\n"
                "      - run: echo anthropics/claude-code-action\n"
                "      - run: |\n          echo uses: anthropics/claude-code-action@v1\n"
                "          echo uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1\n"
                "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                "            uses: anthropics/claude-code-action@v1\n")
        self.assertEqual(self.caller_reasons({CI_PATH: SCAN, REVIEW_PATH: text}), self.NO_CALLER)

    def test_trigger_forms(self):
        forms = {"on: pull_request\n": True, "on: [push, pull_request]\n": True, "on: push\n": False,
                 "on:\n  - pull_request_target\n": True, "on:\n  push:\n  pull_request:\n    types: [opened]\n": True,
                 "on: {pull_request: {branches: [main]}}\n": True, '"on":\n  pull_request:\n': True,
                 "true:\n  pull_request:\n": True, "on:\n  push:\n    branches: [pull_request]\n": False,
                 "on:\n  push: # pull_request\n": False, "name: x\n": False,
                 "on:\n  workflow_dispatch:\n    inputs:\n      pull_request:\n        type: boolean\n": False,
                 "on:\n  - push\n  - workflow_dispatch:\n      - pull_request\n": False,
                 "on: {workflow_dispatch: {inputs: {pull_request: {type: boolean}}}}\n": False,
                 "on: {push: {branches: [pull_request]}, pull_request: {}}\n": True,
                 'on: ["push", "pull_request"]\n': True}
        for text, want in forms.items():
            self.assertEqual(bool(audit.triggers(text) & audit.PR_TRIGGERS), want, text)

    def scan_reasons(self, text):
        return inspect(world(rs=rules(), files={REVIEW_PATH: CALLER, CI_PATH: text}))["reasons"]

    def test_scanner_named_only_in_comment_name_or_env_does_not_count(self):
        text = ("# gitleaks\njobs:\n  a:\n    name: trivy scan\n    env:\n      TOOL: gitleaks\n"
                "    steps:\n      - run: echo hi # trivy\n      - name: gitleaks\n        run: |\n          # trivy\n"
                "          make\n")
        self.assertEqual(self.scan_reasons(text), ["no gitleaks", "no trivy"])

    def test_scanner_in_echo_text_does_not_count(self):
        text = ("jobs:\n  a:\n    steps:\n      - run: echo 'TODO gitleaks and trivy'\n"
                "      - run: |\n          echo \"see gitleaks\"\n          cat trivy.yaml\n")
        self.assertEqual(self.scan_reasons(text), ["no gitleaks", "no trivy"])

    def test_unbalanced_apostrophe_does_not_leak_a_comment(self):
        text = ("jobs:\n  a:\n    steps:\n      - run: echo don't # trivy\n"
                "      - run: |\n          echo don't\n          make # gitleaks\n")
        self.assertEqual(self.scan_reasons(text), ["no gitleaks", "no trivy"])

    def test_scanner_command_forms_count(self):
        for cmd in ("trivy fs .", "sudo trivy image x", "FOO=1 gitleaks detect", "make && ./bin/gitleaks detect",
                    "docker run --rm -v $PWD:/src aquasec/trivy fs /src",
                    "docker run ghcr.io/gitleaks/gitleaks:latest detect", "npx gitleaks", ".github/scripts/gitleaks-pr.sh",
                    "bash scripts/trivy-scan.sh"):
            text = f"jobs:\n  a:\n    steps:\n      - run: {cmd}\n"
            found = set(audit.workflow_facts(text)["scanners"])
            self.assertTrue(found, cmd)

    def test_setup_actions_and_version_calls_do_not_count(self):
        self.assertFalse(audit.workflow_facts("steps:\n  - uses: aquasecurity/setup-trivy@v1\n")["scanners"])
        for cmd in ("trivy --version", "gitleaks version", "make && trivy version", "docker run aquasec/trivy --version",
                    "npx gitleaks version", "echo gitleaks", "echo trivy"):
            text = f"steps:\n  - run: {cmd}\n"
            self.assertFalse(audit.workflow_facts(text)["scanners"], cmd)
        self.assertEqual(audit.workflow_facts("steps:\n  - run: trivy version && trivy fs .\n")["scanners"], {"trivy"})

    def test_non_run_block_scalars_are_never_run_lines(self):
        text = ("steps:\n  - uses: actions/github-script@v7\n    with:\n      script: |\n"
                "        run: trivy fs .\n        gitleaks detect\n        uses: gitleaks/gitleaks-action@v2\n"
                "  - name: x\n    env:\n      CMD: >-\n        trivy fs .\n")
        facts = audit.workflow_facts(text)
        self.assertEqual(facts["scanners"], set())
        self.assertEqual(list(audit.command_lines(text)), [("uses", "actions/github-script@v7")])

    def test_scanner_uses_forms_count(self):
        for u in ("gitleaks/gitleaks-action@v2", "aquasecurity/trivy-action@0.1", "docker://aquasec/trivy"):
            self.assertTrue(audit.workflow_facts(f"steps:\n  - uses: {u}\n")["scanners"], u)
        self.assertFalse(audit.workflow_facts("steps:\n  - uses: actions/cache@v4\n")["scanners"])

    def test_scanner_in_inline_run_counts(self):
        text = "steps:\n  - run: docker run aquasec/trivy image x\n  - uses: gitleaks/gitleaks-action@v2\n"
        self.assertEqual(self.scan_reasons(text), [])

    def test_block_scalar_ends_at_dedent(self):
        text = "steps:\n  - run: |\n      make\n  - name: trivy\n    with:\n      x: trivy\n"
        self.assertIn("no trivy", self.scan_reasons(text))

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

    def test_extra_reasons_are_stale_and_fail_the_run(self):
        res, unused = self.results([self.entry(reasons=("approvals < 1", "no trivy"))])
        self.assertEqual(res[0]["verdict"], "exception")
        self.assertEqual(res[0]["exception"]["stale_reasons"], ["no trivy"])
        self.assertIn("Stale exception reasons", audit.markdown(res, unused))
        self.assertEqual(self.results([self.entry()])[0][0]["exception"]["stale_reasons"], [])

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

    def test_stale_exception_reasons_fail_the_exit(self):
        e = [{"repo": "r", "reason": "x", "reasons": ["approvals < 1", "no trivy"], "ticket": "MCI-1"}]
        out, code = self.run_audit(self.data(approvals=0), json.dumps(e))
        self.assertEqual(code, 1)
        self.assertIn("no trivy", out)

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
