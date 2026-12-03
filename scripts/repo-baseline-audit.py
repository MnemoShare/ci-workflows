#!/usr/bin/env python3
"""Audit every active MnemoShare repo against the standard baseline tier (see README, "Repo baseline tiers").

Read-only: only GET requests through the gh CLI. Usage:
  scripts/repo-baseline-audit.py [--json] [--exceptions FILE] [--org ORG] [--out FILE]
Exit 0 when every active repo is standard, dormant, archived or excepted and every exception matched a repo;
1 when a repo is below or an exception is unused; 2 when the audit could not run.
"""
import argparse
import ast
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

ORG = "MnemoShare"
CHANGE_REPORT_REPO = "mnemoshare"
CHANGE_REPORT_REF = "demo/0.x"
CHANGE_REPORT_PATH = ".github/scripts/change-report.py"
DORMANT_DAYS = 180
CACHE_TTL = "1h"
DEFAULT_EXCEPTIONS = Path(__file__).resolve().parent.parent / "repo-baseline-exceptions.yml"
REVIEW_CALLER_FILE = ".github/workflows/claude-code-review.yml"
REVIEW_CALL_RE = re.compile(r"MnemoShare/ci-workflows/\.github/workflows/claude-review\.yml")
MIN_APPROVALS = 1
MIN_REQUIRED_CHECKS = 1


class GhError(Exception):
    def __init__(self, status, message=""):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class Gh:
    """Thin gh wrapper; tests substitute an object with the same get()."""

    def get(self, path, raw=False, paginate=False):
        cmd = ["gh", "api", "--cache", CACHE_TTL]
        if raw:
            cmd += ["-H", "Accept: application/vnd.github.raw"]
        if paginate:
            cmd += ["--paginate", "--slurp"]
        cmd.append(path)
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode != 0:
            m = re.search(r"HTTP (\d{3})", p.stderr)
            raise GhError(int(m.group(1)) if m else 0, p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "")
        if raw:
            return p.stdout
        data = json.loads(p.stdout)
        if paginate:
            data = [x for page in data for x in (page if isinstance(page, list) else [page])]
        return data


def optional(api, path, **kw):
    """Returns (data, note); a 404/409 is an absent resource, any other failure is a note."""
    try:
        return api.get(path, **kw), None
    except GhError as e:
        if e.status in (404, 409):
            return None, None
        return None, f"{path.split('?')[0]}: {e}"


def parse_time(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def protection(api, repo, branch):
    """Merges classic protection and the effective ruleset rules into one shape."""
    r = repo["name"]
    notes = []
    p = {"approvals": 0, "dismiss_stale": False, "code_owners": False, "checks": 0, "enforce_admins": False,
         "force_push_blocked": False, "deletion_blocked": False, "bypass_actors": None, "sources": []}

    classic, note = optional(api, f"repos/{ORG}/{r}/branches/{branch}/protection")
    if note:
        notes.append(note)
    if classic:
        p["sources"].append("classic")
        rev = classic.get("required_pull_request_reviews") or {}
        p["approvals"] = max(p["approvals"], rev.get("required_approving_review_count", 0))
        p["dismiss_stale"] |= bool(rev.get("dismiss_stale_reviews"))
        p["code_owners"] |= bool(rev.get("require_code_owner_reviews"))
        sc = classic.get("required_status_checks") or {}
        p["checks"] = max(p["checks"], len(sc.get("checks") or sc.get("contexts") or []))
        p["enforce_admins"] |= bool((classic.get("enforce_admins") or {}).get("enabled"))
        p["force_push_blocked"] |= not (classic.get("allow_force_pushes") or {}).get("enabled", False)
        p["deletion_blocked"] |= not (classic.get("allow_deletions") or {}).get("enabled", False)

    rules, note = optional(api, f"repos/{ORG}/{r}/rules/branches/{branch}")
    if note:
        notes.append(note)
    rules = rules or []
    if rules:
        p["sources"].append("ruleset")
    ids = sorted({x["ruleset_id"] for x in rules if x.get("ruleset_id") is not None})
    for x in rules:
        t, params = x.get("type"), x.get("parameters") or {}
        if t == "pull_request":
            p["approvals"] = max(p["approvals"], params.get("required_approving_review_count", 0))
            p["dismiss_stale"] |= bool(params.get("dismiss_stale_reviews_on_push"))
            p["code_owners"] |= bool(params.get("require_code_owner_review"))
        elif t == "required_status_checks":
            p["checks"] = max(p["checks"], len(params.get("required_status_checks") or []))
        elif t == "non_fast_forward":
            p["force_push_blocked"] = True
        elif t == "deletion":
            p["deletion_blocked"] = True
    if ids:
        bypass = 0
        for i in ids:
            rs, note = optional(api, f"repos/{ORG}/{r}/rulesets/{i}")
            if note:
                notes.append(note)
            bypass += len((rs or {}).get("bypass_actors") or [])
        p["bypass_actors"] = bypass
        if bypass == 0:
            p["enforce_admins"] = True
    return p, notes


def workflows(api, repo, branch):
    """Returns ({path: text}, notes) for the default branch."""
    r = repo["name"]
    listing, note = optional(api, f"repos/{ORG}/{r}/contents/.github/workflows?ref={branch}")
    notes = [note] if note else []
    files = {}
    for f in listing if isinstance(listing, list) else []:
        if f.get("type") == "file" and f["name"].endswith((".yml", ".yaml")):
            text, note = optional(api, f"repos/{ORG}/{r}/contents/{f['path']}?ref={branch}", raw=True)
            if note:
                notes.append(note)
            files[f["path"]] = text or ""
    return files, notes


def inspect(api, repo, change_repos, now):
    r = repo["name"]
    branch = repo.get("default_branch") or "main"
    pushed = parse_time(repo.get("pushed_at"))
    res = {"repo": r, "visibility": repo.get("visibility") or ("private" if repo.get("private") else "public"),
           "default_branch": branch, "pushed_at": repo.get("pushed_at"), "archived": bool(repo.get("archived")),
           "reasons": [], "notes": []}
    if res["archived"]:
        res["verdict"] = "archived"
        return res
    if pushed is None or now - pushed > dt.timedelta(days=DORMANT_DAYS):
        res["verdict"] = "dormant"
        return res

    prot, notes = protection(api, repo, branch)
    files, wnotes = workflows(api, repo, branch)
    res["notes"] = notes + wnotes
    res["protection"] = prot
    texts = list(files.values())
    res["review_caller"] = REVIEW_CALLER_FILE in files or any(REVIEW_CALL_RE.search(t) for t in texts)
    res["gitleaks"] = any("gitleaks" in t.lower() for t in texts)
    res["trivy"] = any("trivy" in t.lower() for t in texts)
    res["in_change_report"] = r in change_repos
    res["change_report_app"] = "unknown"

    why = res["reasons"]
    if not prot["sources"]:
        why.append("no branch protection")
    else:
        if prot["approvals"] < MIN_APPROVALS:
            why.append(f"approvals {prot['approvals']} < {MIN_APPROVALS}")
        if not prot["dismiss_stale"]:
            why.append("stale reviews not dismissed")
        if prot["checks"] < MIN_REQUIRED_CHECKS:
            why.append("no required status checks")
        if not prot["enforce_admins"]:
            why.append("admins not enforced")
        if not prot["force_push_blocked"]:
            why.append("force push allowed")
        if not prot["deletion_blocked"]:
            why.append("deletion allowed")
    if not res["review_caller"]:
        why.append("no claude-review caller")
    if not res["gitleaks"]:
        why.append("no gitleaks")
    if not res["trivy"]:
        why.append("no trivy")
    if not res["in_change_report"]:
        why.append("not in change report")
    res["verdict"] = "below" if why else "standard"
    return res


def parse_exceptions(text):
    """Parses the list-of-mappings subset of YAML used by repo-baseline-exceptions.yml."""
    out, cur = [], None
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip() or line.strip() == "[]":
            continue
        m = re.match(r"^(\s*)(-\s+)?([A-Za-z_]+):\s*(.*)$", line)
        if not m:
            raise ValueError(f"unparseable exceptions line: {raw!r}")
        if m.group(2):
            cur = {}
            out.append(cur)
        if cur is None:
            raise ValueError(f"exceptions entry must start with '- ': {raw!r}")
        v = m.group(4).strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        cur[m.group(3)] = v
    for e in out:
        for k in ("repo", "reason", "ticket"):
            if not e.get(k):
                raise ValueError(f"exception {e.get('repo', '?')!r} is missing {k!r}")
    return out


def apply_exceptions(results, exceptions):
    """Marks below repos excepted; returns the exceptions that matched no listed repo."""
    by_name = {x["repo"]: x for x in results}
    unused = []
    for e in exceptions:
        r = by_name.get(e["repo"])
        if r is None:
            unused.append(e)
        elif r["verdict"] == "below":
            r["verdict"] = "exception"
            r["exception"] = {"reason": e["reason"], "ticket": e["ticket"]}
    return unused


def change_report_repos(api):
    src = api.get(f"repos/{ORG}/{CHANGE_REPORT_REPO}/contents/{CHANGE_REPORT_PATH}?ref={CHANGE_REPORT_REF}", raw=True)
    m = re.search(r"^DEFAULT_REPOS\s*=\s*(\[.*?\])", src, re.M | re.S)
    if not m:
        raise ValueError("DEFAULT_REPOS not found in change-report.py")
    return set(ast.literal_eval(m.group(1)))


def audit(api, repos, change_repos, exceptions, now):
    results = [inspect(api, r, change_repos, now) for r in sorted(repos, key=lambda x: x["name"])]
    unused = apply_exceptions(results, exceptions)
    return results, unused


def verdict_text(r):
    if r["verdict"] == "below":
        return "below: " + "; ".join(r["reasons"])
    if r["verdict"] == "exception":
        return f"exception ({r['exception']['ticket']}): " + "; ".join(r["reasons"])
    return r["verdict"]


def yn(v):
    return "yes" if v else "no"


def markdown(results, unused):
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    lines = ["# Repo baseline audit", "", "Counts: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), "",
             "| repo | vis | branch | last push | appr | stale | owners | checks | admins | no-force | no-delete "
             "| review | gitleaks | trivy | change report | verdict |",
             "|" + "---|" * 16]
    for r in results:
        pushed = (r["pushed_at"] or "never")[:10]
        head = f"| {r['repo']} | {r['visibility']} | {r['default_branch']} | {pushed} |"
        if "protection" not in r:
            lines.append(head + " |" * 11 + f" {verdict_text(r)} |")
            continue
        p = r["protection"]
        lines.append(head + f" {p['approvals']} | {yn(p['dismiss_stale'])} | {yn(p['code_owners'])} | {p['checks']} "
                     f"| {yn(p['enforce_admins'])} | {yn(p['force_push_blocked'])} | {yn(p['deletion_blocked'])} "
                     f"| {yn(r['review_caller'])} | {yn(r['gitleaks'])} | {yn(r['trivy'])} "
                     f"| {yn(r['in_change_report'])} | {verdict_text(r)} |")
    lines += ["", "Change-report app installation: unknown for every repo. The installation's repository list needs the "
              "app's own token; no read-only org-admin endpoint lists it.",
              "Admins column: classic enforce_admins, or a ruleset with no bypass actors."]
    notes = [f"- {r['repo']}: {n}" for r in results for n in r["notes"]]
    if notes:
        lines += ["", "Read problems (the affected checks may be understated):"] + notes
    if unused:
        lines += ["", "Unused exceptions (no such repo):"] + [f"- {e['repo']} ({e['ticket']})" for e in unused]
    return "\n".join(lines) + "\n"


def run(api, org, exceptions_path, as_json, now):
    repos = api.get(f"orgs/{org}/repos?per_page=100&type=all", paginate=True)
    exc_text = exceptions_path.read_text() if exceptions_path.exists() else ""
    exceptions = parse_exceptions(exc_text)
    change = change_report_repos(api)
    results, unused = audit(api, repos, change, exceptions, now)
    if as_json:
        out = json.dumps({"repos": results, "unused_exceptions": unused, "change_report_repos": sorted(change)},
                         indent=2) + "\n"
    else:
        out = markdown(results, unused)
    failed = bool(unused) or any(r["verdict"] == "below" for r in results)
    return out, (1 if failed else 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--org", default=ORG)
    ap.add_argument("--exceptions", type=Path, default=DEFAULT_EXCEPTIONS)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    try:
        out, code = run(Gh(), args.org, args.exceptions, args.json, dt.datetime.now(dt.timezone.utc))
    except (GhError, ValueError) as e:
        print(f"audit could not run: {e}", file=sys.stderr)
        return 2
    if args.out:
        args.out.write_text(out)
    else:
        sys.stdout.write(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
