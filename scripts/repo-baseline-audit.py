#!/usr/bin/env python3
"""Audit every active MnemoShare repo against the standard baseline tier (see README, "Repo baseline tiers").

Read-only: only GET requests through the gh CLI. Usage:
  scripts/repo-baseline-audit.py [--json] [--exceptions FILE] [--org ORG] [--out FILE] [--no-cache]
Exit 0: every active repo is standard or excepted and every exception was used.
Exit 1: a repo is below or unknown, or an exception is unused.
Exit 2: the audit could not run (read failure, bad exceptions file, unparseable change-report list).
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
DEFAULT_EXCEPTIONS = Path(__file__).resolve().parent.parent / "repo-baseline-exceptions.json"
REVIEW_CALL_RE = re.compile(r"MnemoShare/ci-workflows/\.github/workflows/claude-review\.yml(@|\s|$)")
SCANNERS = ("gitleaks", "trivy")
REVIEW_ACTION_RE = re.compile(r"^anthropics/claude-code-action(@|$)")
LOCAL_WORKFLOW_RE = re.compile(r"^\./(\.github/workflows/[^\s@]+\.ya?ml)$")
MIN_APPROVALS = 1
MIN_REQUIRED_CHECKS = 1
REQUIREMENTS = ("approvals", "stale", "checks", "force_push", "deletion")
REQ_SHORTFALL = {"approvals": f"approvals < {MIN_APPROVALS}", "stale": "stale reviews not dismissed",
                 "checks": "no required status checks", "force_push": "force push allowed",
                 "deletion": "deletion allowed"}
UNKNOWN_ADMINS = "admins unknown (ruleset unreadable)"
EXCEPTION_KEYS = {"repo", "reason", "reasons", "ticket"}


class GhError(Exception):
    def __init__(self, status, message=""):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class Gh:
    """Thin gh wrapper; tests substitute an object with the same get()."""

    def __init__(self, cache=True):
        self.cache = cache

    def get(self, path, raw=False, paginate=False):
        cmd = ["gh", "api"] + (["--cache", CACHE_TTL] if self.cache else [])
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


def strict(api, path, **kw):
    """Returns (data, note); every failure, 404 included, is a note."""
    try:
        return api.get(path, **kw), None
    except GhError as e:
        return None, f"{path.split('?')[0]}: {e}"


def parse_time(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def protection(api, repo, branch):
    """Per requirement, the sources that meet it and whether each holds for admins.

    A source's enforced flag is True (classic with enforce_admins, ruleset with zero bypass actors), False, or
    None (ruleset bypass list unreadable).
    """
    r = repo["name"]
    notes = []
    sources = []
    met = {k: [] for k in REQUIREMENTS}  # (enforced) per source that meets the requirement
    vals = {"approvals": 0, "checks": 0, "code_owners": False}

    classic, note = optional(api, f"repos/{ORG}/{r}/branches/{branch}/protection")
    if note:
        notes.append(note)
    if classic:
        sources.append("classic")
        enforced = (classic.get("enforce_admins") or {}).get("enabled") is True
        rev = classic.get("required_pull_request_reviews") or {}
        n = rev.get("required_approving_review_count", 0)
        vals["approvals"] = max(vals["approvals"], n)
        vals["code_owners"] |= bool(rev.get("require_code_owner_reviews"))
        sc = classic.get("required_status_checks") or {}
        c = len(sc.get("checks") or sc.get("contexts") or [])
        vals["checks"] = max(vals["checks"], c)
        if n >= MIN_APPROVALS:
            met["approvals"].append(enforced)
        if rev.get("dismiss_stale_reviews") is True:
            met["stale"].append(enforced)
        if c >= MIN_REQUIRED_CHECKS:
            met["checks"].append(enforced)
        if (classic.get("allow_force_pushes") or {}).get("enabled") is False:
            met["force_push"].append(enforced)
        if (classic.get("allow_deletions") or {}).get("enabled") is False:
            met["deletion"].append(enforced)

    rules, note = optional(api, f"repos/{ORG}/{r}/rules/branches/{branch}", paginate=True)
    if note:
        notes.append(note)
    rules = rules or []
    if rules:
        sources.append("ruleset")
    bypass = {}
    for i in sorted({x["ruleset_id"] for x in rules if x.get("ruleset_id") is not None}):
        rs, note = strict(api, f"repos/{ORG}/{r}/rulesets/{i}")
        if note:
            notes.append(note)
        # GitHub omits bypass_actors for a token that cannot administer the repo.
        actors = rs.get("bypass_actors") if isinstance(rs, dict) else None
        bypass[i] = len(actors) if isinstance(actors, list) else None
        if rs is not None and bypass[i] is None:
            notes.append(f"repos/{ORG}/{r}/rulesets/{i}: no bypass_actors in response")
    for x in rules:
        t, params = x.get("type"), x.get("parameters") or {}
        n = bypass.get(x.get("ruleset_id"))
        enforced = None if n is None else n == 0
        if t == "pull_request":
            a = params.get("required_approving_review_count", 0)
            vals["approvals"] = max(vals["approvals"], a)
            vals["code_owners"] |= bool(params.get("require_code_owner_review"))
            if a >= MIN_APPROVALS:
                met["approvals"].append(enforced)
            if params.get("dismiss_stale_reviews_on_push") is True:
                met["stale"].append(enforced)
        elif t == "required_status_checks":
            c = len(params.get("required_status_checks") or [])
            vals["checks"] = max(vals["checks"], c)
            if c >= MIN_REQUIRED_CHECKS:
                met["checks"].append(enforced)
        elif t == "non_fast_forward":
            met["force_push"].append(enforced)
        elif t == "deletion":
            met["deletion"].append(enforced)
    known = [v for v in bypass.values() if v is not None]
    p = {"approvals": vals["approvals"], "checks": vals["checks"], "code_owners": vals["code_owners"],
         "dismiss_stale": bool(met["stale"]), "force_push_blocked": bool(met["force_push"]),
         "deletion_blocked": bool(met["deletion"]), "sources": sources,
         "bypass_actors": None if len(known) < len(bypass) else sum(known) if bypass else None, "met": met}
    return p, notes


def strip_comment(line, quote_aware=True):
    quote = None
    for i, ch in enumerate(line):
        if quote_aware and ch in "\"'":
            if quote is None:
                quote = ch
            elif quote == ch:
                quote = None
        elif ch == "#" and quote is None and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


BLOCK_KEY_RE = re.compile(r"^(\s*(?:-\s+)?)([\w.-]+):\s*[|>][+-]?\d*$")
USES_RUN_RE = re.compile(r"^(\s*(?:-\s+)?)(uses|run):\s*(.*?)\s*$")
ON_KEY_RE = re.compile(r"^(?:on|\"on\"|'on'|true|\"true\"|'true')\s*:\s*(.*)$")
PR_TRIGGERS = {"pull_request", "pull_request_target"}
WRAPPERS = {"sudo", "time", "exec", "env", "command", "nohup", "bash", "sh", "python", "python3"}
SHELL_KEYWORDS = {"if", "then", "do", "else", "!", "{", "("}
RUNNERS = {"npx", "pnpx", "bunx", "uvx", "pipx"}
CONTAINER_CLIS = {"docker", "podman"}
VERSION_ARGS = {"--version", "version"}


def command_lines(text):
    """Yields ('uses'|'run', text) for each uses: value and each run: command (inline, or per line of a block).

    Other block scalars (with: script: |) are skipped so their content never reads as a step key.
    """
    block_col, block_key = None, None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if block_col is not None:
            if indent > block_col:
                if block_key == "run":
                    yield "run", strip_comment(raw, quote_aware=False)
                continue
            block_col = None
        line = strip_comment(raw)
        m = BLOCK_KEY_RE.match(line)
        if m:
            block_col, block_key = len(m.group(1)), m.group(2)
            continue
        m = USES_RUN_RE.match(line)
        if m and m.group(3):
            yield m.group(2), m.group(3)


def inline_items(val):
    """Top-level entries of an inline list or map: item text, or key of a key: value pair."""
    inner, depth, cur, parts, quote = val.strip()[1:], 0, "", [], None
    for ch in inner:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += ch
    parts.append(cur)
    return {p.split(":")[0].strip("\"' \t") for p in parts if p.strip()}


def triggers(text):
    """Event names in the top-level on: of a workflow (string, list, map; inline or block).

    Only entries at the first nesting level count, so an input or filter named like an event is not a trigger.
    """
    lines = [(len(r) - len(r.lstrip(" ")), strip_comment(r).strip()) for r in text.splitlines() if r.strip()]
    for i, (indent, line) in enumerate(lines):
        m = ON_KEY_RE.match(line) if indent == 0 else None
        if not m:
            continue
        val = m.group(1).strip()
        if val:
            return inline_items(val) if val[0] in "[{" else {val.strip("\"'")}
        out, child = set(), None
        for ind, ln in lines[i + 1:]:
            if ind == 0:
                break
            child = ind if child is None else child
            if ind != child:
                continue
            if ln.startswith("-"):
                out.add(ln[1:].strip().split(":")[0].strip("\"' "))
            else:
                out.add(ln.split(":")[0].strip("\"' "))
        return out
    return set()


def uses_scanners(val):
    tokens = re.split(r"[/@:\s]+", val.strip("\"'").lower())
    return {s for s in SCANNERS
            if any(t == s or t.startswith(s + "-") or (t.endswith("-" + s) and not t.startswith("setup-"))
                   for t in tokens)}


def name_is(token, tool):
    return re.match(rf"^{tool}([-_.].*)?$", token.rsplit("/", 1)[-1].lower()) is not None


def run_scanners(line):
    """Scanners whose command word starts a shell segment of the line (also via docker run image, npx, bash script)."""
    found = set()
    for seg in re.split(r"&&|\|\||[;|]", line):
        toks, i = seg.split(), 0
        while i < len(toks):
            t = toks[i]
            if t in WRAPPERS or t in SHELL_KEYWORDS or re.match(r"^\w+=", t):
                i += 1
                while t in WRAPPERS and i < len(toks) and toks[i].startswith("-"):
                    i += 1
                continue
            break
        if i >= len(toks):
            continue
        cmd, rest = toks[i], toks[i + 1:]
        if cmd.rsplit("/", 1)[-1] in CONTAINER_CLIS:
            cands = [(j, t.split("@")[0].split(":")[0]) for j, t in enumerate(rest)
                     if "/" in t and not t.startswith("-")]
        elif cmd in RUNNERS:
            cands = [(j, t) for j, t in enumerate(rest) if not t.startswith("-") and t not in ("run", "dlx")][:1]
        else:
            cands = [(-1, cmd)]
        for j, c in cands:
            tail = rest[j + 1:j + 2]
            if tail and tail[0] in VERSION_ARGS:
                continue
            found |= {s for s in SCANNERS if name_is(c, s)}
    return found


def workflow_facts(text):
    cmds = list(command_lines(text))
    scanners = set()
    for k, v in cmds:
        scanners |= uses_scanners(v) if k == "uses" else run_scanners(v)
    uses = [v.strip("\"'") for k, v in cmds if k == "uses"]
    return {"scanners": scanners, "triggers": triggers(text),
            "hosted_call": any(REVIEW_CALL_RE.search(v) for v in uses),
            "review_action": any(REVIEW_ACTION_RE.match(v) for v in uses),
            "local_calls": {m.group(1) for v in uses for m in [LOCAL_WORKFLOW_RE.match(v)] if m}}


def has_review_caller(facts):
    """facts: {path: workflow_facts}. The workflow must run on pull_request(_target) and either call the hosted
    review, run the review action itself, or call a local file that declares workflow_call and runs the action.
    """
    for f in facts.values():
        if not f["triggers"] & PR_TRIGGERS:
            continue
        if f["hosted_call"] or f["review_action"]:
            return True
        for path in f["local_calls"]:
            g = facts.get(path)
            if g and g["review_action"] and "workflow_call" in g["triggers"]:
                return True
    return False


def workflows(api, repo, branch):
    """Returns ({path: text} of active workflows on the default branch, notes)."""
    r = repo["name"]
    listing, note = optional(api, f"repos/{ORG}/{r}/contents/.github/workflows?ref={branch}")
    notes = [note] if note else []
    names = [f for f in listing if isinstance(listing, list) and f.get("type") == "file"
             and f["name"].endswith((".yml", ".yaml"))] if listing else []
    if not names:
        return {}, notes
    state, note = strict(api, f"repos/{ORG}/{r}/actions/workflows?per_page=100", paginate=True)
    if note:
        return {}, notes + [note]
    active = {w["path"] for pg in state or [] for w in (pg.get("workflows") or []) if w.get("state") == "active"}
    files = {}
    for f in names:
        if f["path"] not in active:
            continue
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
           "reasons": [], "unknowns": [], "notes": []}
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
    facts = {p: workflow_facts(t) for p, t in files.items()}
    scanners = set().union(*[f["scanners"] for f in facts.values()]) if facts else set()
    res["review_caller"] = has_review_caller(facts)
    res["gitleaks"] = "gitleaks" in scanners
    res["trivy"] = "trivy" in scanners
    res["in_change_report"] = r in change_repos
    res["change_report_app"] = "unknown"

    why, unknown = res["reasons"], res["unknowns"]
    if not prot["sources"]:
        why.append("no branch protection")
    else:
        unenforced = []
        for k in REQUIREMENTS:
            m = prot["met"][k]
            if not m:
                why.append(REQ_SHORTFALL[k])
            elif True not in m:
                if None in m:
                    if UNKNOWN_ADMINS not in unknown:
                        unknown.append(UNKNOWN_ADMINS)
                else:
                    unenforced.append(k)
        if unenforced:
            why.append("admins not enforced for: " + ", ".join(unenforced))
    if not wnotes:  # with unreadable workflows the three checks are unknown, not missing
        if not res["review_caller"]:
            why.append("no claude-review caller")
        if not res["gitleaks"]:
            why.append("no gitleaks")
        if not res["trivy"]:
            why.append("no trivy")
    if not res["in_change_report"]:
        why.append("not in change report")
    for n in res["notes"]:
        unknown.append(f"unreadable: {n}")
    res["verdict"] = "below" if why else "unknown" if unknown else "standard"
    return res


def parse_exceptions(text):
    """Parses a JSON list of {repo, reason, reasons, ticket}; reasons lists the shortfalls the entry accepts."""
    try:
        data = json.loads(text) if text.strip() else []
    except json.JSONDecodeError as e:
        raise ValueError(f"exceptions file is not valid JSON: {e}")
    if not isinstance(data, list):
        raise ValueError("exceptions file must be a JSON list")
    seen = set()
    for e in data:
        if not isinstance(e, dict) or set(e) != EXCEPTION_KEYS:
            raise ValueError(f"each exception needs exactly the keys {sorted(EXCEPTION_KEYS)}: {e!r}")
        for k in ("repo", "reason", "ticket"):
            if not isinstance(e[k], str) or not e[k].strip():
                raise ValueError(f"exception {e.get('repo')!r}: {k!r} must be a non-empty string")
        if (not isinstance(e["reasons"], list) or not e["reasons"]
                or not all(isinstance(x, str) and x for x in e["reasons"])):
            raise ValueError(f"exception {e['repo']!r}: 'reasons' must be a non-empty list of strings")
        if e["repo"] in seen:
            raise ValueError(f"duplicate exception for {e['repo']!r}")
        seen.add(e["repo"])
    return data


def findings(r):
    return r["reasons"] + r["unknowns"]


def apply_exceptions(results, exceptions):
    """Marks below or unknown repos excepted when an entry accepts all their findings.

    Returns the entries that suppressed nothing (no such repo, repo no longer failing, or a finding left over).
    """
    by_name = {x["repo"]: x for x in results}
    unused = []
    for e in exceptions:
        r = by_name.get(e["repo"])
        if r is not None and r["verdict"] in ("below", "unknown") and set(findings(r)) <= set(e["reasons"]):
            r["exception"] = {"reason": e["reason"], "ticket": e["ticket"],
                              "stale_reasons": sorted(set(e["reasons"]) - set(findings(r)))}
            r["verdict"] = "exception"
        else:
            unused.append(e)
    return unused


def change_report_repos(api):
    src = api.get(f"repos/{ORG}/{CHANGE_REPORT_REPO}/contents/{CHANGE_REPORT_PATH}?ref={CHANGE_REPORT_REF}", raw=True)
    found = []
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "DEFAULT_REPOS"
                                                for t in node.targets):
            found.append(node.value)
        elif (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
              and node.target.id == "DEFAULT_REPOS" and node.value is not None):
            found.append(node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "DEFAULT_REPOS":
            raise ValueError("DEFAULT_REPOS is modified after assignment in change-report.py")
    if len(found) != 1:
        raise ValueError(f"expected one module-level DEFAULT_REPOS assignment, found {len(found)}")
    value = ast.literal_eval(found[0])
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError("DEFAULT_REPOS is not a list of strings")
    return set(value)


def audit(api, repos, change_repos, exceptions, now):
    results = [inspect(api, r, change_repos, now) for r in sorted(repos, key=lambda x: x["name"])]
    unused = apply_exceptions(results, exceptions)
    return results, unused


def verdict_text(r):
    if r["verdict"] in ("below", "unknown"):
        return r["verdict"] + ": " + "; ".join(findings(r))
    if r["verdict"] == "exception":
        return f"exception ({r['exception']['ticket']}): " + "; ".join(findings(r))
    return r["verdict"]


def yn(v):
    return "yes" if v else "no"


def markdown(results, unused):
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    lines = ["# Repo baseline audit", "", "Counts: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), "",
             "| repo | vis | branch | last push | appr | stale | owners | checks | no-force | no-delete "
             "| review | gitleaks | trivy | change report | verdict |",
             "|" + "---|" * 15]
    for r in results:
        pushed = (r["pushed_at"] or "never")[:10]
        head = f"| {r['repo']} | {r['visibility']} | {r['default_branch']} | {pushed} |"
        if "protection" not in r:
            lines.append(head + " |" * 10 + f" {verdict_text(r)} |")
            continue
        p = r["protection"]
        lines.append(head + f" {p['approvals']} | {yn(p['dismiss_stale'])} | {yn(p['code_owners'])} | {p['checks']} "
                     f"| {yn(p['force_push_blocked'])} | {yn(p['deletion_blocked'])} "
                     f"| {yn(r['review_caller'])} | {yn(r['gitleaks'])} | {yn(r['trivy'])} "
                     f"| {yn(r['in_change_report'])} | {verdict_text(r)} |")
    lines += ["", "Change-report app installation: unknown for every repo. The installation's repository list needs the "
              "app's own token; no read-only org-admin endpoint lists it.",
              "Admin enforcement is judged per requirement (see README); dormant and archived repos are skipped, not passed."]
    notes = [f"- {r['repo']}: {n}" for r in results for n in r["notes"]]
    if notes:
        lines += ["", "Read problems:"] + notes
    stale = [(r["repo"], r["exception"]["stale_reasons"]) for r in results
             if r["verdict"] == "exception" and r["exception"]["stale_reasons"]]
    if stale:
        lines += ["", "Stale exception reasons (the repo no longer has these findings; remove them):"]
        lines += [f"- {n}: {'; '.join(x)}" for n, x in stale]
    if unused:
        lines += ["", "Unused exceptions (no repo, repo no longer failing, or findings left over):"]
        lines += [f"- {e['repo']} ({e['ticket']})" for e in unused]
    return "\n".join(lines) + "\n"


def run(api, org, exceptions_path, as_json, now, exceptions_required=False):
    if exceptions_path.exists():
        exceptions = parse_exceptions(exceptions_path.read_text())
    elif exceptions_required:
        raise ValueError(f"exceptions file not found: {exceptions_path}")
    else:
        exceptions = []
    repos = api.get(f"orgs/{org}/repos?per_page=100&type=all", paginate=True)
    change = change_report_repos(api)
    results, unused = audit(api, repos, change, exceptions, now)
    if as_json:
        out = json.dumps({"repos": results, "unused_exceptions": unused, "change_report_repos": sorted(change)},
                         indent=2) + "\n"
    else:
        out = markdown(results, unused)
    failed = bool(unused) or any(r["verdict"] in ("below", "unknown")
                                 or r.get("exception", {}).get("stale_reasons") for r in results)
    return out, (1 if failed else 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--org", default=ORG)
    ap.add_argument("--exceptions", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--no-cache", action="store_true", help="bypass gh's 1h response cache")
    args = ap.parse_args(argv)
    try:
        out, code = run(Gh(cache=not args.no_cache), args.org, args.exceptions or DEFAULT_EXCEPTIONS, args.json,
                        dt.datetime.now(dt.timezone.utc), exceptions_required=args.exceptions is not None)
        if args.out:
            args.out.write_text(out)
        else:
            sys.stdout.write(out)
    except Exception as e:  # any failure to audit is exit 2, never a verdict
        print(f"audit could not run: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    return code


if __name__ == "__main__":
    sys.exit(main())
