# ci-workflows

Shared GitHub Actions workflows for MnemoShare repositories.

## claude-review

`.github/workflows/claude-review.yml` is the org-wide Claude PR review. Each repo
keeps a small caller that decides **when** a review runs. This file decides
**how**: prompt, model, allowed tools, checkout, incremental re-review, and
posting.

### Adopting it

Copy [`templates/claude-code-review.yml`](templates/claude-code-review.yml) to
`.github/workflows/claude-code-review.yml`. Then adjust the `branches:` list and
`paths-ignore:` for the repo. Nothing else needs to change per repo.

To run the review only after the repo's own CI passes, call it as the last job of
the CI workflow:

```yaml
  claude-review:
    needs: [build, lint, test]
    if: github.event_name == 'pull_request'
    uses: MnemoShare/ci-workflows/.github/workflows/claude-review.yml@v1
    with:
      pr_number: ${{ github.event.pull_request.number }}
      ci_gates_passed: true
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      AUTO_APPROVE_PRIVATE_KEY: ${{ secrets.AUTO_APPROVE_PRIVATE_KEY }}
    permissions:
      contents: read
      pull-requests: read
```

Pass only the two secrets the review needs rather than `secrets: inherit`.
Callers pin the movable `v1` tag, and that tag shouldn't carry every org
secret with it.

### Inputs

| Input | Default | Purpose |
| --- | --- | --- |
| `pr_number` | required | PR to review |
| `runner` | `ubuntu-latest` | Runner label. The runner needs `gh`, `jq` and `git` |
| `ci_gates_passed` | `false` | Tells the model CI already passed on this head, so it skips re-deriving build and test results |

### Repo-specific review rules

Put them in `.github/claude-review.md`. The workflow reads that file from the
PR's **base** branch and adds it to the prompt. Changes to the file take effect
only after they merge, so a PR can never rewrite the rules for its own review.

### Requirements (already set at org level)

- Org secret `ANTHROPIC_API_KEY`
- Org secret `AUTO_APPROVE_PRIVATE_KEY` and org variable `AUTO_APPROVE_APP_CLIENT_ID`
  for the `mnemoshare-auto-approve` GitHub App. The App is installed on all repos,
  and reviews post as `mnemoshare-auto-approve[bot]`.
- Branch protection on the target branch requires one approving review and
  dismisses stale approvals. The bot's formal review is the merge gate.
- Optional variable `LOCAL_REVIEW_ATTESTERS` (see Local-review attestations).

### Dependabot PRs (MSC-1343)

Dependabot PRs get the same review as any other PR, and its approval satisfies
branch protection so auto-merge can proceed. A run that Dependabot triggers
receives the org's **Dependabot secrets**, not its Actions secrets, so both keys
must be stored there too:

- Org Dependabot secret `ANTHROPIC_API_KEY`
- Org Dependabot secret `AUTO_APPROVE_PRIVATE_KEY`, shared with **selected
  repositories** only. It must be the key of the same `mnemoshare-auto-approve`
  App: the client ID comes from `vars.AUTO_APPROVE_APP_CLIENT_ID` (one value for
  every run) and only reviews by `REVIEW_BOT_LOGIN` count. That App can write
  contents in every org repo, so keep the sharing narrow.

Until both exist, a Dependabot-triggered run starts `resolve-pr`, prints a
notice and skips the review instead of failing. Any other run that lacks a key
fails in `resolve-pr`, including a human re-run of a Dependabot PR (it gets
Actions secrets).

Existing callers: delete the `if: github.event.pull_request.user.login !=
'dependabot[bot]'` line from your caller once `v1` includes this change.

What the review gives you on a bump: it reads the manifest and lockfile diff and
the PR body, not the upstream code, so it adds little supply-chain assurance.
The PR body carries upstream release notes, which is text from outside the org
reaching the model; the token the model holds can only review and comment on
this PR (see Token scope).

Keep the Dependabot copies of these secrets out of everything but the review
caller. They leak through:

- `secrets: inherit` in any workflow Dependabot triggers;
- a CI job that maps either key and also installs the bumped package
  (postinstall scripts, compromised actions);
- non-ephemeral self-hosted runners, where an earlier job's code persists into
  the review job.

### Token scope (MSC-713)

The review agent processes untrusted PR content (diff, files, description) while
holding a token minted from the App. The App installation has
`contents: write`, `pull_requests: write` and `metadata: read` on every org
repo; `contents: write` exists for the `mnemoshare` repo's Dependabot auto-merge
and demo-to-dev backflow jobs, not for review. The review therefore narrows the
token it mints:

- `repositories:` limits it to the calling repository.
- `permission-contents: read` and `permission-pull-requests: write` are the only
  permissions on it; the token can post reviews and comments but cannot write
  contents, merge, or reach other repos.
- The agent's `gh api` grant is a single read-only endpoint,
  `repos/<repo>/pulls/<n>/files`. Never widen it back to `Bash(gh api:*)`:
  with a write-capable token that is a prompt-injection path to self-approval.

`gh pr review` and `gh pr comment` remain allowed because posting the formal
verdict is the bot's job. Both grants are pinned to the PR number
(`gh pr review <n>:*`, `gh pr comment <n>:*`), so the agent cannot review or
comment on another PR.

### Local-review attestations

A local adversarial review can stand in for the hosted model run. The
`pr-attest` skill posts an issue comment that starts with
`<!-- local-review head=<full sha> model=... rounds=... -->`. When the comment
meets every condition below, the workflow approves that head as the App bot
("Approval from local review", quoting the comment link) and runs no model.
This "attested" mode outranks carry-forward and a full review.

- The author is a human (not a bot) listed in `LOCAL_REVIEW_ATTESTERS`.
- The comment starts with the marker and names exactly the PR head SHA being reviewed.
- The comment was never edited (`lastEditedAt` is null), since any write
  collaborator can edit another user's comment.
- The PR does not carry the `claude-rereview` label, which forces a hosted review.

An attested approval does not imply CI passed: attested mode is independent of
`ci_gates_passed`, and a parallel caller can approve before CI finishes (a hosted
full review has the same exposure). Repos should require their CI checks in
branch protection, or run the review after CI with `ci_gates_passed: true`.

Before posting any approval (attested or carry-forward) the workflow re-reads the
PR head and aborts without posting if it moved since the review was planned. Both
approvals are posted with `commit_id` set to the reviewed head.

A push after the attestation changes the head, so the attestation no longer
matches and the normal modes apply. If the lookup fails, the normal review runs.

`LOCAL_REVIEW_ATTESTERS` is an org or repo variable holding comma-separated
logins (case-insensitive). Default `dwoolworth`; `off` disables attestations; an
empty value falls back to the default. In a reusable workflow `vars` resolve in
the caller's context, so callers need no change: set the variable on the org or
the repo. The lookup reads comments through GraphQL with the job's read-only
`GITHUB_TOKEN` (`pull-requests: read`); no permission or tool grant changed.

Run the harness for this logic locally with `tests/attestation.sh` (needs
`python3` with PyYAML and `jq`); it executes the workflow's real scope and
approval steps against a stub `gh` and fixture comments. CI runs it on every PR.

### Releasing changes

Callers pin `@v1`, so a prompt or model change reaches every repo when `v1` moves.

1. Merge the change to `main`.
2. Tag `v1.x.y`.
3. Move `v1`: `git tag -f v1 && git push -f origin v1`.

Breaking input changes go to `v2`.

## Repo baseline tiers

**Standard** (every active org repo; reference: `MnemoShare/mnemo-provisioner`):

- Protected default branch, by classic protection or a ruleset: 1 approval, stale reviews dismissed, CI as required
  status checks, force pushes and deletions blocked. Each of those five requirements must also hold for admins:
  it counts only when it comes from classic protection with `enforce_admins`, or from a ruleset with zero bypass
  actors. A ruleset whose bypass list cannot be read (403, 5xx, 404, or no `bypass_actors` in the response) makes the
  repo `unknown`, not enforced.
- A claude-review caller. The calling workflow must be active in Actions and run on `pull_request` or
  `pull_request_target` (string, list or map form of `on:`). It must then either have a `uses:` of
  `MnemoShare/ci-workflows/.github/workflows/claude-review.yml`, or an uncommented `uses: anthropics/claude-code-action`
  step itself (an inlined review), or `uses: ./.github/workflows/<file>` where that file is active on the default
  branch, declares `workflow_call` and has the action step. An `@claude` responder (`issue_comment` triggers), a
  `workflow_dispatch`-only caller, a push-only caller, a file name, a comment, text inside `run:` or another block
  scalar, or a `jobs: {}` placeholder does not count. The audit does not evaluate `pull_request` `types`, `paths` or
  `branches` filters, nor what the action is used for, so a filtered or non-review use still counts.
- gitleaks and trivy in CI, in an active workflow: a `uses:` action whose name is or ends/starts with the tool
  (`gitleaks/gitleaks-action`, `aquasecurity/trivy-action`), or a `run:` command whose command word (first word of a
  line or of a `&&`/`;`/`|` segment, after `sudo`, `VAR=x`, `bash`) is the tool or a script named for it
  (`gitleaks-pr.sh`), or `docker run` of an image, or `npx`, of the tool. Comments, step names, env values and
  `echo` text, `setup-*` actions and calls whose only use of the tool is `--version` or `version` do not count.
  Jobs disabled with `if: false` are not detected: they still count as present.
- Listed in the weekly change report's `DEFAULT_REPOS` (read from `MnemoShare/mnemoshare` `demo/0.x`).

**Enhanced** (the `mnemoshare` app repo's extras, not audited): merge queue, code owners on release branches, signed
commits, Scout/VEX.

Verdicts: `standard`, `below` (a shortfall is certain), `unknown` (a read failed, so a check cannot be trusted),
`exception`, `dormant` (no push for 180 days) and `archived`. Dormant and archived repos are skipped, not passed: they
are not checked at all.

Audit them with `scripts/repo-baseline-audit.py` (python3 and an authenticated `gh`; read-only):

```bash
scripts/repo-baseline-audit.py            # markdown table
scripts/repo-baseline-audit.py --json
scripts/repo-baseline-audit.py --no-cache # gh responses are otherwise cached for 1h
```

Exit codes: 0 every active repo is standard or excepted; 1 a repo is below or unknown, or an exception is unused or
stale; 2 the audit could not run (a failed read of the repo list or change-report list, an unparseable change-report
`DEFAULT_REPOS`, a bad exceptions file, or an `--exceptions` path that does not exist).

Accepted shortfalls go in `repo-baseline-exceptions.json`, a JSON list of
`{"repo", "reason", "reasons", "ticket"}`; `reasons` lists the exact findings the entry accepts. The verdict becomes
`exception` only when the entry covers every finding of that repo. An entry that suppresses nothing (no such repo, the
repo is now standard, dormant or archived, or a finding is not covered) is unused and fails the run. Reasons an entry
lists that the repo no longer has are reported as stale and also fail the run, so the entry stays as narrow as the
shortfall.

Whether a repo is in the change-report app installation is not readable without the app's own token, so it is not
audited. Tests: `python3 -m unittest discover -s tests -p '*_test.py'`.

## k8s-over-tailscale

`actions/k8s-over-tailscale` points a job's kubeconfig at the Kubernetes API proxy on
the tailnet. Every workflow that talks to the production cluster must call it right
after **each** step that writes a kubeconfig, because writing one again puts the public
address back.

```yaml
      - name: Use the Kubernetes API over Tailscale
        uses: MnemoShare/ci-workflows/actions/k8s-over-tailscale@<commit sha>
        with:
          server: ${{ vars.K8S_PROXY_SERVER }}
          # GitHub-hosted runners only; the metal runners are already on the tailnet.
          oauth-client-id: ${{ secrets.TS_K8S_DEPLOY_CLIENT_ID }}
          oauth-secret: ${{ secrets.TS_K8S_DEPLOY_SECRET }}
```

Pin the commit SHA, not `v1`: the action receives a Tailscale secret. Kubernetes
credentials are unchanged, but the kubeconfig must use a token, not a client
certificate. Clearing the org variable `K8S_PROXY_SERVER` sends every workflow back to
the public address, which works only while the control-plane firewall is off.
