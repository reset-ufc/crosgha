# Repository

These rules read the repository around the workflows: which security tooling it runs, from the files next to the
workflows, how its Actions settings are configured, from the GitHub API, and how its `workflow_run` workflows chain.

## `missing-security-tooling`

Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| note | auditor | repository | none | none |

**What it reports.** Four separate findings, one per missing piece. The first is reported when no update config exists:
`.github/dependabot.yml` or `.yaml`, `.renovaterc`, or a `renovate.json`, `.github/renovate.json`, or `.renovaterc.json`
(also with the extensions `.jsonc` and `.json5`). The other three are reported when no step of the
`.github/workflows/*.yml` and `*.yaml` files uses `github/codeql-action/analyze`, `actions/dependency-review-action`, or
`ossf/scorecard-action`. The names are read without case. A step that calls one of them through another action or a
reusable workflow is not recognized, and neither is CodeQL's default setup, which has no workflow file. What an update
config or a scanner step is set to do is not read. Apart from the update configs, it reads nothing outside
`.github/workflows`, and inline ignore comments and the config `ignore` entries do not apply to it, because its findings
apply to the whole repository. Disable it with `rules.missing-security-tooling.disable`
([configuration](../configuration.md#config-file)).

**Why it matters.** Fares et al. (arXiv [2601.14455](https://arxiv.org/abs/2601.14455), hardening gap FGB-05) and
StepSecurity's secure-repo checks cover these controls
([`src/rules/repository.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/repository.rs)). Each check
catches a supply chain gap before merge: a vulnerable dependency, a code flaw, a new dependency added in a pull request,
or weak repository security practices.

**Example.** The fixture is a repository with one workflow and no update config:

```
.github/
└── workflows/
    └── ci.yml
```

```yaml
name: CI
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Test
        run: make test
```

Run on the fixture repository with `--offline --persona auditor`:

```text
note[missing-security-tooling]: repository has no automated dependency updates (Dependabot or Renovate)
 --> ./.github:1:1
  = at: repository
  = help: Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.

note[missing-security-tooling]: repository has no CodeQL workflow
 --> ./.github:1:1
  = at: repository
  = help: Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.

note[missing-security-tooling]: repository has no dependency review workflow
 --> ./.github:1:1
  = at: repository
  = help: Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.

note[missing-security-tooling]: repository has no OpenSSF Scorecard workflow
 --> ./.github:1:1
  = at: repository
  = help: Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.

Checked 1 workflow file: 10 findings (10 notes).
```

Every finding points at the repository as a whole, so the location is the `.github` directory, at line 1.

Compliant: the [hardened fixture](https://github.com/reset-ufc/crosgha/tree/master/tests/fixtures/repos/hardened)
holds an update config and one workflow that runs the three scanners:

```
.github/
├── dependabot.yml
└── workflows/
    └── security.yml
```

That repository reports no `missing-security-tooling` finding.

**How to fix.** Add `.github/dependabot.yml` with one `updates` entry per ecosystem, and a workflow that runs
`github/codeql-action/init` and `github/codeql-action/analyze`, `actions/dependency-review-action` on pull requests, and
`ossf/scorecard-action`. `--fix` does not rewrite this finding because it creates no files.

All fixtures for this rule: [examples](../rule-examples.md#missing-security-tooling).

## `repo-org-settings`

Repository Actions settings must not grant write tokens or pull request approval by default.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | pedantic | repository | none | none |

**What it reports.** It reads `/repos/{owner}/{repo}/actions/permissions/workflow`, the
[default workflow permissions](https://docs.github.com/en/rest/actions/permissions#get-default-workflow-permissions-for-a-repository)
of the repository, and reports each of two settings: `default_workflow_permissions` equal to `write`, and
`can_approve_pull_request_reviews` equal to `true`. Both findings target the repository itself. It reads
one set of settings per scan, so it says nothing about the organization's own settings.

**Why it matters.** A `write` default gives every job of every workflow that declares no `permissions` write access to
the repository. `can_approve_pull_request_reviews` lets `GITHUB_TOKEN` approve pull requests, so a workflow can satisfy
an approval that a person was meant to give.

The rule queries the GitHub API, so `--offline` skips it silently, and so does a scan with no token. It needs a token
with the Administration (read) permission or a classic `repo` scope, which `GITHUB_TOKEN` cannot get, so under Actions
it is skipped with a warning. A local input also needs `--repository owner/name`; a remote input checks its own
repository ([configuration](../configuration.md#online-rules)).

**Example.** The [fixture](https://github.com/reset-ufc/crosgha/tree/master/tests/fixtures/repos/repo-org-settings) is a
repository whose workflow declares no token scopes. The rule does not read the workflow; it reads the API response
served from [`tests/fixtures/online/api.json`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/api.json):

```json
{
  "default_workflow_permissions": "write",
  "can_approve_pull_request_reviews": false
}
```

Compliant:

```json
{
  "default_workflow_permissions": "read",
  "can_approve_pull_request_reviews": false
}
```

**How to fix.** In the repository's Actions settings (Settings, Actions, General), set the default workflow
permissions to `read` and leave the pull request approval setting off, which is what
`can_approve_pull_request_reviews: false` means. `--fix` does not rewrite this finding because the setting lives on
GitHub. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#repo-org-settings).

## `unlocked-action`

An action that an onboarded workflow uses must be listed in the workflow dependency lockfile.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | repository | none | none |

**What it reports.** Each step of a workflow that `.github/workflows/actions.lock` lists under `workflows`, when the
step's action is not in that workflow's list. The message names the action as the lockfile keys it, for example
`actions/setup-node@v4` is not in `.github/workflows/actions.lock`. A sub-path action such as `actions/cache/save@v4.2.0`
is checked as `actions/cache@v4.2.0`, the key the lockfile uses. A workflow that the lockfile does not list is not
onboarded, so nothing in it is checked. The rule does not report a reusable workflow call, a `./` or `$/` action, a
`docker://` image, or an expression, because the lockfile does not list them. It does not follow the actions that a
local action uses. A lockfile that cannot be read, or that has no `version`, gives one finding, and no step is reported
from it. The rule does not check the `version` value or the `dependencies` entries; [`impostor-commit`](supply-chain.md#impostor-commit)
checks their commits. Disable it with `rules.unlocked-action.disable` ([configuration](../configuration.md#config-file)).

**Why it matters.** GitHub's documentation says: "Every action dependency the workflow uses must be present in the
lockfile." ([workflow-dependency-lockfiles.md:30](https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/concepts/security/workflow-dependency-lockfiles.md#L30))
A step whose action has no lockfile entry is not covered by the lockfile's pinned commit.

**Example.** The fixture repository `tests/fixtures/repos/unlocked-action` has a lockfile that lists two of the three
actions of `ci.yml`. The step `actions/setup-node@v4` is reported. The test
`unlocked_action_reports_only_onboarded_steps_missing_from_the_lockfile` asserts that report and the steps that are not
reported.

All fixtures for this rule: [examples](../rule-examples.md#unlocked-action).

## `workflow-run-chain`

Workflows chained by `workflow_run` should stay within three levels, or the deeper ones never run.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | repository | none | none |

**What it reports.** The first workflow of a chain that GitHub never starts, the one at level four, on its `workflow_run`
trigger. The message names the chain by workflow name, for example `Build -> Test -> Package -> Publish -> Notify`. The
initial workflow, which another trigger starts, is level zero. A workflow listed in `workflow_run.workflows` is matched by
its exact `name`, or, when it has no `name`, by its path under `.github/workflows`, the name GitHub displays for it. Every
workflow with the name is a parent. A workflow that several others name runs when any one of them completes, so it is
reported only when every chain to it is too long. A cycle ends the walk, so it cannot make a workflow deeper. The rule
reports nothing when a workflow file cannot be read or parsed, because that file could be a parent of others. Names are
not patterns, since GitHub documents none for `workflows`. Disable it with `rules.workflow-run-chain.disable`
([configuration](../configuration.md#config-file)).

**Why it matters.** GitHub's documentation says: "You can't use `workflow_run` to chain together more than three levels of
workflows. For example, if you attempt to trigger five workflows (named `B` to `F`) to run sequentially after an initial
workflow `A` has run (that is: `A` → `B` → `C` → `D` → `E` → `F`), workflows `E` and `F` will not be run."
([events-that-trigger-workflows.md:1210](https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md#L1210))
A workflow in a fourth level never runs, so its checks and deploy steps never happen.

**Example.** The fixture repository `tests/fixtures/repos/workflow-run-chain` has five workflows in a chain, and the fifth
is reported. The last one, `05-notify.yml`, is:

```yaml
name: Notify
on:
  workflow_run:
    workflows: [Publish]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

The fixture also holds the cases that must not be reported: a chain of exactly three levels, a shared name reached from a
root, a cycle with and without a root, and an unnamed workflow that starts a chain. The test
`workflow_run_chains_report_only_the_workflow_at_the_fourth_level` asserts the two findings and their messages.
