# Repository

These rules read the repository around the workflows: which security tooling and policy files it has, from the files
next to the workflows, how its Actions settings are configured, from the GitHub API, and how its `workflow_run`
workflows chain. `unprotected-deployment` reads a workflow file, but the protection it asks for is an environment
setting.

## `missing-security-tooling`

Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| note | auditor | repository | none | none |

**What it reports.** One note per missing piece:

- no update config: `.github/dependabot.yml` or `.yaml`, `.renovaterc`, or a `renovate.json` (also with `.jsonc` or
  `.json5`), in `.github` or at the root. The rule checks that the file exists, not what it sets;
- no step of the `.github/workflows/*.yml` and `*.yaml` files runs CodeQL, dependency review, or OpenSSF Scorecard;
- no secret scanner step, and GitHub's secret scanning is not enabled (see below);
- no workflow scanner step, and no scanner of the other kinds, in a repository with a workflow file;
- a dependency review step sets no license input (see below);
- a CodeQL `init` step names no `actions` language (see below);
- no SECURITY.md, and no code owners for `.github/workflows` (see the policy notes below).

A repository with no workflow file gets no secret scanner note and no workflow scanner note.

A step runs a scanner when its `uses:` names one of the actions below, matched without case and with the exact owner and
name, or when a `run` step starts one of the CLIs below. A comment, an `echo`, or a run of `--version`, `--help`, `-V`,
or `-h` does not count.

| Scanner | `uses:` actions | `run` step starts |
|---|---|---|
| CodeQL | `github/codeql-action/analyze` | none |
| Dependency review | `actions/dependency-review-action` | none |
| OpenSSF Scorecard | `ossf/scorecard-action` | none |
| Secret scanner | `gitleaks/gitleaks-action`, its old name `zricethezav/gitleaks-action`, `gacts/gitleaks`, `trufflesecurity/trufflehog`, `GitGuardian/ggshield-action`, and Super-Linter (`super-linter/super-linter` or `github/super-linter`, with or without `/slim`) unless its `VALIDATE_GITLEAKS` is `false` | `gitleaks git`, `dir`, `detect`, or `protect`; `trufflehog git`, `github`, or `filesystem` |
| Workflow scanner | `zizmorcore/zizmor-action`, `raven-actions/actionlint`, `reviewdog/action-actionlint`, `devops-actions/actionlint`, `docker://rhysd/actionlint` (with a tag or a digest), `reset-ufc/crosgha` (crosgha's own Action), `synacktiv/action-octoscan`, `boostsecurityio/poutine-action`, and Super-Linter (`super-linter/super-linter` or `github/super-linter`, with or without `/slim`) unless both `VALIDATE_GITHUB_ACTIONS` and `VALIDATE_GITHUB_ACTIONS_ZIZMOR` are `false` | `zizmor`, `actionlint`, or `crosgha`, with any arguments except the version and help flags; `ghalint run` or `run-action`; `poutine analyze_local`; `octoscan scan`. Each also counts through `uvx zizmor` (with or without `@version`), `pipx run`, `uv tool run`, or `uv run` |

A `run` step whose program is an expression counts for a CLI when the expression's text names that CLI, ignoring case,
as in `${{ steps.get_actionlint.outputs.executable }} -color`.

Not recognized: a `docker run` of a scanner image, since no helper reads its arguments; FOSSA; and
`cargo deny check licenses`, which checks Rust dependencies, not a dependency review. Super-Linter's versions are not
checked, so an older release counts as its current one.

The sources of the lists are the READMEs and CLI pages of each tool, read at these commits:

- gitleaks-action, with the old name at its README line 15: [README](https://github.com/gitleaks/gitleaks-action/blob/bcfb9cce635345aac9996cedc19b2de8e01b894f/README.md#L40);
- gacts/gitleaks: [README](https://github.com/gacts/gitleaks/blob/1a456184353648d3c8ccab6453fee4355b53759b/README.md#L70);
- ggshield-action: [README](https://github.com/GitGuardian/ggshield-action/blob/60b8b0ad58c307757756e0aa127e23170ef73c2f/README.md#L41);
- trufflehog: [README](https://github.com/trufflesecurity/trufflehog/blob/385835b6f32f402592a6093a1bee8c8982784562/README.md#L755), with its CLI at [#L188](https://github.com/trufflesecurity/trufflehog/blob/385835b6f32f402592a6093a1bee8c8982784562/README.md#L188);
- gitleaks CLI: [`detect` and `protect` deprecated since v8.19.0](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/README.md#L168), [`git`](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/README.md#L179), and [`dir`](https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/README.md#L184);
- Super-Linter: [uses](https://github.com/super-linter/super-linter/blob/1852d65d9b4e8a34bf7f290522253b84def5898e/README.md#L190), [slim image](https://github.com/super-linter/super-linter/blob/1852d65d9b4e8a34bf7f290522253b84def5898e/README.md#L236), and [variables](https://github.com/super-linter/super-linter/blob/1852d65d9b4e8a34bf7f290522253b84def5898e/README.md#L429), which default to `true`; its old name `github/super-linter` is a fork that its [README](https://github.com/github/super-linter/blob/ecccb5e80af583b5e3d19585e7aba30a221dfbeb/README.md) says "might not be current";
- zizmor-action: [README](https://github.com/zizmorcore/zizmor-action/blob/3fad594c7b9a736b2a222eb753c7167a64c6b04b/README.md#L98);
- actionlint: [raven-actions](https://github.com/raven-actions/actionlint/blob/b2c081142d48083ced1b35912160cab58b91b816/README.md#L36), [reviewdog](https://github.com/reviewdog/action-actionlint/blob/20d7a256290ad9a886a9dee5bc8e5f2b0d094666/README.md#L40) (default branch, `uses:` at line 40), [devops-actions](https://github.com/devops-actions/actionlint/blob/5abb0edcebb980cbaeaa7f753d52e903f6ed1866/README.md#L42), [Docker image](https://github.com/rhysd/actionlint/blob/011a6d15e749bb3f2d771eed9c7aa0e7e3e10ee7/docs/usage.md#L251), and [CLI](https://github.com/rhysd/actionlint/blob/011a6d15e749bb3f2d771eed9c7aa0e7e3e10ee7/docs/usage.md#L8);
- octoscan: [action](https://github.com/synacktiv/action-octoscan/blob/8240435152eb820d7e730de80414b90bb9f20a5b/README.md#L66) and [CLI](https://github.com/synacktiv/octoscan/blob/e14a93f2a9a9527c39cc903d4eff1bb8e0459eaa/README.md#L48);
- poutine: [action](https://github.com/boostsecurityio/poutine-action/blob/badd750a259150be3b8b00823ad60849d539b96d/action.yml#L22) and [CLI](https://github.com/boostsecurityio/poutine/blob/5816b278bdf32f83d6d0983c7758808d02c48ad0/README.md#L93);
- ghalint: [CLI](https://github.com/suzuki-shunsuke/ghalint/blob/62adc8cd659b6976c31f813051f562109aaf220c/README.md#L9);
- zizmor: [CLI](https://github.com/zizmorcore/zizmor/blob/cb7d0e4035c43ead75fef24cd84e40cf7c92422f/docs/quickstart.md#L30) and [`uvx zizmor`](https://github.com/zizmorcore/zizmor/blob/cb7d0e4035c43ead75fef24cd84e40cf7c92422f/docs/installation.md#L45);
- uv: [`uvx` and `uv tool run`](https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/docs/guides/tools.md#L15) and [`uv run`](https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/docs/concepts/projects/run.md#L5);
- pipx: [`pipx run`](https://github.com/pypa/pipx/blob/0804e40807c333b5fac3a3432747054ae26eed91/docs/README.md#L91);
- crosgha: [action name](https://github.com/reset-ufc/crosgha/blob/162d1023c7b0d60ce7258f78c38481e4dc7e2b2a/action.yml#L1) and [README](https://github.com/reset-ufc/crosgha/blob/162d1023c7b0d60ce7258f78c38481e4dc7e2b2a/README.md#L33).

MegaLinter is not listed. Its flavor and configuration decide which scanners run, and the workflow does not show that.

**Policy notes.** The SECURITY.md note is reported when no `SECURITY.md` exists in `.github`, the root, or `docs`, in
any letter case. With a token and a known repository (`--repository`, or a remote input), the owner's `.github`
repository can supply one, if it is public. A failed API read reports nothing about it. Offline, that default is not
read, and the message says so. The code owners note is reported when no `CODEOWNERS` line gives an owner to a file in
`.github/workflows`. The scan reads the first `CODEOWNERS` file in `.github`, the root, or `docs`; a file over 3 MB
counts as having no owners, and a line the matcher does not model makes it report nothing about code owners.

**Secret scanning and license and CodeQL details.** GitHub's secret scanning counts when the API reports it enabled:
`security_and_analysis.secret_scanning.status` of `GET /repos/{owner}/{repo}` is `enabled`. GitHub sends that block only
to an admin or a security manager ([REST description, `Get a repository`](https://github.com/github/rest-api-
description/blob/71ca417c7b4469e6f3a3ab376751ba48e3dd1985/descriptions/api.github.com/api.github.com.yaml#L53360)). The
read runs for `--repository` and for remote inputs, and not with `--offline` or `--no-online-audits`. Without a token,
or when the block is missing, the files alone decide. A local input needs `--repository` for the read, as `repo-org-
settings` does.

A dependency review step counts as a license scan when it sets `allow-licenses`, `deny-licenses`, or `config-file` to a
value. The rule does not read the config file, so it accepts the input. A review step with none of them gets the note.

A CodeQL `init` step covers workflows when its `languages` names `actions`, which is the identifier in [GitHub's
table](https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/data/reusables/code-scanning/codeql-
language-identifiers-table.md#L6). It also covers workflows when the file does not show the languages, since CodeQL then
detects them, and a `${{ matrix.language }}` or another expression that the file does not resolve is not read. The note
is reported when an analyze step exists and every `init` step names languages without `actions`. CodeQL's default setup
has no workflow file, so the rule reports it as a missing CodeQL workflow.

**Why it matters.** Fares et al. (arXiv [2601.14455](https://arxiv.org/abs/2601.14455), hardening gap FGB-05) and
StepSecurity's secure-repo checks cover these controls
([`src/rules/repository.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/repository.rs)). The
[standards mapping](../standards.md) lists the rows each note answers. A vulnerable dependency, a leaked secret, a
license outside the policy, or a flaw in a workflow then has a scanner that runs before merge.

**Example.** The fixture is a repository with one workflow and no update config, policy files, or scanners:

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

Run on the fixture repository with `--offline --persona auditor`. The output has these eight notes, and the findings of
the other rules are left out:

```text
note[missing-security-tooling]: repository has no automated dependency updates (Dependabot or Renovate)
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no CodeQL workflow
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no dependency review workflow
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no OpenSSF Scorecard workflow
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no secret scanner workflow
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no GitHub Actions scanner workflow
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no SECURITY.md (looked in .github, the root, and docs; the owner's .github repository was not read)
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

note[missing-security-tooling]: repository has no code owners for .github/workflows (looked in .github, the root, and docs)
 --> tests/fixtures/repos/missing-security-tooling/.github:1:1
  = at: repository
  = help: Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.

Checked 1 workflow file: 14 findings (14 notes).
```

Every finding points at the repository as a whole, so the location is the `.github` directory, at line 1.

Compliant: the [hardened fixture](https://github.com/reset-ufc/crosgha/tree/master/tests/fixtures/repos/hardened) holds
an update config, a SECURITY.md, a CODEOWNERS file, and one workflow file with a CodeQL, dependency review, Scorecard,
secret scanner, and workflow scanner job. It reports no `missing-security-tooling` finding:

```
.github/
├── CODEOWNERS
├── SECURITY.md
├── dependabot.yml
└── workflows/
    └── security.yml
```

**How to fix.** Add `.github/dependabot.yml` with one `updates` entry per ecosystem. Add `.github/SECURITY.md` and a
`.github/CODEOWNERS` line for `.github/workflows`. Add a workflow that runs `github/codeql-action/init` and
`github/codeql-action/analyze`, with `actions` in the `init` languages, `actions/dependency-review-action` with `allow-
licenses` set, `ossf/scorecard-action`, a secret scanner such as `gitleaks/gitleaks-action`, and a workflow scanner such
as `zizmorcore/zizmor-action`. `--fix` does not rewrite this finding because it creates no files.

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

**How to fix.** In the repository's Actions settings (Settings, Actions, General), set the default workflow permissions
to `read` and leave the pull request approval setting off, which is what `can_approve_pull_request_reviews: false`
means. `--fix` does not rewrite this finding because the setting lives on GitHub. To ignore a finding, see [ignoring
findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#repo-org-settings).

## `unlocked-action`

An action that an onboarded workflow uses must be listed in the workflow dependency lockfile.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | repository | none | none |

**What it reports.** Each step of a workflow that `.github/workflows/actions.lock` lists under `workflows`, when the
step's action is not in that workflow's list. The message names the action as the lockfile keys it, for example
`actions/setup-node@v4`. A sub-path action such as `actions/cache/save@v4.2.0`
is checked as `actions/cache@v4.2.0`, the key the lockfile uses. A workflow that the lockfile does not list is not
onboarded, so nothing in it is checked. The rule does not report a reusable workflow call, a `./` or `$/` action, a
`docker://` image, or an expression, because the lockfile does not list them. It does not follow the actions that a
local action uses. A lockfile that cannot be read, or that has no `version`, gives one finding, and no step is reported
from it. The rule does not check the `version` value or the `dependencies` entries; [`impostor-commit`](supply-chain.md#impostor-commit)
checks their commits. Disable it with `rules.unlocked-action.disable` ([configuration](../configuration.md#config-file)).

**Why it matters.** GitHub's documentation says: "Every action dependency the workflow uses must be present in the
lockfile." ([workflow-dependency-lockfiles.md:30](https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/concepts/security/workflow-dependency-lockfiles.md#L30))
A step whose action has no lockfile entry is not covered by the lockfile's pinned commit.

**How to fix.** Run [`gh actions-
lock`](https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/how-tos/secure-your-
work/lock-workflow-dependencies.md) and commit the lockfile. `--fix` does not write it, because the tool resolves the
commits online. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

**Example.** The fixture repository `tests/fixtures/repos/unlocked-action` has a lockfile that lists two of the three
actions of `ci.yml`. The step `actions/setup-node@v4` is reported. The test
`unlocked_action_reports_only_onboarded_steps_missing_from_the_lockfile` asserts that report and the steps that are not
reported.

All fixtures for this rule: [examples](../rule-examples.md#unlocked-action).

## `unprotected-deployment`

A job that deploys must name an `environment`, so that the protection rules of the environment can hold the deployment.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | auditor | workflow | none | none |

**What the rule reports.** A job with no `environment` that a trigger other than `pull_request` can start, and that has
a step which deploys. An `environment` set to an expression counts as set. An empty `environment:` does not. A step
deploys when it:

- runs one of these deploy actions, whose documentation says that they deploy:
  [actions/deploy-pages](https://github.com/actions/deploy-pages/blob/368f82528645a54fb793d4d04e342629a3f51346/README.md#L5),
  [peaceiris/actions-gh-pages](https://github.com/peaceiris/actions-gh-pages/blob/b9fa2717ebe8607b70f4407b3286c90b4983a6a1/README.md#L24),
  [JamesIves/github-pages-deploy-action](https://github.com/JamesIves/github-pages-deploy-action/blob/14faa03ac996141518439836d2c8d7b6552d20f9/README.md#L12),
  [burnett01/rsync-deployments](https://github.com/Burnett01/rsync-deployments/blob/a45ed8d36c227d1148d4c794d57a22962e1783c2/README.md#L9),
  [Azure/webapps-deploy](https://github.com/Azure/webapps-deploy/blob/e866d9a3c2e30132f7908b9b54aec2c62fa32eeb/README.md#L1),
  [aws-actions/amazon-ecs-deploy-task-definition](https://github.com/aws-actions/amazon-ecs-deploy-task-definition/blob/9063232df05ea8445e5f7a43715a5e9b8a5cfa9f/README.md#L3), or
  [google-github-actions/deploy-cloudrun](https://github.com/google-github-actions/deploy-cloudrun/blob/2028e2d7d30a78c6910e0632e48dd561b064884d/README.md#L3);
- runs [cloudflare/wrangler-action](https://github.com/cloudflare/wrangler-action/blob/a17640ae5ec0d99c8c75e908aa69f5519037cd4e/action.yml#L39)
  with no `command` input, which defaults to `deploy`, or with a `command` line that starts with `deploy`,
  `pages deploy`, or `versions deploy`. A `command` given as an expression is not reported;
- runs `terraform apply`
  ([apply.go:349](https://github.com/hashicorp/terraform/blob/ff79b3b490ca06ec4acc0003212f46a0e89c9008/internal/command/apply.go#L349))
  or `sam deploy`
  ([README.md:19](https://github.com/aws/aws-sam-cli/blob/6972d3322e7403504d124922ee24a1caebd1528f/README.md#L19));
- runs `kubectl apply`, `kubectl replace`, or `kubectl patch`
  ([apply](https://github.com/kubernetes/website/blob/db16f4268e7f4f21187b5087f72396daef6517a6/content/en/docs/reference/kubectl/generated/kubectl_apply/_index.md#L7),
  [replace](https://github.com/kubernetes/website/blob/db16f4268e7f4f21187b5087f72396daef6517a6/content/en/docs/reference/kubectl/generated/kubectl_replace/_index.md#L7),
  [patch](https://github.com/kubernetes/website/blob/db16f4268e7f4f21187b5087f72396daef6517a6/content/en/docs/reference/kubectl/generated/kubectl_patch/_index.md#L7)),
  or `helm install` or `helm upgrade`
  ([install.go:140](https://github.com/helm/helm/blob/271f54b908259b3d20a242bba8b42be140c40f96/pkg/cmd/install.go#L140),
  [upgrade.go:94](https://github.com/helm/helm/blob/271f54b908259b3d20a242bba8b42be140c40f96/pkg/cmd/upgrade.go#L94)),
  but only when the job shows that it reaches a cluster. The file shows that when the job reads a secret other than
  `GITHUB_TOKEN` (in the job's or the workflow's `env`), runs a cloud login step
  ([aws-actions/configure-aws-credentials](https://github.com/aws-actions/configure-aws-credentials/blob/7067e14cce816143cef8498d01876405ca59e3e9/README.md#L3),
  [Azure/login](https://github.com/Azure/login/blob/7f7048979302ef0829a53eab6b6c9a8705fcdc0d/README.md#L1),
  or [google-github-actions/auth](https://github.com/google-github-actions/auth/blob/9f7340860df7cdfaba9f643d21e26ff0024a5e77/README.md#L3)),
  has `id-token: write`, or runs on a self-hosted runner. A cluster that the file does not name is not reported.

**What the rule cannot see.** Required reviewers belong to the environment's settings, which the workflow does not show.
The rule reports the missing name only, so a named environment without reviewers passes. [GitHub's required
reviewers](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/actions/reference/workflows-and-actions/deployments-and-environments.md#L24-L28)
hold a job only for an environment that the job names.

**What the rule does not report.**

- A job that only `pull_request` starts. Such a job deploys previews, not what users reach.
- `kubectl` and `helm` commands with `--dry-run`, which print the change and make none ([kubectl
  apply](https://github.com/kubernetes/website/blob/db16f4268e7f4f21187b5087f72396daef6517a6/content/en/docs/reference/kubectl/generated/kubectl_apply/_index.md#L91),
  [upgrade.go:80](https://github.com/helm/helm/blob/271f54b908259b3d20a242bba8b42be140c40f96/pkg/cmd/upgrade.go#L80)).
- `kubectl` and `helm` commands in a job that makes its own cluster. The file shows that when the job runs `kind`,
  `minikube`, `k3d`, `k3s`, or `microk8s`, uses an action with one of these words in its name, such as
  [helm/kind-action](https://github.com/helm/kind-action/blob/869f47e743e2c356d4cc1bcf1112159a47537257/README.md#L5) or
  [medyagh/setup-minikube](https://github.com/medyagh/setup-minikube/blob/60f8dfa26cc1764ba28b76c6b325e107124c6b7b/README.md#L10),
  or runs `eksctl create cluster`, `gcloud container clusters create`, or `az aks create`. A cluster that a Makefile or
  another script makes is not seen, so that job is reported. Other deploy commands in the job still count: `terraform
  apply` is reported there.
- A job that calls a reusable workflow. It has no steps, so the called workflow is checked in its own file.

A staging deploy from a `push` job is reported too: the rule cannot tell staging from production, so give staging an
`environment` as well.

**What the rule does not know.** Deploy commands that the list above does not name, such as `gcloud`, `az`, `fly`, and
`firebase`, are not reported. Cluster access that the file does not show, such as a kubeconfig that a script fetches
from outside the workflow, is not seen. The lists hold only tools whose documentation this rule was checked against.

**Why it matters.** OWASP asks for approval before production deployments ([line
182](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L182))
and for limits on who can trigger them ([CICD-SEC-1, line
42](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-01-Insufficient-Flow-Control-Mechanisms.md?plain=1#L42)).
A deploy job without an environment has no approval step that the workflow can point to.

**Example.**

```yaml
name: Deploy
on:
  push:
    branches: [main]
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
    env:
      KUBECONFIG_DATA: ${{ secrets.KUBECONFIG }}
    steps:
      - run: kubectl apply -f prod.yml
```

```text
warning[unprotected-deployment]: job deploys with `kubectl apply` and has no `environment`, so no protection rule can hold the deployment
  --> .github/workflows/deploy.yml:7:3
   |
 7 |   deploy:
   |   ^^^^^^ job `deploy`
   |
   = help: Jobs that deploy must name an environment, so its protection rules can hold the deployment.
   = note: taxonomy tag `repo-org-settings`
```

Compliant: the same job with `environment: production`, and required reviewers set on the `production` environment in
the repository's settings.

**How to fix.** Add `environment: production` to the job, then set its required reviewers in the repository's settings.
`--fix` does not add it, because only the repository's owners know which environment is production. To ignore a finding,
see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#unprotected-deployment).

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
