# Published standards

Which recommendation of a published standard each rule checks. Read it to see what a clean report means, and what it
does not. GitHub's own documentation is mapped in [What GitHub's documentation asks](github-guidance.md).

Only recommendations that a workflow, an action, or a file of the repository can show are listed. The standards also
cover people, processes, and platform settings, which crosgha cannot see. Of the 96 rows below, 4 are covered, 61 are
covered partly (the text in parentheses is the limit), and 31 are not checked. Links open the line of the standard at
the version read on 3 December 2026; CIS controls are cited by number.

Covered means that a rule looks for what the standard asks. A rule recognizes the forms described under its
[catalog](rules.md) entry, so a clean report is not proof of compliance: a checksum command counts as verification
whatever it checks, and a scanner counts whatever its settings are. Rules that query the GitHub API
([online rules](configuration.md#online-rules)) run only with a token.

## OWASP Top 10 CI/CD Security Risks

| Control | Recommendation | crosgha |
|---|---|---|
| [CICD-SEC-1](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-01-Insufficient-Flow-Control-Mechanisms.md?plain=1#L41) | Limit auto-merge rules, and make sure they cannot be bypassed. | [`unchecked-auto-merge`](rule-examples.md#unchecked-auto-merge) (partly: a merge is reported unless the job checks the pull request author, or the job opens its own pull request; branch protection and script-level checks are not read) |
| [CICD-SEC-1](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-01-Insufficient-Flow-Control-Mechanisms.md?plain=1#L42) | Keep accounts from triggering production deployments without approval. | [`unprotected-deployment`](rule-examples.md#unprotected-deployment) (partly: a deploy job must name an `environment`; whether it has required reviewers is not in the workflow) |
| [CICD-SEC-3](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-03-Dependency-Chain-Abuse.md?plain=1#L51) | Pin package versions instead of pulling the latest one. | [`unpinned-package`](rule-examples.md#unpinned-package) (lock files and package manifests are not read) |
| [CICD-SEC-3](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-03-Dependency-Chain-Abuse.md?plain=1#L56) | Run install scripts without access to secrets. | not decidable from the files: whether an install runs third-party code depends on the dependencies a lock file resolves, which the workflow does not show |
| [CICD-SEC-4](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-04-Poisoned-Pipeline-Execution.md?plain=1#L192) | Run unreviewed code on isolated nodes. | [`self-hosted-runner`](rule-examples.md#self-hosted-runner) (only workflows with triggers an outsider can start) |
| [CICD-SEC-4](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-04-Poisoned-Pipeline-Execution.md?plain=1#L197) | Give each pipeline only the credentials it needs. | [`secrets-exposure`](rule-examples.md#secrets-exposure), [`excessive-permissions`](rule-examples.md#excessive-permissions) (only workflow-level secrets, bulk reads of `secrets`, and broad tokens) |
| [CICD-SEC-5](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-05-Insufficient-PBAC.md?plain=1#L44) | Give each pipeline and step only the secrets it needs. | [`secrets-exposure`](rule-examples.md#secrets-exposure), [`secrets-inherit`](rule-examples.md#secrets-inherit) (workflow-level secrets, bulk reads, and `secrets: inherit`) |
| [CICD-SEC-5](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-05-Insufficient-PBAC.md?plain=1#L49) | Do not give build nodes unlimited access to the internet. | [`runtime-monitoring`](rule-examples.md#runtime-monitoring) (requires harden-runner, not a blocking egress policy) |
| [CICD-SEC-6](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-06-Insufficient-Credential-Hygiene.md?plain=1#L45) | Prefer temporary credentials over static ones. | [`long-lived-cloud-keys`](rule-examples.md#long-lived-cloud-keys) (a cloud login whose key is read from `secrets`; `pedantic` persona) |
| [CICD-SEC-6](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-06-Insufficient-Credential-Hygiene.md?plain=1#L47) | Detect secrets pushed to the repository. | [`hardcoded-credentials`](rule-examples.md#hardcoded-credentials) (only workflow and action files; no rule asks for a secret scanner) |
| [CICD-SEC-6](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-06-Insufficient-Credential-Hygiene.md?plain=1#L49) | Keep secrets out of the console output. | [`secrets-exposure`](rule-examples.md#secrets-exposure) (`echo` and `printf` that print a secret; not `cat`, other commands, or a transformed copy of a secret) |
| [CICD-SEC-7](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-07-Insecure-System-Configuration.md?plain=1#L41) | Check components for known vulnerabilities and update them. | [`known-vulnerable-action`](rule-examples.md#known-vulnerable-action), [`outdated-action`](rule-examples.md#outdated-action) (referenced actions only) |
| [CICD-SEC-8](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-08-Ungoverned-Usage-of-3rd-Party-Services.md?plain=1#L46) | Vet third parties before they get access. | [`forbidden-action`](rule-examples.md#forbidden-action) (only the allow or deny list the config sets) |
| [CICD-SEC-9](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-09-Improper-Artifact-Integrity-Validation.md?plain=1#L33) | Sign and verify code and artifacts. | not checked: no rule checks signing or attestation |
| [CICD-SEC-9](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-09-Improper-Artifact-Integrity-Validation.md?plain=1#L35) | Compare the hash of a third-party resource before using it. | [`unverified-remote-script`](rule-examples.md#unverified-remote-script) (downloads that a script runs; other downloads are not read) |

## OWASP GitHub Actions Security Cheat Sheet

| Control | Recommendation | crosgha |
|---|---|---|
| [line 50](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L50) | Make the default `GITHUB_TOKEN` read-only in the repository settings. | [`repo-org-settings`](rule-examples.md#repo-org-settings) (needs a token with Administration read access) |
| [line 32](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L32) | Scan the workflows with CodeQL. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a `github/codeql-action/analyze` step, not for `language: actions`) |
| [line 56](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L56) | Monitor and restrict egress from GitHub-hosted runners. | [`runtime-monitoring`](rule-examples.md#runtime-monitoring) (requires harden-runner, not a blocking egress policy) |
| [line 62](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L62) | Do not use self-hosted runners in public repositories. | [`self-hosted-runner`](rule-examples.md#self-hosted-runner) (only workflows with triggers an outsider can start) |
| [line 95](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L95) | Turn caching off in release and publishing workflows. | [`cache-poisoning`](rule-examples.md#cache-poisoning) (the release builds the rule recognizes) |
| [line 103](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L103) | Limit the tools of AI assistants that outsiders can reach. | [`llm-prompt-injection`](rule-examples.md#llm-prompt-injection) (reports untrusted input and triggers, not the tools the agent may use) |
| [line 115](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L115) | Avoid `pull_request_target`. | [`dangerous-trigger`](rule-examples.md#dangerous-trigger) |
| [line 118](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L118) | Never check out and run untrusted code in those workflows. | [`pwn-request`](rule-examples.md#pwn-request) (the checkout forms the rule recognizes) |
| [line 125](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L125) | Verify artifacts of other workflows before using them. | [`artifact-poisoning`](rule-examples.md#artifact-poisoning) (reports where recognized download actions extract on `workflow_run`, not missing verification) |
| [line 136](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L136) | Check the actor before acting on `issue_comment`. | [`unchecked-comment-actor`](rule-examples.md#unchecked-comment-actor) (reports a job with secrets or write access and no check of the commenter; it sees that a check is present, not that it is correct) |
| [line 137](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L137) | Check out only a trusted commit SHA on `issue_comment`. | [`pwn-request`](rule-examples.md#pwn-request) (a SHA taken from a step output is not checked) |
| [line 141](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L141) | Check the actor who applies a label that starts a workflow. | [`unchecked-label-actor`](rule-examples.md#unchecked-label-actor) (reports a job of a label-only `pull_request_target` with secrets or write access and no check of the labeler; it sees that a check is present, not that it is correct) |
| [line 146](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L146) | Check out only immutable references. | not checked: no rule requires a SHA in the `ref` of actions/checkout |
| [line 157](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L157) | Pin actions and reusable workflows to a commit SHA. | [`unpinned-action`](rule-examples.md#unpinned-action) |
| [line 159](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L159) | Check that the commit belongs to the action's repository. | [`impostor-commit`](rule-examples.md#impostor-commit) (the default branch and tags only) |
| [line 164](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L164) | Or use a workflow dependency lockfile. | not checked: no rule reads `.github/workflows/actions.lock` |
| [line 173](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L173) | Update actions automatically. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a Dependabot or Renovate file) |
| [line 174](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L174) | Delay the adoption of new releases. | [`missing-release-cooldown`](rule-examples.md#missing-release-cooldown) (Dependabot only) |
| [line 178](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L178) | Set `permissions: {}` for the workflow and grant scopes per job. | [`missing-permissions-block`](rule-examples.md#missing-permissions-block), [`workflow-level-permissions`](rule-examples.md#workflow-level-permissions) (a workflow-level block other than `{}` is accepted by the first rule) |
| [line 182](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L182) | Require approval for deployments to production. | [`unprotected-deployment`](rule-examples.md#unprotected-deployment) (partly: a deploy job must name an `environment`; whether it has required reviewers is not in the workflow) |
| [line 187](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L187) | Never expand a context into `run` or similar code. | [`script-injection`](rule-examples.md#script-injection) (only contexts an outsider controls); [`workflow-input-injection`](rule-examples.md#workflow-input-injection) (string inputs of `workflow_dispatch` and `workflow_call`, at the pedantic persona) |
| [line 194](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L194) | Replace static credentials with OIDC. | [`long-lived-cloud-keys`](rule-examples.md#long-lived-cloud-keys) (a cloud login whose key is read from `secrets`; `pedantic` persona) |
| [line 203](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L203) | Pass secrets to the step, not to the job. | [`job-level-secrets`](rule-examples.md#job-level-secrets) (a named secret in the `env` of a job with more than one step; `auditor` persona) |
| [line 204](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L204) | Prefer environment-level secrets. | not decidable from the files: the workflow does not show whether `secrets.NAME` is a repository or an environment secret |
| [line 209](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L209) | Pass a reusable workflow only the secrets it needs. | [`secrets-inherit`](rule-examples.md#secrets-inherit) (reports `secrets: inherit`, not unneeded secrets) |
| [line 214](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L214) | Mask sensitive values that are not secrets. | not decidable from the files: a sensitive value that is not a secret is not visible in the text, and a value computed at run time is unknown |
| [line 219](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L219) | Scan for secrets in pre-commit and in pull requests. | not checked: no rule looks for a secret scanner |
| [line 227](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L227) | Set `persist-credentials: false` on checkout. | [`persist-credentials`](rule-examples.md#persist-credentials) |

## OWASP CI/CD Security Cheat Sheet

| Control | Recommendation | crosgha |
|---|---|---|
| [line 68](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L68) | Do not run steps in a `--privileged` container. | [`privileged-container`](rule-examples.md#privileged-container) (`--privileged` in `options`; partly: no check of `docker run` in a script) |
| [line 80](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L80) | Never hardcode a secret. | [`hardcoded-credentials`](rule-examples.md#hardcoded-credentials) (token formats and container passwords) |
| [line 112](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L112) | Pin versions, check integrity, and enforce the lock file. | [`unpinned-package`](rule-examples.md#unpinned-package), [`unfrozen-install`](rule-examples.md#unfrozen-install), [`unverified-remote-script`](rule-examples.md#unverified-remote-script) (`unfrozen-install` checks installs of npm, pnpm, Bun, uv, and pipenv, and never reads the lock file itself) |
| [line 133](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L133) | Sign code and artifacts, for example with Sigstore. | not checked: no rule checks signing or attestation |

## SLSA (working draft)

| Control | Recommendation | crosgha |
|---|---|---|
| [Distribute provenance](https://github.com/slsa-framework/slsa/blob/0431197c0e55240cfe0f8606a55929bfcedb813a/spec/build-requirements.md?plain=1#L120) | Distribute provenance to the consumers of the artifact. | not checked: no rule checks signing or attestation |
| [Provenance exists](https://github.com/slsa-framework/slsa/blob/0431197c0e55240cfe0f8606a55929bfcedb813a/spec/build-requirements.md?plain=1#L164) | Generate provenance that identifies the artifact by digest. | not checked: no rule checks signing or attestation |
| [Poison the build cache](https://github.com/slsa-framework/slsa/blob/0431197c0e55240cfe0f8606a55929bfcedb813a/spec/threats.md?plain=1#L576) | Isolate build caches between builds. | [`cache-poisoning`](rule-examples.md#cache-poisoning) (the cache modes and saves the rule recognizes) |
| [Use a compromised build tool](https://github.com/slsa-framework/slsa/blob/0431197c0e55240cfe0f8606a55929bfcedb813a/spec/threats.md?plain=1#L1115) | Verify build tools before using them. | [`unverified-remote-script`](rule-examples.md#unverified-remote-script) (downloads that a script runs) |

## OpenSSF Scorecard

| Control | Recommendation | crosgha |
|---|---|---|
| [Dangerous-Workflow](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L294) | Do not check out untrusted code in a privileged trigger. | [`pwn-request`](rule-examples.md#pwn-request) |
| [Dangerous-Workflow](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L302) | Do not expand untrusted contexts into scripts. | [`script-injection`](rule-examples.md#script-injection) (expansions into `run` and github-script) |
| [Dependency-Update-Tool](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L320) | Use a dependency update tool. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a Dependabot or Renovate file) |
| [Pinned-Dependencies](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L528) | Pin the actions and images of build workflows by hash. | [`unpinned-action`](rule-examples.md#unpinned-action) (`uses` lines and container images, not commands in `run`) |
| [Pinned-Dependencies](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L526) | Commit lock files. | not checked: no rule checks lock files |
| [Pinned-Dependencies](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L527) | Pin Dockerfile dependencies by hash. | not checked: no rule reads Dockerfiles |
| [SAST](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L556) | Run CodeQL in CI. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a `github/codeql-action/analyze` step) |
| [SBOM](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L562) | Keep an SBOM. | not checked: no rule checks for one |
| [Security-Policy](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L626) | Keep a `SECURITY.md`. | not checked: no rule checks for one |
| [Signed-Releases](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L634) | Sign release artifacts. | not checked: no rule checks signing or attestation |
| [Token-Permissions](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L702) | Grant write scopes per job, and only the ones needed. | [`excessive-permissions`](rule-examples.md#excessive-permissions), [`workflow-level-permissions`](rule-examples.md#workflow-level-permissions) (does not know which scopes a job needs) |
| [Vulnerabilities](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md?plain=1#L717) | Update vulnerable dependencies. | [`known-vulnerable-action`](rule-examples.md#known-vulnerable-action) (referenced actions only) |

## OpenSSF OSPS Baseline

| Control | Recommendation | crosgha |
|---|---|---|
| [OSPS-AC-04.01](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-AC.yaml#L106) | Default a task without permissions to the lowest ones. | [`repo-org-settings`](rule-examples.md#repo-org-settings), [`missing-permissions-block`](rule-examples.md#missing-permissions-block) (the repository setting needs a token with Administration read access) |
| [OSPS-AC-04.02](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-AC.yaml#L119) | Give each CI job the least privilege. | [`excessive-permissions`](rule-examples.md#excessive-permissions), [`workflow-level-permissions`](rule-examples.md#workflow-level-permissions) (does not know which scopes a job needs) |
| [OSPS-BR-01.01](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L25) | Sanitize untrusted metadata before a pipeline uses it. | [`script-injection`](rule-examples.md#script-injection) (expansions into `run` and github-script) |
| [OSPS-BR-01.03](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L47) | Keep untrusted code away from privileged credentials. | [`pwn-request`](rule-examples.md#pwn-request) (the checkout forms the rule recognizes) |
| [OSPS-BR-01.04](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L59) | Sanitize the input of trusted collaborators too. | not checked: `inputs` of `workflow_dispatch` and `workflow_call` are trusted in workflows |
| [OSPS-BR-06.01](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L197) | Sign releases, or list their hashes in a signed manifest. | not checked: no rule checks signing or attestation |
| [OSPS-BR-07.01](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L219) | Keep unencrypted secrets out of the repository. | [`hardcoded-credentials`](rule-examples.md#hardcoded-credentials) (workflow and action files only) |
| [OSPS-QA-02.02](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-QA.yaml#L74) | Ship an SBOM with compiled releases. | not checked: no rule checks for one |
| [OSPS-VM-05.03](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-VM.yaml#L164) | Check every change for malicious or vulnerable dependencies. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for an `actions/dependency-review-action` step) |
| [OSPS-VM-06.02](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-VM.yaml#L205) | Check every change with static analysis. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a `github/codeql-action/analyze` step) |

## OpenSSF S2C2F

| Control | Recommendation | crosgha |
|---|---|---|
| [ING-3](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L312) | Block known malicious components with a deny list. | [`forbidden-action`](rule-examples.md#forbidden-action) (actions only) |
| [SCA-1](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L314) | Scan components for known vulnerabilities. | [`known-vulnerable-action`](rule-examples.md#known-vulnerable-action) (actions only) |
| [SCA-2](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L315) | Scan components for licenses. | not checked: no rule looks for a license scanner |
| [SCA-3](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L316) | Do not depend on end-of-life software. | [`archived-action`](rule-examples.md#archived-action), [`retired-runtime`](rule-examples.md#retired-runtime) (actions and their runtimes) |
| [UPD-2](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L322) | Enable automated updates. | [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (only looks for a Dependabot or Renovate file) |
| [AUD-1](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L324) | Trace a component back to its repository. | [`impostor-commit`](rule-examples.md#impostor-commit) (actions pinned by SHA) |
| [AUD-3](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L326) | Validate the signature or hash of each component. | [`unverified-remote-script`](rule-examples.md#unverified-remote-script), [`unpinned-action`](rule-examples.md#unpinned-action) (actions, images, and downloads that a script runs) |
| [ENF-1](https://github.com/ossf/s2c2f/blob/d0f0a7fbbc6cc6cb6a248cbc9e98c3d8cf3b189a/specification/framework.md?plain=1#L328) | Pin versions and lock the sources of packages. | [`unpinned-package`](rule-examples.md#unpinned-package) (lock files and files such as `.npmrc` are not read) |

## CIS Software Supply Chain Security Guide v1.0

Numbers refer to the [guide's PDF](https://github.com/aquasecurity/chain-bench/blob/936b65a3576ed5f1bc99bef5d9e7ec513a352de3/docs/CIS-Software-Supply-Chain-Security-Guide-v1.0.pdf).

| Control | Recommendation | crosgha |
|---|---|---|
| 1.1.6 | Set code owners for sensitive code and configuration. | not checked: no rule reads `CODEOWNERS` |
| 1.2.1 | Keep a `SECURITY.md` in public repositories. | not checked: no rule checks for one |
| 2.2.5 | Enforce runtime security on build workers. | [`runtime-monitoring`](rule-examples.md#runtime-monitoring) (harden-runner only) |
| 2.3.5 | Minimize who can trigger a build. | [`dangerous-trigger`](rule-examples.md#dangerous-trigger) (the two privileged triggers) |
| 2.3.6 | Scan pipelines for misconfigurations. | not checked: no rule looks for a workflow scanner; crosgha is one |
| 2.3.7 | Scan pipelines for vulnerabilities. | [`known-vulnerable-action`](rule-examples.md#known-vulnerable-action) (referenced actions only) |
| 2.3.8 | Scan pipeline files for sensitive data. | [`hardcoded-credentials`](rule-examples.md#hardcoded-credentials) (token formats and container passwords) |
| 2.4.1 | Sign release artifacts. | not checked: no rule checks signing or attestation |
| 2.4.2 | Lock the external dependencies of the build. | [`unpinned-action`](rule-examples.md#unpinned-action), [`unpinned-package`](rule-examples.md#unpinned-package) (lock files are not read) |
| 2.4.3 | Validate dependencies before use. | [`unverified-remote-script`](rule-examples.md#unverified-remote-script), [`impostor-commit`](rule-examples.md#impostor-commit) (downloads that a script runs, and actions) |
| 2.4.5 | Produce an SBOM. | not checked: no rule checks for one |
| 2.4.6 | Sign the SBOM. | not checked: no rule checks signing or attestation |
| 3.1.7 | Pin dependencies to a verified version. | [`unpinned-action`](rule-examples.md#unpinned-action), [`unpinned-package`](rule-examples.md#unpinned-package) (package manifests are not read) |
| 3.1.8 | Use packages that are more than 60 days old. | [`missing-release-cooldown`](rule-examples.md#missing-release-cooldown) (Dependabot only; the default minimum is 7 days) |
| 3.2.2 | Scan packages for known vulnerabilities. | [`known-vulnerable-action`](rule-examples.md#known-vulnerable-action), [`missing-security-tooling`](rule-examples.md#missing-security-tooling) (actions, and the presence of a scanner) |
