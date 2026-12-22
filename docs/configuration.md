# Configuration

## Personas

Rules are grouped by sensitivity, with zizmor's persona names. Each persona includes the ones above it. zizmor's
`--pedantic` is accepted as an alias for `--persona pedantic`.

| Persona | Adds |
|---|---|
| `regular` (default) | High-signal security findings. |
| `pedantic` | Code smells and hardening policies (pinning, timeouts, permissions blocks, triggers). |
| `auditor` | Heuristics that are likely to include false positives (complexity, readability, runtime monitoring). |

## Online rules

Rules with scope `online` in the [rule table](rules.md) query the GitHub API, and so does `repo-org-settings`.
`missing-security-tooling` runs without the API, but asks it, when it can, about GitHub's secret scanning and the
`SECURITY.md` of the owner's `.github` repository.

- Online rules run whenever a token is available (`--gh-token`, `GH_TOKEN`, or `GITHUB_TOKEN`), unless `--offline` or
  `--no-online-audits` is set.
- On GitHub Enterprise Server, pass `--gh-hostname` (or `GH_HOST`). It also turns off the checks that describe
  github.com: retired runner images and shut-down action versions in `removed-feature`, and `retired-runtime` (in
  workflow steps and in action files).
- `repo-org-settings` also needs a token with the Administration (read) repository permission, and, for local inputs,
  `--repository owner/name` (or `GITHUB_REPOSITORY`); a remote input checks its own repository. `GITHUB_TOKEN` cannot
  have that permission, so in Actions the rule is usually skipped with a warning.
- Without the API, `archived-action` still reports the archived actions of the `actions` and `actions-rs` organizations
  from a built-in list.
- Actions of other repositories are read and checked only with `--follow-actions`, which also needs a token
  ([usage](usage.md#actions-from-other-repositories)). Online rules do not run on those files.

## Config file

crosgha reads `crosgha.yml` or an existing `zizmor.yml`, found for each input the way zizmor finds its config, or the
file `--config` names for every input (also `CROSGHA_CONFIG` or `ZIZMOR_CONFIG`; an empty value counts as unset).
Discovery starts at the repository root when the input is the root, `.github`, `.github/workflows`, or a workflow in
it, and walks up to the Git root. In each directory, `.github/crosgha.yml` wins over `crosgha.yml`, then
`.github/zizmor.yml`, then `zizmor.yml`; `.yaml` is accepted after `.yml`. A [remote
repository](usage.md#remote-repositories) (`owner/repo@ref`) is searched the same way at its root only, at the scanned
commit, as zizmor reads `.github/zizmor.yml` or `zizmor.yml` from the root of a remote repository. `--no-config` skips
both. Keys may use crosgha's or
zizmor's rule names. Unknown settings keys, wrong value types, and unknown severities are config errors (exit 2). A
`rules.<id>` matching no crosgha rule or equivalent (a typo, or a zizmor rule crosgha lacks) is ignored with a stderr
warning that names it, so zizmor files keep working.

| Key | Effect |
|---|---|
| `rules.<id>.disable` | Turns the rule off. |
| `rules.<id>.ignore` | Ignores findings in `file.yml` or at `file.yml:line`. |
| `rules.<id>.remap.severity` | Changes the rule's severity. |
| `rules.<id>.config` | Rule options, listed below. A `config` block that no crosgha rule reads produces a warning. |

| Option | Rule |
|---|---|
| `unpinned-uses.config.policies` (`pattern: hash-pin \| ref-pin \| any`) | `unpinned-action` |
| `forbidden-uses.config.allow` or `.deny` (repository patterns) | `forbidden-action` |
| `known-vulnerable-actions.config.allow` (advisory IDs) | `known-vulnerable-action` |
| `dependabot-cooldown.config.days` (default 7) | `missing-release-cooldown` |
| `self-hosted-runner.config.labels` (custom runner labels, `*` wildcards) | `self-hosted-runner` |

## Ignoring findings

- Inline: `# crosgha: ignore[rule]` anywhere in the finding's YAML span. `# zizmor: ignore[...]` works too, with zizmor's
  rule names.
- Partial IDs: some zizmor and ghlint IDs name part of a crosgha rule. `unpinned-uses` and `unpinned-images` split
  `unpinned-action`; `bot-conditions` and `unsound-condition` split `unsafe-if-condition`. ghlint's `DoubleCurlyIf` names
  two parts: the condition mixed with text in `unsafe-if-condition` and the bare condition in `readability`. Each of
  ghlint's four `FailFast...` IDs names one action in `error-suppression`, and none names `continue-on-error`.
  `MissingGhToken`, `MissingGhHost`, and `MissingGhRepo` each name one part of `gh-cli-environment`. `TooManySteps`
  and `TooManyJobs` each name one part of `complex-job`, and neither names long scripts or conditions. Every ghlint ID
  of `readability` and `redundant-setting` names one part of that rule. Ignoring or disabling such an ID affects only
  those parts.
- Actions of other repositories (`--follow-actions`): comments inside them are not honored. An inline ignore on the
  scanned `uses:` line, or a config `ignore` entry for that file and line, covers every finding the line pulls in. A
  finding another scanned line also reaches stays reported through that line.
- `--no-ignores` reports everything, including findings that comments or the config ignore.

## Severity

`--min-severity` hides findings below a threshold on zizmor's scale: `informational` and `low` map to `note`, `medium`
to `warning`, and `high` to `error`. It hides a finding; it does not change the rule it comes from.
`--fail-on any|note|warning|error|none` (default `any`) sets which findings make the run fail.

## Coming from zizmor

`--min-confidence` is accepted and changes nothing, since findings carry no confidence level. The exit statuses are 0,
1, and 2 instead of zizmor's 11–14 ([Output and exit status](output.md)).
