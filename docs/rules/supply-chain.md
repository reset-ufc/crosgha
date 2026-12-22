# Supply chain

These rules follow the code a workflow pulls in before it runs: which package version, which downloaded script,
which action, which commit, and which action repository. Seven read one file, five ask the GitHub API, and one reads
the Dependabot config next to the workflows. None of them has a fix.

## `unpinned-package`

Tools installed in run steps must name an exact version.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | pedantic | workflow | none | zizmor: `adhoc-packages`, `unpinned-tools` |

**What it reports.** It reads every `run` step and reports the first command that installs or runs a package without an
exact version. `pip`, `pip3`, `pipx`, and `uv pip install` need `==`; `uv tool install` needs `==` or a `name@version`
other than `@latest`; `npm`, `pnpm`, and `yarn global add` need `major.minor.patch` after `@`, so `@1`, `@1.x`,
`@^1.2.0`, `@*`, `@next`, and `@latest` all fail; `go install` needs `vX.Y.Z` or at least seven hexadecimal digits;
conda, mamba, and micromamba need `=` and a `<` or `>` range fails; `cargo install` and `gem install` need their version
option or `name@version` / `name:version`. Download-and-run commands follow their package manager:
`go run module@version` like `go install`; `npx`, `pnpm dlx`, and `pnpx` like npm; `uvx` and `uv tool run` like
`uv tool install`; and `pipx run` through `--spec`. `go run` without `@version` is not reported, because it builds from
the module that `go.sum` pins. A bare `npx eslint` may run the project's own locked binary, so `npx` is reported only
with an explicit moving version such as `@latest` or `@9`; only the package operand counts, never the arguments passed
to the tool. Local paths, URLs, archives, shell variables, and `${{ }}` operands are skipped, and
`npm install` with no package name is checked by [`unfrozen-install`](#unfrozen-install); `npm ci` lists nothing.
At most one finding is reported per step
([`src/rules/supply_chain.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/supply_chain.rs)).

**Why it matters.** An install without a version takes whatever the registry serves at run time, so a compromised
release runs in the job without a change to the workflow. Khatami et al.
([SCAM 2024](https://azaidman.github.io/publications/khatamiSCAM2024b.pdf)) list it as KZ-20 "Specify package versions",
and zizmor's [`adhoc-packages` and `unpinned-tools`](https://docs.zizmor.sh/audits/) audits cover the same practice.

**Example.**

```yaml
name: Tools
on:
  push:
    branches: [main]
concurrency:
  group: tools-${{ github.ref }}
permissions: {}
jobs:
  tools:
    name: Install tools
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Install TypeScript
        shell: bash
        run: npm install -g typescript
```

```text
warning[unpinned-package]: `npm install -g typescript` fetches a package without an exact version
  --> .github/workflows/example.yml:16:9
   |
16 |         run: npm install -g typescript
   |         ^^^ job `tools`, step 1
   |
   = help: Tools installed in run steps must name an exact version.
   = note: same as zizmor: adhoc-packages, unpinned-tools

Checked 1 workflow file: 2 findings (1 warning, 1 note).
```

Compliant:

```yaml
name: Tools
on:
  push:
    branches: [main]
concurrency:
  group: tools-${{ github.ref }}
permissions: {}
jobs:
  tools:
    name: Install tools
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Install TypeScript
        shell: bash
        run: npm install -g typescript@5.6.2
```

**How to fix.** Add the exact version the registry publishes, in the syntax of that ecosystem (`typescript@5.6.2`,
`requests==2.32.3`, `ruff@0.6.0`, `cargo-deny --version 0.16.1`). A lockfile installed with `pip install -r`,
`npm ci`, or `micromamba install --file` is already exact and is not reported. `--fix` does not rewrite it. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#unpinned-package).

## `unfrozen-install`

Installs in run steps must fail on a lock file that does not match the manifest, not accept it.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | pedantic | workflow | none | none |

**What it reports.** It reads every `run` step and reports the first plain install whose manager accepts a lock file
that does not match its manifest. A plain install names nothing to install: no package, path, tarball, or variable. It
is not global (`-g`) and not update-only (`--package-lock-only`, `--lockfile-only`). The message names the frozen
command that fails instead:

- `npm install`, and the aliases that npm maps to `install` (`npm i`, `npm add`, `npm isntall`, and the others in [`cmd-list.js`](https://github.com/npm/cli/blob/a5fec08348add7e75fa2498e6a9efe608b20aa8b/lib/utils/cmd-list.js)). Frozen: `npm ci`.
- `pnpm install --no-frozen-lockfile` and `pnpm i --no-frozen-lockfile`. Frozen: `pnpm install --frozen-lockfile`. Plain `pnpm install` is not reported, see below.
- `bun install` and `bun i`, without `--frozen-lockfile`, `--production`, or another spelling of the two (`--immutable`, `--prod`, `-p`, `-P`). Frozen: `bun ci`.
- `uv sync`, without `--locked` or `--frozen`, and not frozen by `UV_LOCKED` or `UV_FROZEN`. Frozen: `uv sync --locked`.
- `pipenv install`, without `--deploy`, and with no `-r`, `--requirements`, or package. `--skip-lock` is reported too, because it bypasses the lock file. Frozen: `pipenv install --deploy`.

`--dry-run` and `--no-save` installs are reported too. They write no lock file, but they still accept a mismatched one.

**What the sources say.** npm: "If dependencies in the package lock do not match those in `package.json`, `npm ci` will
exit with an error, instead of updating the package lock"
([`npm-ci.md`](https://github.com/npm/cli/blob/a5fec08348add7e75fa2498e6a9efe608b20aa8b/docs/lib/content/commands/npm-ci.md)).
pnpm: "For CI: **true**, if a lockfile is present" is the default of `--frozen-lockfile`, and "To allow lockfile updates
in CI, run `pnpm install --no-frozen-lockfile`"
([`docs/cli/install.md`](https://github.com/pnpm/pnpm.io/blob/c5a55df1900e40db69d377efa85826c23915f2a7/docs/cli/install.md)).
Bun: "Bun doesn't turn on `--frozen-lockfile` in CI by itself", and `bun ci` is "equivalent to `bun install
--frozen-lockfile`"
([`docs/pm/cli/install.mdx`](https://github.com/oven-sh/bun/blob/17e422faab768e31eebbcbdb6902a9cf4fbd71c2/docs/pm/cli/install.mdx),
[`docs/guides/install/cicd.mdx`](https://github.com/oven-sh/bun/blob/17e422faab768e31eebbcbdb6902a9cf4fbd71c2/docs/guides/install/cicd.mdx)).
uv: locking and syncing are automatic, and `--locked` makes an out-of-date lock file an error
([`docs/concepts/projects/sync.md`](https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/docs/concepts/projects/sync.md)).
Its `locked` and `frozen` arguments read `UV_LOCKED` and `UV_FROZEN`
([`crates/uv-cli/src/lib.rs`](https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/crates/uv-cli/src/lib.rs)).
pipenv: `--deploy` aborts "if Pipfile.lock is out-of-date", and `pipenv sync` installs "without ever attempting to
re-lock" ([`docs/cli.md`](https://github.com/pypa/pipenv/blob/5e3485d7696f84ab3c302c95242ed7b977e77534/docs/cli.md),
[`docs/commands.md`](https://github.com/pypa/pipenv/blob/5e3485d7696f84ab3c302c95242ed7b977e77534/docs/commands.md)).
`--skip-lock` is "Install from Pipfile bypassing lock mechanisms"
([`pipenv/cli/options.py`](https://github.com/pypa/pipenv/blob/5e3485d7696f84ab3c302c95242ed7b977e77534/pipenv/cli/options.py)).

**Not reported.**

- Plain `pnpm install`: pnpm freezes by default in CI when a lock file is present.
- Plain `yarn install`: Yarn Berry sets `enableImmutableInstalls` to `isCI` ([`plugin-essentials/sources/index.ts`](https://github.com/yarnpkg/berry/blob/195744d1cae6ff97a12374f0d8c1694f6b7ef8a5/packages/plugin-essentials/sources/index.ts)). Yarn classic needs `--frozen-lockfile`, but the workflow does not show which Yarn runs, so no Yarn install is reported.
- Frozen installs: `npm ci` and npm's `install-clean` alias; `bun ci`, `--frozen-lockfile`, and `--production`; `uv sync --locked` and `--frozen`; `pipenv sync` and `--deploy`.
- Installs in a job that writes a lock file (see below).
- `cargo build` and other build commands without `--locked`. This rule does not check them.

**Jobs that write the lock file are skipped.** A job is skipped when a step runs `git commit` or `gh pr create`, uses
`peter-evans/create-pull-request`, `stefanzweifel/git-auto-commit-action`, or `EndBug/add-and-commit` (matched by owner
and name at any ref), or writes `UV_LOCKED` or `UV_FROZEN` to `GITHUB_ENV`. The first kind commits the lock file that
its own install wrote, so the install proves nothing about the file that was reviewed. The last kind sets the variable
for the later steps. This is a choice: a job that commits something unrelated is skipped too, which is
a missed case.

**Environment.** For `uv sync`, the rule reads `UV_LOCKED` and `UV_FROZEN` from the step, job, or workflow `env`, and the
most specific one wins. A value counts as set unless clap reads it as false: an empty value, `n`, `no`, `f`,
`false`, `off`, or `0`
([`str_to_bool.rs`](https://github.com/clap-rs/clap/blob/275db34ea9ac56b0f07bba784ab77a535bb492cc/clap_builder/src/util/str_to_bool.rs)).
An expression counts as set. npm has no setting that freezes `npm install`
([`lib/utils/config/definitions.js`](https://github.com/npm/cli/blob/a5fec08348add7e75fa2498e6a9efe608b20aa8b/lib/utils/config/definitions.js)).
The rule does not read `bunfig.toml`, so a Bun install is reported even when `frozenLockfile` in that file freezes it.

**What the rule cannot see.** It reads only the workflow file. It cannot tell whether the repository has a lock file, so
a finding does not show that one exists. It cannot see inside a script that a step runs, such as `node updator.js`.

**Why it matters.** A plain install accepts the lock file and changes it to match `package.json`, so the job builds
dependencies that nobody reviewed. The frozen command fails instead. OWASP asks to enforce the lock file in the pipeline
([CI/CD cheat
sheet](https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L112)).

**Example.**

```yaml
name: Build
on:
  push:
    branches: [main]
concurrency:
  group: build-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Install dependencies
        shell: bash
        run: npm install
```

Compliant:

```yaml
name: Build
on:
  push:
    branches: [main]
concurrency:
  group: build-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Install dependencies
        shell: bash
        run: npm ci
```

**How to fix.** Commit the lock file, then use the frozen command that the message names. The rule has no `--fix`. To
ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#unfrozen-install).

## `unverified-remote-script`

Downloaded scripts must not run before their integrity is checked.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | workflow | none | none |

**What it reports.** A `run` step is reported when a download reaches an interpreter that runs its standard input:
`curl … | sh`, `wget … | sudo bash`, `bash <(curl …)`, or `$(curl …)` inside `sh -c`, `bash -c`, or `eval`. It is
also reported when a file saved by `curl -o`, `curl -O`, or `wget -O` is later run by an interpreter, by `source` or
`.`, or as a path, and no `sha256sum`, `sha512sum`, `shasum`, `gpg`, `cosign`, or `minisign` ran first. Shell
comments are removed before the check, and a heredoc that a shell reads is treated as a script. A pipe into `jq`,
`python -c`, `perl -ne`, or `bash -c` feeds data to an argument and is not reported.

**Why it matters.** The server chooses the bytes at request time, so a compromised host or a swapped file executes with the
job's token. Poutine's `unverified_script_exec` and Semgrep's `curl-eval` check the same pattern.

**Example.**

```yaml
name: Install
on:
  push:
    branches: [main]
concurrency:
  group: install-${{ github.ref }}
permissions: {}
jobs:
  install:
    name: Install tool
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Run the installer
        shell: bash
        run: curl -fsSL https://example.com/install.sh | sh
```

```text
warning[unverified-remote-script]: downloaded script runs without an integrity check
  --> .github/workflows/example.yml:16:9
   |
16 |         run: curl -fsSL https://example.com/install.sh | sh
   |         ^^^ job `install`, step 1
   |
   = help: Downloaded scripts must not run before their integrity is checked.

Checked 1 workflow file: 2 findings (1 warning, 1 note).
```

Compliant:

```yaml
name: Install
on:
  push:
    branches: [main]
concurrency:
  group: install-${{ github.ref }}
permissions: {}
jobs:
  install:
    name: Install tool
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Run the installer
        shell: bash
        run: |
          curl -fsSLo install.sh https://example.com/install.sh
          sha256sum -c install.sh.sha256
          sh install.sh
```

**How to fix.** Save the download to a file, check it against a published digest or signature, and only then run it,
as above; the digest file must come from the same release, not from the same request as the script. `--fix` does not
rewrite it. To ignore a finding, see
[ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#unverified-remote-script).

## `unsigned-release`

Release assets uploaded by a workflow need a signature or an attestation in the same workflow.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | auditor | workflow | none | none |

**What it reports.** Each step that uploads release assets, when the workflow file has no signing step, no signature
file among the uploads, and no call that may sign. An upload is one of these:

- `softprops/action-gh-release` with a non-empty `files` input.
- `ncipollo/release-action` with a non-empty `artifacts` input.
- `actions/upload-release-asset` with its `asset_path` input.
- `svenstaro/upload-release-action` with its `file` input.
- A `run` step with `gh release create <tag> <file>...` or `gh release upload <tag> <file>...`. For `create`, one
  operand is not an upload, because it may be the tag.

A name that is nothing but a `${{ }}` expression does not count, because it proves no file. A name with text and an
expression, such as `dist/app-${{ github.ref_name }}.tar.gz`, counts. The finding sits on the step's `uses:` or `run:`
line, once per step.

**What counts as signing.** Anywhere in the file, in any job:

- A signature file among the names of an upload: `.asc`, `.minisig`, `.sig`, `.sign`, `.sigstore`, `.sigstore.json`, or
  `.intoto.jsonl`. Scorecard's Signed-Releases probe counts the first six, and its documentation adds `.intoto.jsonl`.
  This applies to every publisher, including a name with `${{ }}` before the extension.
- An action: `actions/attest`, `actions/attest-build-provenance`, `actions/attest-sbom`,
  `sigstore/gh-action-sigstore-python`, `goreleaser/goreleaser-action`, `pypa/gh-action-pypi-publish`, or
  `crazy-max/ghaction-import-gpg`.
- A command: `gpg` with `--sign`, `--clearsign`, `--detach-sign`, or `-s` or `-b`, including the abbreviations of
  `--detach-sign` such as `--detach-sig`; `cosign sign-blob` or `cosign attest-blob`, with options before them allowed;
  `minisign -S`; `codesign --sign` or `-s`; `signtool sign`; `apksigner sign`; `jarsigner` without `-verify`;
  `goreleaser release`; and `npm publish`.

A detached signature of a checksum file counts, because OpenSSF accepts "a signed manifest including each asset's
cryptographic hashes". `cosign sign` signs images, not files, so it does not count.

**Whole-file skips.** A job that calls a reusable workflow, and a step that calls a local action (`uses: ./...`), may
sign inside a file this scan does not read. The rule does not read either one, so it gives no finding for the whole
workflow.

**Signers the file cannot confirm.** The GoReleaser action and `goreleaser release` sign when the GoReleaser
configuration enables `signs`. PyPI attests by default with Trusted Publishing. `npm publish` generates provenance with
Trusted Publishing or the `provenance` option. The import-gpg action imports a key that a later step may use. The file
does not show whether these settings or steps apply, so the rule does not report the workflow.

**Not reported, and why.** An SBOM alone does not prove a smell. OpenSSF OSPS-QA-02.02 asks for an SBOM for "all
compiled released software assets", and the file does not show whether the assets are compiled. An `actions/attest-sbom`
step counts as an attestation, so it satisfies this rule. Publishers the rule does not recognize, such as cargo-dist's
`dist host` and other upload actions, are not reported.

**Known false positive.** The rule cannot see signing done inside a build tool or a script that does not appear in the
list above. An Android APK signed by a Gradle keystore is one example, and a macOS app signed inside a build script is
another. A release with only that signing is reported. To ignore a finding, see [ignoring
findings](../configuration.md#ignoring-findings).

**What the sources say.** OpenSSF OSPS-BR-06.01: "When an official release is created, that release MUST be signed or
accounted for in a signed manifest including each asset's cryptographic hashes"
([`OSPS-BR.yaml`](https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L195)).
OWASP CICD-SEC-9 recommends artifact signing and verification, with Sigstore and SLSA as examples
([CICD-SEC-09](https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-09-Improper-Artifact-Integrity-Validation.md)).
The signature extensions come from Scorecard
([`impl.go`](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/probes/releasesAreSigned/impl.go#L43)
and [`checks.md`](https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/docs/checks.md#L643)).

Publishers: softprops
([`README.md`](https://github.com/softprops/action-gh-release/blob/81bcb42c54f46a088f17b147b5c05d4110f4e171/README.md#L92)),
ncipollo
([`README.md`](https://github.com/ncipollo/release-action/blob/4197432cf2a5d841d2b2bd8b3dff50ec1284542b/README.md#L20)),
actions/upload-release-asset
([`action.yml`](https://github.com/actions/upload-release-asset/blob/ef2adfe8cb8ebfa540930c452c576b3819990faa/action.yml#L8)),
svenstaro
([`README.md`](https://github.com/svenstaro/upload-release-action/blob/29e53e917877a24fad85510ded594ab3c9ca12de/README.md#L10)),
and `gh release`
([`create.go`](https://github.com/cli/cli/blob/6fa5b58fbc9b54cb7fd57e63ad6315864467598b/pkg/cmd/release/create/create.go#L82),
[`upload.go`](https://github.com/cli/cli/blob/6fa5b58fbc9b54cb7fd57e63ad6315864467598b/pkg/cmd/release/upload/upload.go#L40)).

Signers: `actions/attest`
([`README.md`](https://github.com/actions/attest/blob/8328c6e79c9e5a3aad215ba0398509307198c365/README.md#L11)),
`actions/attest-build-provenance`
([`README.md`](https://github.com/actions/attest-build-provenance/blob/9d57eef8c06cd9d6b433effeeb7a6a77b3ff94ad/README.md#L9)),
`actions/attest-sbom`
([`README.md`](https://github.com/actions/attest-sbom/blob/4c8abdcbea4a6b66f70fd1169e70af4bf5b13701/README.md#L10)),
`sigstore/gh-action-sigstore-python`
([`README.md`](https://github.com/sigstore/gh-action-sigstore-python/blob/8e4c09de85da1cf66a669af499d63732eeb28399/README.md#L8)),
`goreleaser/goreleaser-action`
([`README.md`](https://github.com/goreleaser/goreleaser-action/blob/b03eb69ccd2fde0f105714b562641f3b8d8850ab/README.md#L152)),
`pypa/gh-action-pypi-publish`
([`README.md`](https://github.com/pypa/gh-action-pypi-publish/blob/291acab77c1c711c0667da4695ad2f428dcf00f3/README.md#L118)),
`crazy-max/ghaction-import-gpg`
([`README.md`](https://github.com/crazy-max/ghaction-import-gpg/blob/d841757ac5238e3fe43026108ae9f7496cc95157/README.md#L10)),
`cosign` `sign-blob` and `attest-blob`
([`cosign_attest-blob.md`](https://github.com/sigstore/cosign/blob/f3f035b91096657a55e06b250a0c60218b92c76d/doc/cosign_attest-blob.md)),
`minisign`
([`minisign.1`](https://github.com/jedisct1/minisign/blob/96eba7c33b85d3861f8a2be532ec8dca65c382b7/share/man/man1/minisign.1)),
`codesign`
([`codesign.1.html`](https://github.com/keith/xcode-man-pages/blob/c69a3ad8c757ab11c521842ba21c0b1620869c02/docs/codesign.1.html#L314)),
`signtool`
([`signtool.md`](https://github.com/MicrosoftDocs/win32/blob/bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583/desktop-src/SecCrypto/signtool.md#L40)),
`apksigner` ([Android developers](https://developer.android.com/tools/apksigner)), `jarsigner`
([Oracle](https://docs.oracle.com/en/java/javase/21/docs/specs/man/jarsigner.html)), `goreleaser release`
([`release.go`](https://github.com/goreleaser/goreleaser/blob/241b44bb91dbdcf324efc717386aa976de7b05cf/cmd/release.go#L48)
and
[`sign.md`](https://github.com/goreleaser/goreleaser/blob/241b44bb91dbdcf324efc717386aa976de7b05cf/www/content/customization/sign/sign.md)),
`npm publish`
([`definitions.js`](https://github.com/npm/cli/blob/7acc37758c66bd6c7fb04d80e21b61c2e886a71a/workspaces/config/lib/definitions/definitions.js#L2007)),
and `gpg` ([`gpg.texi`](https://github.com/gpg/gnupg/blob/a17cd7e9089bb4b89cb0edc5731778c4d1906a0f/doc/gpg.texi#L137)).
The manual does not list abbreviations of `--detach-sign` on the command line, so `--detach-sig` and `--detach-si` were
checked by running gpg 2.4.4, which signs with both. The manual's wording on abbreviation ([line
4181](https://github.com/gpg/gnupg/blob/a17cd7e9089bb4b89cb0edc5731778c4d1906a0f/doc/gpg.texi#L4181)) implies it.

**How to fix.** Add a step that signs or attests the assets before the upload, in the same workflow, and give its job
the permissions it needs. For example, `actions/attest-build-provenance` with `subject-path` needs `id-token: write` and
`attestations: write` ([`oidc-missing-permission`](permissions-secrets.md#oidc-missing-permission)). The rule has no
`--fix`. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#unsigned-release).

## `typosquatted-action`

Action owners one edit away from a well-known publisher may be typosquats.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| error | regular | workflow | none | zizmor: `typosquat-uses` |

**What it reports.** It compares the owner of every remote `uses` (in a step or at job level) against twelve high-traffic
publishers, ignoring case: `actions`, `github`, `docker`, `aws-actions`, `azure`,
`google-github-actions`, `hashicorp`, `gradle`, `pypa`, `codecov`, `step-security`, and `anthropics`. An owner one
insertion, deletion, substitution, or adjacent transposition away is reported. `actionsx` is a known legitimate
neighbour and is skipped. Local actions, `docker://` images, and values containing `${{ }}` are not checked, and the
rule never asks the API whether the owner exists.

**Why it matters.** One wrong character in an owner name installs code from a repository its author never audited,
and a pinned SHA makes the line look as trustworthy as the real one. zizmor's
[`typosquat-uses`](https://docs.zizmor.sh/audits/) audit covers the same shape.

**Example.**

```yaml
name: Checkout
on:
  push:
    branches: [main]
concurrency:
  group: checkout-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Check out the repository
        uses: actons/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

```text
error[typosquatted-action]: owner `actons` is one edit away from `actions`
  --> .github/workflows/example.yml:15:9
   |
15 |         uses: actons/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
   |         ^^^^ job `build`, step 1
   |
   = help: Action owners one edit away from a well-known publisher may be typosquats.
   = note: taxonomy tag `typosquatting/impostor-commit`; same as zizmor: typosquat-uses

Checked 1 workflow file: 2 findings (1 error, 1 note).
```

Compliant:

```yaml
name: Checkout
on:
  push:
    branches: [main]
concurrency:
  group: checkout-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Check out the repository
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
```

**How to fix.** Correct the owner to the publisher you meant, then confirm the SHA belongs to that repository, which
[`impostor-commit`](#impostor-commit) checks. `--fix` does not rewrite it. To ignore a finding,
see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#typosquatted-action).

## `unpinned-action`

Actions, reusable workflows, and container images must be pinned to a full commit SHA or image digest.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | pedantic | workflow | none | zizmor: `unpinned-uses`, `unpinned-images` |

**What it reports.** It checks every `uses` in a step and at job level, a job's `container` or `container.image`,
each `services.<name>.image`, and, in an action file, a Docker `runs.image` that starts with `docker://`. A remote
reference passes only with 40 hexadecimal characters after `@`, and an image only with a `sha256:` digest of 64 hex
characters or a `sha512:` digest of 128. Local paths (`./`, `$/`), expressions, and references covered by a `ref-pin`
or `any` policy are skipped. It reads syntax only: whether the commit exists, and whose repository it belongs to, is
left to [`impostor-commit`](#impostor-commit)
([`src/rules/immutable_references.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/immutable_references.rs)).

**Why it matters.** GitHub asks you to "Pin references to actions to a commit SHA in your workflow files", and warns
that "a tag can be moved or deleted if a bad actor gains access to the repository storing the action"
([secure-use.md:145](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/actions/reference/security/secure-use.md#L145),
[secure-use.md:151](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/actions/reference/security/secure-use.md#L151)),
which [the GitHub guidance page](../github-guidance.md#secrets-pinning-and-the-actions-you-trust) maps to this rule.

**Example.**

```yaml
name: Pin
on:
  push:
    branches: [main]
concurrency:
  group: pin-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Set up the toolchain
        uses: example/setup@v2
```

```text
warning[unpinned-action]: remote action or workflow is not pinned to a full commit SHA
  --> .github/workflows/example.yml:15:9
   |
15 |         uses: example/setup@v2
   |         ^^^^ job `build`, step 1
   |
   = help: Actions, reusable workflows, and container images must be pinned to a full commit SHA or image digest.
   = note: same as zizmor: unpinned-uses, unpinned-images

Checked 1 workflow file: 2 findings (1 warning, 1 note).
```

Compliant:

```yaml
name: Pin
on:
  push:
    branches: [main]
concurrency:
  group: pin-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Set up the toolchain
        uses: example/setup@cccccccccccccccccccccccccccccccccccccccc
```

**How to fix.** Replace the tag or branch with the full SHA of the release you reviewed, and keep the release name in
a comment next to it so the line stays readable; for an image, use `name@sha256:<digest>` from the registry. `--fix`
does not rewrite it. To ignore a finding, see
[ignoring findings](../configuration.md#ignoring-findings).

**Options.** `rules.unpinned-action.config.policies` maps repository patterns to `hash-pin`, `ref-pin`, or `any`; an
unmatched reference gets the implicit `*: hash-pin`, and the most specific matching pattern wins. Keys may use
crosgha's or zizmor's rule names ([config file](../configuration.md#config-file)).

```yaml
rules:
  unpinned-action:
    config:
      policies:
        actions/*: ref-pin
        github/codeql-action/init: hash-pin
        example/trusted: any
```

All fixtures for this rule: [examples](../rule-examples.md#unpinned-action).

## `forbidden-action`

`uses` must match the configured allowlist or denylist.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | workflow | none | zizmor: `forbidden-uses` |

**What it reports.** It does nothing until `allow` or `deny` is configured. A `uses` that matches a `deny` pattern is
reported, and when `allow` is set, every `uses` that matches none of its patterns is reported too. Patterns follow
zizmor's repository patterns: `*`, `owner/*`, `owner/repo/*`, `owner/repo`, `owner/repo/path`, and a whole
`uses@ref`, compared without case. Local paths and `docker://` images are never reported.

**Why it matters.** A denylist blocks untrusted repositories across every workflow, and an allowlist restricts
third-party actions to approved patterns. The rule follows zizmor's [`forbidden-uses`](https://docs.zizmor.sh/audits/#forbidden-uses)
audit and its pattern syntax.

**Example.** With this `crosgha.yml`:

```yaml
rules:
  forbidden-action:
    config:
      deny:
        - tj-actions/*
```

```yaml
name: Changed files
on:
  push:
    branches: [main]
concurrency:
  group: changed-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: List changed files
        uses: tj-actions/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

```text
warning[forbidden-action]: `tj-actions/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` is not allowed by the forbidden-uses policy
  --> .github/workflows/example.yml:15:9
   |
15 |         uses: tj-actions/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
   |         ^^^^ job `build`, step 1
   |
   = help: `uses` must match the configured allowlist or denylist.
   = note: taxonomy tag `untrusted-3rd-party-action`; same as zizmor: forbidden-uses

Checked 1 workflow file: 2 findings (1 warning, 1 note).
```

Compliant:

```yaml
name: Changed files
on:
  push:
    branches: [main]
concurrency:
  group: changed-${{ github.ref }}
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: List changed files
        uses: example/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

**How to fix.** Replace the action with one your policy allows, or update the policy if the action is intended. `--fix`
does not rewrite it. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

**Options.** `rules.forbidden-action.config.allow` and `.deny` take repository patterns; `--config` or a discovered
`crosgha.yml` supplies them, and keys may use zizmor's rule name ([config file](../configuration.md#config-file)).

```yaml
rules:
  forbidden-action:
    config:
      allow:
        - actions/*
        - github/codeql-action/*
```

All fixtures for this rule: [examples](../rule-examples.md#forbidden-action).

## `known-vulnerable-action`

Referenced action versions must not have published advisories.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| error | regular | online | none | zizmor: `known-vulnerable-actions` |

**What it reports.** For every remote `uses` that names a version, it asks the GitHub Advisory Database for
advisories that affect that action at that version, and reports each `GHSA` ID unless `allow` lists it. The version
is the tag in the reference, or the first word of the `# vX.Y.Z` comment after a pinned SHA. A partial version such
as `@v4` is first resolved to the full release tag on the same commit, because the advisories API reads `@4` as
`4.0.0`. A reference with no version, and a lookup that fails, produce nothing
([`src/rules/online.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/online.rs)).

**Why it matters.** The rule reads the
[GitHub Advisory Database](https://docs.github.com/en/rest/security-advisories/global-advisories) for the `actions`
ecosystem, which records published vulnerabilities in the actions you call. GitHub also notes that Dependabot "will
not create alerts for actions pinned to SHA values"
([secure-use.md:336](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/actions/reference/security/secure-use.md#L336)),
so a pinned workflow gets no alert without a check like this one.

**Example.**

```yaml
name: Changed files
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: tj-actions/changed-files@v35
```

This rule queries the GitHub API, so it is skipped with `--offline`; the test fixture
[`known-vulnerable-action.before.yml`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/known-vulnerable-action.before.yml)
and its fake API answers show the three findings it reports: for `@v35`, for a SHA commented `# v35.0.0`, and for `@v4.0.0`.

Compliant:

```yaml
name: Changed files
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: tj-actions/changed-files@v46.0.5
```

**How to fix.** Move to a release outside the advisory's affected range, then pin that release's SHA. `--fix` does
not rewrite it. To ignore a finding, see
[ignoring findings](../configuration.md#ignoring-findings).

**Options.** `rules.known-vulnerable-action.config.allow` lists advisory IDs to accept, with crosgha's or zizmor's
rule name ([config file](../configuration.md#config-file)).

```yaml
rules:
  known-vulnerable-action:
    config:
      allow:
        - GHSA-mrrh-fwg8-r2c3
```

All fixtures for this rule: [examples](../rule-examples.md#known-vulnerable-action).

## `outdated-action`

Referenced action versions should not lag behind the latest release.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| note | pedantic | online | none | none |

**What it reports.** It compares each remote `uses` version with the action repository's latest release and reports older
references. It compares only as many version numbers as the reference names: `@v4` is judged by its major, `@v4.0.0` by
all three, so a major-only ref that tracks its line is not reported. A repository without a latest release, and a
reference without a version, are skipped.

**Why it matters.** A reference that lags the latest release misses the fixes published since. GHAST's TP-1 and
CIAnalyser's `reportUpdateLag` check the same lag.

**Example.**

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v3
        with: { persist-credentials: false }
```

This rule queries the GitHub API, so it is skipped with `--offline`; the test fixture
[`outdated-action.before.yml`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/outdated-action.before.yml)
shows the two findings it reports, for `@v3` and for a SHA commented `# v4.0.0`.

Compliant:

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
```

**How to fix.** Move to the latest release, at the precision you already use: a major tag if you follow the
maintenance policy of that line, otherwise the full version and its SHA. `--fix` does not rewrite it. To ignore a
finding, see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#outdated-action).

## `version-comment-mismatch`

The version comment next to a pinned SHA must name that SHA's tag.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | pedantic | online | none | zizmor: `ref-version-mismatch` |

**What it reports.** It reads SHA-pinned references only, and only when the comment on the `uses` line starts with a
version such as `v4.2.2`. It asks the action's repository for the commit that the named version resolves to and
reports when that version does not exist there, or exists but points to a different commit. A reference with no
version comment is skipped, because there is nothing to compare.

**Why it matters.** The comment is what a reviewer reads to decide whether the pin is current, so a comment that
names another commit makes the review approve code the workflow does not run. pinact's `--verify-comment` and
zizmor's `ref-version-mismatch` check the same mismatch.

**Example.**

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v9.9.9
        with: { persist-credentials: false }
```

This rule queries the GitHub API, so it is skipped with `--offline`; the test fixture
[`version-comment-mismatch.before.yml`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/version-comment-mismatch.before.yml)
shows both messages, one for a version that points elsewhere and one for a version that does not exist.

Compliant:

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
```

**How to fix.** Write the tag that points at the pinned SHA, or move the pin to the commit of the tag the comment
names. `--fix` does not rewrite it. To ignore a finding, see
[ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#version-comment-mismatch).

## `impostor-commit`

A pinned SHA must belong to the named repository, not to a fork.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| error | regular | online | none | zizmor: `impostor-commit` |

**What it reports.** It reads SHA-pinned references only. It asks whether the SHA is reachable from the repository's
default branch, which the compare endpoint reports as `behind` or `identical`, and then whether any tag points at
it. A SHA that is neither is reported. It checks only the default branch and tags; if the tag listing cannot be read,
it produces no finding. The same lookups check each commit recorded in `.github/workflows/actions.lock`, against the
`ref` that the lockfile records for it instead of the default branch. Only SHA-1 commits are checked. Such a finding
names the lockfile.

**Why it matters.** GitHub asks that, "When selecting a SHA, you should verify it is from the action's repository and
not a repository fork"
([actions-pin-commit-sha.md:1](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/data/reusables/actions/actions-pin-commit-sha.md#L1)),
because a fork's commit runs the fork's code under the trusted repository's name. zizmor's `impostor-commit` audit
covers the same check.

**Example.**

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@2222222222222222222222222222222222222222 # v4.2.2
        with: { persist-credentials: false }
```

This rule queries the GitHub API, so it is skipped with `--offline`; the test fixture
[`impostor-commit.before.yml`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/impostor-commit.before.yml)
shows it reporting a diverged commit that no tag points at, and staying quiet for a commit that is a tag.

Compliant:

```yaml
name: Checkout
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
```

**How to fix.** Replace the SHA with one reachable from the named repository's default branch or one that a tag of
that repository points to. `--fix` does not rewrite it. To ignore a finding, see
[ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#impostor-commit).

## `archived-action`

Actions from archived repositories receive no security fixes.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| warning | regular | online | none | zizmor: `archived-uses` |

**What it reports.** It asks the GitHub API whether the repository behind each remote `uses` is archived, and reports
every reference to one that is, including job-level reusable workflows. Without a token, or with
`--offline`, it reports the actions of a built-in list instead: `actions-rs/audit-check`, `actions-rs/cargo`,
`actions-rs/clippy`, `actions-rs/clippy-check`, `actions-rs/components-nightly`, `actions-rs/grcov`,
`actions-rs/install`, `actions-rs/tarpaulin`, `actions-rs/toolchain`, `actions/create-release`,
`actions/setup-elixir`, `actions/setup-haskell`, `actions/setup-ruby`, and `actions/upload-release-asset`.

**Why it matters.** An archived action receives no security fixes, so a vulnerability found in it stays in the
workflow that calls it. zizmor's `archived-uses` audit reports the same state.

**Example.**

```yaml
name: Release
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: example/abandoned-release@v1
```

This rule queries the GitHub API, so it is skipped with `--offline` except for the built-in list above; the test
fixture
[`archived-action.before.yml`](https://github.com/reset-ufc/crosgha/blob/master/tests/fixtures/online/archived-action.before.yml)
shows the finding for an archived repository served by the fake API.

Compliant:

```yaml
name: Release
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
```

**How to fix.** Replace the archived action with a maintained one, or with a step that runs the tool itself, and
keep the same permissions the old step had. `--fix` does not rewrite it. To ignore a finding,
see [ignoring findings](../configuration.md#ignoring-findings).

All fixtures for this rule: [examples](../rule-examples.md#archived-action).

## `missing-release-cooldown`

Dependabot updates should wait for a minimum release age.

| Severity | Persona | Scope | Fix | Equivalent in |
|---|---|---|---|---|
| note | pedantic | repository | none | zizmor: `dependabot-cooldown` |

**What it reports.** It reads `.github/dependabot.yml` or `.github/dependabot.yaml` and looks at each entry of
`updates`. An entry passes when `cooldown.default-days` is at least the minimum, 7 days by default; an entry with no
`cooldown` is judged by Dependabot's own 3-day default and therefore fails. Only `default-days` is read, so
`semver-major-days` and the other per-bump keys do not raise the value. Renovate configs are not read
([`src/rules/repository.rs`](https://github.com/reset-ufc/crosgha/blob/master/src/rules/repository.rs)).

**Why it matters.** `cooldown` lets updates be "delayed for a configurable number of days", and a new version "is
not considered for a version update until 3 days after its release"
([dependabot-options-reference.md:185](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/code-security/reference/supply-chain-security/dependabot-options-reference.md#L185),
[dependabot-options-reference.md:194](https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/content/code-security/reference/supply-chain-security/dependabot-options-reference.md#L194)),
so the window is the time a malicious release has to be found before the update reaches the repository. zizmor's
`dependabot-cooldown` audit checks the same setting.

**Example.** The fixture repository `tests/fixtures/repos/missing-release-cooldown/` holds one workflow,
`.github/workflows/ci.yml`, next to `.github/dependabot.yml` with a single `updates` entry and no `cooldown`:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

From the repository root: `crosgha --offline --persona auditor tests/fixtures/repos/missing-release-cooldown`.

```text
note[missing-release-cooldown]: cooldown of 3 day(s) (Dependabot's default) is below the 7-day minimum
 --> tests/fixtures/repos/missing-release-cooldown/.github/dependabot.yml:3:5
  |
3 |   - package-ecosystem: github-actions
  |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ update `github-actions`
  |
  = help: Dependabot updates should wait for a minimum release age.
  = note: same as zizmor: dependabot-cooldown

Checked 1 workflow file: 14 findings (14 notes).
```

Compliant, from `tests/fixtures/repos/hardened/.github/dependabot.yml`:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
```

**How to fix.** Add `cooldown.default-days` with a value at or above the minimum to each `updates` entry, or lower
the minimum in the config when the repository wants faster updates. `--fix` does not rewrite it. To ignore a finding, see [ignoring findings](../configuration.md#ignoring-findings).

**Options.** `rules.missing-release-cooldown.config.days` sets the minimum in days; it is 7 when unset, and keys may
use zizmor's rule name ([config file](../configuration.md#config-file)).

```yaml
rules:
  missing-release-cooldown:
    config:
      days: 14
```

All fixtures for this rule: [examples](../rule-examples.md#missing-release-cooldown).
