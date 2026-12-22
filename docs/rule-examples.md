# Rule examples

Generated from `tests/fixtures/` by `CROSGHA_BLESS=1 cargo test --test report`; never edit it
by hand. In a non-compliant example, `# expect: <rule>` marks a line the rule reports. Fixtures
also cover edge cases, so lines without a marker show what the rule must not report.

## `unpinned-package`

Tools installed in run steps must name an exact version.

**Non-compliant**

`tests/fixtures/rules/unpinned-package.before.yml`

```yaml
name: Unpinned packages
on: [push]
permissions: {}
jobs:
  tools:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: pip install requests # expect: unpinned-package
      - run: python -m pip install black==24.8.0
      - run: | # expect: unpinned-package
          pip install -r requirements.txt
          npm install -g typescript
      - run: npm install -g @scope/tool@1.2.3
      - run: go install golang.org/x/tools/cmd/goimports@latest # expect: unpinned-package
      - run: go install golang.org/x/tools/cmd/stringer@v0.24.0
      - run: cargo install cargo-deny # expect: unpinned-package
      - run: cargo install cargo-deny --version 0.16.1 --locked
      - run: cargo install --path .
      - run: gem install bundler # expect: unpinned-package
      - run: gem install bundler -v 2.5.0
      - run: pipx install ruff # expect: unpinned-package
      - run: pip install .
      - run: pip install -e .[dev]
      - run: npm install
      - run: npm ci
      - run: npm install --global --force corepack@latest # expect: unpinned-package
      - run: npm install -g typescript@next # expect: unpinned-package
      - run: npm -g install terser # expect: unpinned-package
      - run: npm -g install terser@5.36.0
      - run: go install github.com/cloudwego/thriftgo@main # expect: unpinned-package
      - run: go install github.com/cloudwego/thriftgo@3f2a1b9c
      - run: conda install -c conda-forge -y pyyaml cmake # expect: unpinned-package
      - run: mamba install -c conda-forge -y pyyaml=6.0.2 cmake==3.30.5
      - run: micromamba install --file environment-lock.txt
      - run: npm install -g some-cli@* # expect: unpinned-package
      - run: npm install -g some-cli@^1.2.0 # expect: unpinned-package
      - run: pnpm add -g some-cli@~1.2.0 # expect: unpinned-package
      - run: npm install some-cli@1.x # expect: unpinned-package
      - run: npm install some-cli@1 # expect: unpinned-package
      - run: npm install 'some-cli@>=1.0.0 <2' # expect: unpinned-package
      - run: npm install some-cli@1.2.3-beta.1
      - run: npm install "typescript@5.4.5" 'eslint@9.9.0'
      - run: npm install "typescript@5" # expect: unpinned-package
      - run: npm install --workspace packages/app lodash@4.17.21
      - run: npm install -w packages/app --save-dev lodash # expect: unpinned-package
      - run: pnpm install --loglevel warn --frozen-lockfile
      - run: npm install --omit dev --include optional
      - run: npm install --tag beta
      - run: pnpm install --filter hangar
      - run: npm install ../pkg/${{ steps.pack.outputs.tarball }}
      - run: npm install -g ${{ inputs.tool }} prettier # expect: unpinned-package
      - run: npm install -g ${{ inputs.tool || 'prettier' }}@3.3.3
      - parallel:
          - run: npm install eslint # expect: unpinned-package
          - run: npm install eslint@9.9.0
      - run: cargo install --version=0.28.0 cargo-dist --locked
      - run: cargo install --vers=0.28.0 cargo-dist
      - run: cargo install --git=https://example.com/tool.git tool
      - run: gem install bundler --version=2.4.22
      - run: gem install bundler -v2.4.22
      - run: uv tool install ruff@0.6.0
      - run: uv tool install ruff==0.6.0
      - run: uv tool install ruff@latest # expect: unpinned-package
      - run: uv tool install ruff # expect: unpinned-package
      - run: go install github.com/golangci/golangci-lint/cmd/golangci-lint@v1 # expect: unpinned-package
      - run: go install golang.org/x/tools/gopls@v0.16 # expect: unpinned-package
      - run: go install example.com/tool@v1.2.3-rc.1
      - run: go install example.com/tool@v0.0.0-20240101000000-abcdefabcdef
      - run: go install example.com/tool@v2.0.0+incompatible
      - run: npm --prefix ./tools install eslint # expect: unpinned-package
      - run: npm --prefix ./tools install eslint@9.9.0
      - run: npm --prefix=./tools install eslint # expect: unpinned-package
      - run: pnpm --dir ./tools add eslint # expect: unpinned-package
      - run: pnpm -C ./tools add eslint # expect: unpinned-package
      - run: yarn --cwd tools global add eslint # expect: unpinned-package
      - run: yarn --cwd tools global add eslint@9.9.0
      - run: uv tool install --python 3.12 ruff@0.6.0
      - run: uv tool install -p 3.12 ruff==0.6.0
      - run: uv tool install --python=3.12 ruff@0.6.0
      - run: uv tool install --python 3.12 ruff # expect: unpinned-package
      - run: uv tool install --python 3.12 --python-platform linux ruff@0.6.0
      - run: uv tool install --torch-backend cpu ruff@0.6.0
      - run: uv tool install --with-requirements extras.txt ruff@0.6.0
      - run: uv tool install -i https://example.com/simple ruff@0.6.0
      - run: uv tool install --with black ruff@0.6.0 # expect: unpinned-package
      # With `--from`, the package is its value and the operand only names the executable.
      - run: uv tool install --from 'ruff==0.6.0' ruff
      - run: uv tool install --from ruff@0.6.0 ruff
      - run: uv tool install --from=ruff==0.6.0 ruff
      - run: uv tool install --from git+https://example.com/ruff.git ruff
      - run: uv tool install --from ruff ruff # expect: unpinned-package
      - run: uv tool install --from ruff@latest ruff # expect: unpinned-package
      - run: uv tool install --from 'ruff==0.6.0' --with black ruff # expect: unpinned-package
      - run: uv tool install --from 'ruff==0.6.0' --with black==24.1.0 ruff
      - run: uv tool install --with=black ruff@0.6.0 # expect: unpinned-package
      - run: uv tool install -w black ruff@0.6.0 # expect: unpinned-package
      - run: uv tool install -w black==24.1.0 ruff@0.6.0
      # A heredoc that a shell reads is a script; a case pattern's `)` does not end `$(`.
      - run: | # expect: unpinned-package
          sudo bash -eux <<'EOF'
          pip install requests
          EOF
      - run: | # expect: unpinned-package
          echo "$(case "${RUNNER_OS}" in Linux) pip install requests;; esac)"
      # Only an unquoted `esac` of the same substitution closes its `case`.
      - run: | # expect: unpinned-package
          echo "$(case "${RUNNER_OS}" in Windows) echo $('esac');; Linux) pip install requests;; esac)"
      - run: |
          cat <<'EOF' > INSTALL.md
          pip install requests
          EOF
      - run: go install honnef.co/go/tools/cmd/staticcheck@latest ./... # expect: unpinned-package
      - run: go run honnef.co/go/tools/cmd/staticcheck@latest ./... # expect: unpinned-package
      - run: go run golang.org/x/vuln/cmd/govulncheck@v1 ./... # expect: unpinned-package
      - run: go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
      - run: go run ./cmd/tool
      - run: go run -C tools example.com/x@latest # expect: unpinned-package
      - run: go run example.com/x@v1.2.3-rc.1
      - run: go run golang.org/x/foo
      - run: go run main.go foo@latest
      - run: npx eslint@latest . # expect: unpinned-package
      - run: npx eslint@9 . # expect: unpinned-package
      - run: npx eslint@9.17.0 .
      - run: npx eslint .
      - run: npx --yes eslint@latest . # expect: unpinned-package
      - run: npx -p eslint@latest eslint . # expect: unpinned-package
      - run: npx -p eslint@9.17.0 eslint .
      - run: npx @scope/eslint .
      - run: npx @scope/eslint@latest . # expect: unpinned-package
      - run: npx eslint --package=foo@latest
      - run: uvx ruff@latest check # expect: unpinned-package
      - run: uvx ruff check # expect: unpinned-package
      - run: uvx ruff@0.6.0 check
      - run: uvx --from ruff==0.6.0 ruff check
      - run: uv tool run ruff # expect: unpinned-package
      - run: uv tool run ruff@0.6.0
      - run: uvx --with black ruff@0.6.0 check # expect: unpinned-package
      - run: uvx --from ruff==0.6.0 --with black==24.1.0 ruff check
      - run: uvx ruff@0.6.0 check --with black
      - run: pipx run ruff check # expect: unpinned-package
      - run: pipx run --spec ruff==0.6.0 ruff check
      - run: pipx run --python 3.12 ruff check # expect: unpinned-package
      - run: pipx run --index-url https://pypi.example/simple --pip-args "--no-cache-dir" --spec ruff==0.6.0 ruff check
      - run: pipx run ruff==0.6.0 --spec foo
      - run: pipx run --path tools/lint.py check
      - run: pnpm dlx eslint . # expect: unpinned-package
      - run: pnpm dlx eslint@9.17.0 .
      - run: pnpx eslint # expect: unpinned-package
      - run: pnpx eslint@9.17.0
      - run: pnpm dlx --package eslint eslint . # expect: unpinned-package
      - run: pnpm dlx --package eslint@9.17.0 eslint .
      - run: pnpm --package cowsay -c dlx 'echo hi | cowsay' # expect: unpinned-package
      - run: pnpm --package cowsay@1.6.0 -c dlx 'echo hi | cowsay'
```

**Compliant**

`tests/fixtures/rules/unpinned-package.clean.yml`

```yaml
name: Unpinned packages
on: [push]
permissions: {}
jobs:
  tools:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: pip install requests==2.32.3
      - run: python -m pip install black==24.8.0
      - run: |
          pip install -r requirements.txt
          npm install -g typescript@5.6.2
      - run: npm install -g @scope/tool@1.2.3
      - run: go install golang.org/x/tools/cmd/goimports@v0.24.0
      - run: go install golang.org/x/tools/cmd/stringer@v0.24.0
      - run: cargo install cargo-deny@0.16.1 --locked
      - run: cargo install cargo-deny --version 0.16.1 --locked
      - run: cargo install --path .
      - run: gem install bundler:2.5.0
      - run: gem install bundler -v 2.5.0
      - run: pipx install ruff==0.6.9
      - run: pip install .
      - run: pip install -e .[dev]
      - run: npm install
      - run: npm ci
      - run: npm install --global --force corepack@0.30.0
      - run: npm install -g typescript@5.6.2
      - run: npm -g install terser@5.36.0
      - run: npm -g install terser@5.36.0
      - run: go install github.com/cloudwego/thriftgo@v0.3.18
      - run: go install github.com/cloudwego/thriftgo@3f2a1b9c
      - run: conda install -c conda-forge -y pyyaml=6.0.2 cmake=3.30.5
      - run: mamba install -c conda-forge -y pyyaml=6.0.2 cmake==3.30.5
      - run: micromamba install --file environment-lock.txt
      - run: npm install -g some-cli@1.2.3
      - run: npm install -g some-cli@1.2.3
      - run: pnpm add -g some-cli@1.2.3
      - run: npm install some-cli@1.2.3
      - run: npm install some-cli@1.2.3
      - run: npm install some-cli@1.2.3
      - run: npm install some-cli@1.2.3-beta.1
      - run: npm install "typescript@5.4.5" 'eslint@9.9.0'
      - run: npm install "typescript@5.4.5"
      - run: npm install --workspace packages/app lodash@4.17.21
      - run: npm install -w packages/app --save-dev lodash@4.17.21
      - run: pnpm install --loglevel warn --frozen-lockfile
      - run: npm install --omit dev --include optional
      - run: npm install --tag beta
      - run: pnpm install --filter hangar
      - run: npm install ../pkg/${{ steps.pack.outputs.tarball }}
      - run: npm install -g ${{ inputs.tool }} prettier@3.3.3
      - run: npm install -g ${{ inputs.tool || 'prettier' }}@3.3.3
      - parallel:
          - run: npm install eslint@9.9.0
          - run: npm install eslint@9.9.0
      - run: go install honnef.co/go/tools/cmd/staticcheck@v0.5.1 ./...
      - run: go run honnef.co/go/tools/cmd/staticcheck@v0.5.1 ./...
      - run: go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
      - run: go run ./cmd/tool
      - run: go run -C tools example.com/x@v1.2.3
      - run: npx eslint@9.17.0 .
      - run: npx eslint .
      - run: npx --yes eslint@9.17.0 .
      - run: npx -p eslint@9.17.0 eslint .
      - run: npx @scope/eslint@9.17.0 .
      - run: uvx ruff@0.6.0 check
      - run: uvx --from ruff==0.6.0 ruff check
      - run: uv tool run ruff@0.6.0
      - run: uvx --with black==24.1.0 ruff@0.6.0 check
      - run: pipx run --spec ruff==0.6.0 ruff check
      - run: pipx run --python 3.12 --spec ruff==0.6.0 ruff check
      - run: pnpm dlx eslint@9.17.0 .
      - run: pnpx eslint@9.17.0
      - run: pnpm dlx --package eslint@9.17.0 eslint .
      - run: pnpm --package cowsay@1.6.0 -c dlx 'echo hi | cowsay'
```

## `unfrozen-install`

Installs must fail on a lock file that does not match the manifest, not accept it.

**Non-compliant**

`tests/fixtures/rules/unfrozen-install.before.yml`

```yaml
name: Unfrozen installs
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install # expect: unfrozen-install
      - run: npm i # expect: unfrozen-install
      - run: npm isntall --omit=dev # expect: unfrozen-install
      - run: npm --prefix ./tools install # expect: unfrozen-install
      - run: npm install --workspace packages/app # expect: unfrozen-install
      - run: npm install > install.log # expect: unfrozen-install
      - run: npm install --no-save # expect: unfrozen-install
      - run: pnpm install --no-frozen-lockfile # expect: unfrozen-install
      - run: pnpm i --no-frozen-lockfile --filter web # expect: unfrozen-install
      - run: pnpm install --frozen-lockfile
      - run: pnpm install
      - run: yarn install
      - run: npm ci
      - run: npm install-clean
      - run: npm install -g
      - run: npm install -g typescript
      - run: npm install typescript
      - run: npm install ./packages/lib
      - run: npm install ./pkg.tgz
      - run: npm install "$PACKAGE_SPEC"
      - run: npm install ${{ inputs.package }}
      - run: npm install --package-lock-only
  bun:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: bun install # expect: unfrozen-install
      - run: bun i # expect: unfrozen-install
      - run: bun install --dry-run # expect: unfrozen-install
      - run: bun install --frozen-lockfile
      - run: bun install --production
      - run: bun install -p
      - run: bun install --prod
      - run: bun install --immutable
      - run: bun ci
      - run: bun install react
      - run: bun install -g cowsay
      - run: bun install --lockfile-only
  uv:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: uv sync # expect: unfrozen-install
      - run: uv sync --python 3.12 # expect: unfrozen-install
      - run: uv sync --no-locked # expect: unfrozen-install
      - run: uv sync --locked
      - run: uv sync --frozen
      - run: uv pip sync requirements.txt
  pipenv:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: pipenv install # expect: unfrozen-install
      - run: pipenv install --ignore-pipfile # expect: unfrozen-install
      - run: pipenv install --deploy
      - run: pipenv install --skip-lock # expect: unfrozen-install
      - run: pipenv sync
      - run: pipenv install requests
      - run: pipenv install -r requirements.txt
  env-unset-by-value:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "0"
    steps:
      - run: uv sync # expect: unfrozen-install
  env-set-in-job:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "1"
    steps:
      - run: uv sync
  env-set-in-step:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: uv sync
        env:
          UV_FROZEN: "1"
  env-no-override:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "1"
    steps:
      - run: uv sync --no-locked --no-frozen # expect: unfrozen-install
  env-expression:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: ${{ vars.LOCKED }}
    steps:
      - run: uv sync
  env-written-to-github-env:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "UV_LOCKED=1" >> "${GITHUB_ENV}"
      - run: uv sync
  commits-with-git:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - run: git commit -am "Update lock file"
  opens-pull-request:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: peter-evans/create-pull-request@v7
  commits-with-git-auto-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: stefanzweifel/git-auto-commit-action@v5
  commits-with-add-and-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: EndBug/add-and-commit@v9
  other-owner-same-name:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install # expect: unfrozen-install
      - uses: acme/git-auto-commit-action@v5
```

**Compliant**

`tests/fixtures/rules/unfrozen-install.clean.yml`

```yaml
name: Unfrozen installs
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm ci
      - run: npm ci
      - run: npm ci --omit=dev
      - run: npm --prefix ./tools ci
      - run: npm ci
      - run: npm ci
      - run: npm ci
      - run: pnpm install --frozen-lockfile
      - run: pnpm i --frozen-lockfile --filter web
      - run: pnpm install --frozen-lockfile
      - run: pnpm install
      - run: yarn install
      - run: npm ci
      - run: npm install-clean
      - run: npm install -g
      - run: npm install -g typescript
      - run: npm install typescript
      - run: npm install ./packages/lib
      - run: npm install ./pkg.tgz
      - run: npm install "$PACKAGE_SPEC"
      - run: npm install ${{ inputs.package }}
      - run: npm install --package-lock-only
  bun:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: bun ci
      - run: bun ci
      - run: bun ci
      - run: bun install --frozen-lockfile
      - run: bun install --production
      - run: bun install -p
      - run: bun install --prod
      - run: bun install --immutable
      - run: bun ci
      - run: bun install react
      - run: bun install -g cowsay
      - run: bun install --lockfile-only
  uv:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: uv sync --locked
      - run: uv sync --python 3.12 --locked
      - run: uv sync --locked
      - run: uv sync --locked
      - run: uv sync --frozen
      - run: uv pip sync requirements.txt
  pipenv:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: pipenv install --deploy
      - run: pipenv install --deploy
      - run: pipenv install --deploy
      - run: pipenv install --deploy
      - run: pipenv sync
      - run: pipenv install requests
      - run: pipenv install -r requirements.txt
  env-unset-by-value:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "1"
    steps:
      - run: uv sync
  env-set-in-job:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "1"
    steps:
      - run: uv sync
  env-set-in-step:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: uv sync
        env:
          UV_FROZEN: "1"
  env-no-override:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: "1"
    steps:
      - run: uv sync --locked --no-frozen
  env-expression:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      UV_LOCKED: ${{ vars.LOCKED }}
    steps:
      - run: uv sync
  env-written-to-github-env:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "UV_LOCKED=1" >> "${GITHUB_ENV}"
      - run: uv sync
  commits-with-git:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - run: git commit -am "Update lock file"
  opens-pull-request:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: peter-evans/create-pull-request@v7
  commits-with-git-auto-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: stefanzweifel/git-auto-commit-action@v5
  commits-with-add-and-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm install
      - uses: EndBug/add-and-commit@v9
  other-owner-same-name:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: npm ci
      - uses: acme/git-auto-commit-action@v5
```

## `unverified-remote-script`

Downloaded scripts must not run before their integrity is checked.

**Non-compliant**

`tests/fixtures/rules/unverified-remote-script.before.yml`

```yaml
name: Remote scripts
on: [push]
permissions: {}
jobs:
  setup:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: curl -fsSL https://example.com/install.sh | sh # expect: unverified-remote-script
      - run: | # expect: unverified-remote-script
          echo "installing"
          wget -qO- https://example.com/setup | sudo -E bash -s -- --yes
      - run: bash <(curl -s https://example.com/x.sh) # expect: unverified-remote-script
      - run: sh -c "$(curl -fsSL https://example.com/y.sh)" # expect: unverified-remote-script
      - run: curl -fsSL https://example.com/tool.tgz -o tool.tgz && sha256sum -c tool.tgz.sha256
      - run: curl -s https://api.example.com/status | jq .
      - run: curl -s https://api.example.com/status | python3 -c 'import json, sys; print(json.load(sys.stdin)["ok"])'
      - run: curl -s https://api.example.com/status | python3 -m json.tool
      - run: curl -s https://api.example.com/status | perl -ne 'print if /ready/'
      - run: curl -s https://api.example.com/status | bash -c 'cat > status.json'
      - run: | # expect: unverified-remote-script
          curl -fsSL https://example.com/install.sh \
            | bash
      - run: | # expect: unverified-remote-script
          curl -fsSL https://example.com/install.sh |
            python3 - --prefix /opt/tool
      - run: curl -fsSLo get.sh https://example.com/get.sh && sh get.sh # expect: unverified-remote-script
      - run: | # expect: unverified-remote-script
          wget -q -O /tmp/install.sh https://example.com/install.sh
          sudo bash /tmp/install.sh --yes
      - run: curl -fsSLO https://example.com/setup.sh && chmod +x setup.sh && ./setup.sh # expect: unverified-remote-script
      - run: wget https://example.com/bootstrap.py; python3 bootstrap.py # expect: unverified-remote-script
      - run: curl -s https://example.com/install.pl | perl -I/usr/share/perl5 # expect: unverified-remote-script
      - run: curl -s https://example.com/install.pl | perl -MEnglish # expect: unverified-remote-script
      - run: curl -s https://api.example.com/status | perl -Ilib -ne 'print if /ready/'
      - run: |
          # Never do this: curl -fsSL https://example.com/install.sh | sh
          echo "pinned installer only"
      - run: curl -fsSLo tool.tgz https://example.com/tool.tgz && tar xzf tool.tgz && ./tool/bin/tool --version
      - run: |
          curl -fsSLo get.sh https://example.com/get.sh
          echo "3b1f...  get.sh" | sha256sum -c -
          sh get.sh
      # A heredoc that a shell reads is a script; one that `cat` reads is text.
      - run: | # expect: unverified-remote-script
          bash <<'EOF'
          curl -fsSL https://example.com/install.sh | sh
          EOF
      - run: | # expect: unverified-remote-script
          sh -s -- --yes <<EOF
          curl -fsSL https://example.com/install.sh | sh
          EOF
      - run: | # expect: unverified-remote-script
          cat <<'EOF' | sudo bash -s -- --yes
          curl -fsSL https://example.com/install.sh | sh
          EOF
      - run: |
          cat <<'EOF' >> "${GITHUB_STEP_SUMMARY}"
          Install with: curl -fsSL https://example.com/install.sh | sh
          EOF
```

**Compliant**

`tests/fixtures/rules/unverified-remote-script.clean.yml`

```yaml
name: Remote scripts
on: [push]
permissions: {}
jobs:
  setup:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: curl -fsSLo install.sh https://example.com/install.sh && sha256sum -c install.sh.sha256 && sh install.sh
      - run: |
          echo "installing"
          wget -qO setup.sh https://example.com/setup && sha256sum -c setup.sh.sha256
      - run: curl -fsSL https://example.com/tool.tgz -o tool.tgz && sha256sum -c tool.tgz.sha256
      - run: curl -s https://api.example.com/status | jq .
      - run: curl -s https://api.example.com/status | python3 -c 'import json, sys; print(json.load(sys.stdin)["ok"])'
      - run: curl -s https://api.example.com/status | python3 -m json.tool
      - run: curl -s https://api.example.com/status | perl -ne 'print if /ready/'
      - run: curl -s https://api.example.com/status | bash -c 'cat > status.json'
      - run: |
          curl -fsSLo install.sh https://example.com/install.sh \
            && sha256sum -c install.sh.sha256
```

## `typosquatted-action`

Action owners one edit away from a well-known publisher may be typosquats.

**Non-compliant**

`tests/fixtures/rules/typosquatted-action.before.yml`

```yaml
name: Typosquatting
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actons/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: typosquatted-action
      - uses: action/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: typosquatted-action
      - uses: githbu/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: typosquatted-action
      - uses: Actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
      - uses: docker/login-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: acme/actions@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actionsx/prettier@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  reuse:
    uses: dokcer/workflows/.github/workflows/build.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: typosquatted-action
```

**Compliant**

`tests/fixtures/rules/typosquatted-action.clean.yml`

```yaml
name: Typosquatting
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: Actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: docker/login-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: acme/actions@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  reuse:
    uses: docker/workflows/.github/workflows/build.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## `unsigned-release`

Release assets uploaded by a workflow need a signature or an attestation in the same workflow.

**Non-compliant**

`tests/fixtures/rules/unsigned-release.before.yml`

```yaml
name: Unsigned releases
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  softprops-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4 # expect: unsigned-release
        with:
          files: dist/*
          fail_on_unmatched_files: true
  ncipollo-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: ncipollo/release-action@4197432cf2a5d841d2b2bd8b3dff50ec1284542b # expect: unsigned-release
        with:
          artifacts: "dist/*.tar.gz,dist/*.zip"
  gh-upload:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: gh release upload "${GITHUB_REF_NAME}" dist/* --repo "${GITHUB_REPOSITORY}" # expect: unsigned-release
        env:
          GH_TOKEN: ${{ github.token }}
  gh-create:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: gh release create "${GITHUB_REF_NAME}" dist/*.tar.gz --verify-tag # expect: unsigned-release
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
  files-from-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      # The files come from an expression, so the file does not show that any is uploaded.
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          files: ${{ steps.pack.outputs.files }}
          fail_on_unmatched_files: true
  notes-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          body: Release notes only
      # One operand is the tag or a file, and the file does not show which.
      - run: gh release create dist/*.tar.gz
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
      - run: gh release create "${GITHUB_REF_NAME}" --generate-notes
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
  upload-release-asset:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: actions/upload-release-asset@ef2adfe8cb8ebfa540930c452c576b3819990faa # expect: unsigned-release
        with:
          asset_path: dist/app.tar.gz
  svenstaro-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: svenstaro/upload-release-action@29e53e917877a24fad85510ded594ab3c9ca12de # expect: unsigned-release
        with:
          file: dist/app.zip
  mixed-name:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4 # expect: unsigned-release
        with:
          files: dist/app-${{ github.ref_name }}.tar.gz
          fail_on_unmatched_files: true
  asset-from-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      # Nothing but an expression names the file, so the rule does not count it as an upload.
      - uses: actions/upload-release-asset@ef2adfe8cb8ebfa540930c452c576b3819990faa
        with:
          asset_path: ${{ steps.pack.outputs.path }}
```

**Compliant**

`tests/fixtures/rules/unsigned-release.clean.yml`

```yaml
name: Unsigned releases
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  attest:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      # One signing step in an earlier job covers the uploads of the whole workflow.
      - uses: actions/attest-build-provenance@9d57eef8c06cd9d6b433effeeb7a6a77b3ff94ad
        with:
          subject-path: dist/*
  softprops-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          files: dist/*
          fail_on_unmatched_files: true
  ncipollo-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: ncipollo/release-action@4197432cf2a5d841d2b2bd8b3dff50ec1284542b
        with:
          artifacts: "dist/*.tar.gz,dist/*.zip"
  gh-upload:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: gh release upload "${GITHUB_REF_NAME}" dist/* --repo "${GITHUB_REPOSITORY}"
        env:
          GH_TOKEN: ${{ github.token }}
  gh-create:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: gh release create "${GITHUB_REF_NAME}" dist/*.tar.gz --verify-tag
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
  files-from-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      # The files come from an expression, so the file does not show that any is uploaded.
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          files: ${{ steps.pack.outputs.files }}
          fail_on_unmatched_files: true
  notes-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          body: Release notes only
      # One operand is the tag or a file, and the file does not show which.
      - run: gh release create dist/*.tar.gz
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
      - run: gh release create "${GITHUB_REF_NAME}" --generate-notes
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
  upload-release-asset:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: actions/upload-release-asset@ef2adfe8cb8ebfa540930c452c576b3819990faa
        with:
          asset_path: dist/app.tar.gz
  svenstaro-release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: svenstaro/upload-release-action@29e53e917877a24fad85510ded594ab3c9ca12de
        with:
          file: dist/app.zip
  mixed-name:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4
        with:
          files: dist/app-${{ github.ref_name }}.tar.gz
          fail_on_unmatched_files: true
  asset-from-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      # Nothing but an expression names the file, so the rule does not count it as an upload.
      - uses: actions/upload-release-asset@ef2adfe8cb8ebfa540930c452c576b3819990faa
        with:
          asset_path: ${{ steps.pack.outputs.path }}
```

## `script-injection`

Untrusted event data and composite action inputs must not be expanded into scripts with `${{ }}`.

**Non-compliant**

`tests/fixtures/rules/script-injection.before.yml`

```yaml
name: Script injection
on: [issues, pull_request]
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "${{ github.event.issue.title }}" # expect: script-injection
      - run: | # expect: script-injection
          echo "branch ${{ github.head_ref }}"
      - run: echo "${{ github.event.issue.number }}"
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          script: | # expect: script-injection
            console.log("${{ github.event.pull_request.body }}")
      - run: echo "${{ github.event.commits[0].message }}" # expect: script-injection
      - run: echo "${{ github.event.pull_request.head.repo.default_branch }}" # expect: script-injection
      - run: echo "${{ github.sha }} ${{ github.ref }}"
      # Index syntax, upper case, and whole objects read the same untrusted text.
      - run: echo "${{ github.event.issue['title'] }}" # expect: script-injection
      - run: echo "${{ github.event.issue.TITLE }}" # expect: script-injection
      - run: echo '${{ toJSON(github.event.issue) }}' | jq .labels # expect: script-injection
      - run: echo '${{ toJSON(github) }}' # expect: script-injection
      - run: echo "${{ github.event.workflow_run.head_branch }}" # expect: script-injection
      # The run's title is the triggering commit message or pull request title; `changes` holds
      # the text an `edited` event replaced.
      - run: echo "${{ github.event.workflow_run.display_title }}" # expect: script-injection
      - run: echo "${{ github.event.changes.title.from }}" # expect: script-injection
      - run: echo "${{ github.event.changes.body.from }}" # expect: script-injection
      - run: echo "${{ github.event.changes.base.sha.from }}"
      # Spaces inside the index and `}}` inside a string literal do not end the path or expression.
      - run: echo "${{ github.event[ 'issue' ].title }}" # expect: script-injection
      - run: echo "${{ format('}}{0}', github.event.issue.title) }}" # expect: script-injection
      - run: echo "${{ format('it''s }}{0}', github.event.issue.number) }}"
      - run: echo "${{ github.event.issue }} ${{ inputs.github_token }}"
      - run: echo '${{ toJSON(github.event.sender) }}'
      # A scalar leaf serializes to a number or hash; a nested object still carries its text.
      - run: echo '${{ toJSON(github.event.issue.number) }} ${{ toJSON(github.event.pull_request.head.sha) }}'
      - run: echo '${{ toJSON(github.event.pull_request.created_at) }} ${{ toJSON(github.event.issue.html_url) }}'
      - run: echo '${{ toJSON(github.event.pull_request.head) }}' # expect: script-injection
      - run: echo '${{ toJSON(github.event.commits[0]) }}' # expect: script-injection
      - uses: example/action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          title: ${{ github.event.issue.title }}
      # A comparison, `!`, or boolean function returns only true or false, so no text reaches the script.
      - run: |
          if [ "${{ startsWith(github.event.comment.body, '/deploy') }}" = "true" ]; then echo deploy; fi
      - run: echo "is-bug=${{ contains(github.event.issue.labels.*.name, 'bug') }}" >> "${GITHUB_OUTPUT}"
      - run: echo "${{ endsWith(github.event.issue.title, '!') }}"
      - run: echo "${{ github.event.issue.body == '' }}"
      - run: echo "${{ github.event.issue.title != 'a && b' }}"
      - run: echo "${{ !github.event.issue.body }}"
      - run: echo "${{ (github.event.issue.title == 'x') }}"
      - run: echo "${{ contains(github.event.issue.title, 'x') && github.event.issue.body == '' }}"
      # `&&` and `||` return an operand, and these functions return text.
      - run: echo "${{ github.event.issue.body == '' || github.event.issue.body }}" # expect: script-injection
      - run: echo "${{ contains(github.event.issue.title, 'x') && github.event.issue.title }}" # expect: script-injection
      - run: echo "${{ format('{0}', github.event.comment.body) }}" # expect: script-injection
      - run: echo "${{ join(github.event.issue.labels.*.name) }}" # expect: script-injection
      - run: echo "${{ (github.event.issue.title) }}" # expect: script-injection
      - run: echo "${{ format('{0}', github.event.issue.title == 'x') }} ${{ github.event.issue.title }}" # expect: script-injection
```

`tests/fixtures/actions/script-injection.before.yml`

```yaml
name: Pull request report
description: Runs a caller's command, then summarizes and labels the pull request.
inputs:
  command:
    description: Command to run after the build.
    required: true
  title:
    description: Title of the summary.
    default: Build report
  dry-run:
    description: Print the label instead of adding it.
    default: 'false'
runs:
  using: composite
  steps:
    - name: Run the command
      shell: bash
      run: ${{ inputs.command }} # expect: script-injection
    - name: Write the summary
      shell: bash
      env:
        TITLE: ${{ inputs.title }}
      run: echo "## $TITLE" >> "${GITHUB_STEP_SUMMARY}"
    # Comparisons evaluate to true or false, so no input text reaches the script.
    - name: Report the dry run
      if: ${{ inputs.dry-run == 'true' }}
      shell: bash
      run: echo "dry run=${{ inputs.dry-run == 'true' }}"
    - name: Comment
      uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1
      with:
        script: | # expect: script-injection
          await github.rest.issues.createComment({
            ...context.repo,
            issue_number: context.issue.number,
            body: '${{ inputs.title }}',
          })
    # An input passed to another action is not expanded into a script here.
    - name: Upload
      uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
      with:
        name: ${{ inputs.title }}
        path: report/
        if-no-files-found: error
    - name: Label
      shell: bash
      run: | # expect: script-injection
        gh pr edit --add-label "${{ github.event.pull_request.head.ref }}"
```

**Compliant**

`tests/fixtures/rules/script-injection.clean.yml`

```yaml
name: Script injection
on: [issues, pull_request]
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: echo "$ISSUE_TITLE"
      - env:
          HEAD_REF: ${{ github.head_ref }}
        run: |
          echo "branch $HEAD_REF"
      - run: echo "${{ github.event.issue.number }}"
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        env:
          BODY: ${{ github.event.pull_request.body }}
        with:
          script: |
            console.log(process.env.BODY)
      - run: echo "${{ github.sha }} ${{ github.ref }}"
      - env:
          ISSUE: ${{ toJSON(github.event.issue) }}
        run: echo "$ISSUE" | jq .labels
```

`tests/fixtures/actions/script-injection.clean.yml`

```yaml
name: Pull request report
description: Runs a caller's command, then summarizes and labels the pull request.
inputs:
  command:
    description: Command to run after the build.
    required: true
  title:
    description: Title of the summary.
    default: Build report
runs:
  using: composite
  steps:
    - name: Run the command
      shell: bash
      env:
        COMMAND: ${{ inputs.command }}
      run: bash -c "$COMMAND"
    - name: Comment
      uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1
      env:
        TITLE: ${{ inputs.title }}
      with:
        script: |
          await github.rest.issues.createComment({
            ...context.repo,
            issue_number: context.issue.number,
            body: process.env.TITLE,
          })
    - name: Label
      shell: bash
      env:
        HEAD_REF: ${{ github.event.pull_request.head.ref }}
      run: gh pr edit --add-label "$HEAD_REF"
```

## `workflow-input-injection`

String inputs of workflow_dispatch and workflow_call must not be expanded into scripts with `${{ }}`.

**Non-compliant**

`tests/fixtures/rules/workflow-input-injection.before.yml`

```yaml
name: Workflow inputs
on:
  workflow_dispatch:
    inputs:
      version:
        type: string
        required: true
      dry_run:
        type: boolean
      retries:
        type: number
      level:
        type: choice
        options: [info, debug]
      target:
        type: environment
      note: {}
      bare:
      mode:
        type: string
  workflow_call:
    inputs:
      label:
        type: string
      mode:
        type: boolean
      plain: {}
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "${{ inputs.version }}" # expect: workflow-input-injection
      - run: echo "${{ inputs.label }}" # expect: workflow-input-injection
      - run: echo "${{ INPUTS.Version }}" # expect: workflow-input-injection
      - run: echo "${{ inputs['version'] }}" # expect: workflow-input-injection
      - run: echo "${{ github.event.inputs.version }}" # expect: workflow-input-injection
      - run: echo "${{ inputs.version || 'latest' }}" # expect: workflow-input-injection
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          script: | # expect: workflow-input-injection
            console.log("${{ inputs.version }}")
      # A `workflow_dispatch` input with no type is a string. Boolean, number, choice, and environment
      # inputs are not reported, nor are undeclared inputs, a `workflow_call` input with no type (the
      # schema requires one), or an input whose declarations disagree (`mode`).
      - run: echo "${{ inputs.note }}" # expect: workflow-input-injection
      - run: echo "${{ inputs.bare }}" # expect: workflow-input-injection
      - run: echo "${{ inputs.plain }}"
      - run: echo "${{ inputs.dry_run }} ${{ inputs.retries }} ${{ inputs.level }} ${{ inputs.target }}"
      - run: echo "${{ inputs.undeclared }} ${{ inputs.mode }}"
      # A comparison, `!`, `&&`, or a call yields a boolean or another value, so the input does not reach the script.
      - run: echo "${{ inputs.version == 'x' && 'a' || 'b' }} ${{ inputs.version != '' }}"
      - run: echo "${{ !inputs.version }} ${{ contains(inputs.version, 'x') }}"
      - run: echo "${{ inputs.version && 'a' || 'b' }}"
      # script-injection reports a title read through `github.event.inputs`, so this rule does not repeat it.
      - run: echo "${{ github.event.inputs.title }}"
      - uses: example/action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          title: ${{ inputs.version }}
      - env:
          VERSION: ${{ inputs.version }}
        run: echo "$VERSION"
```

**Compliant**

`tests/fixtures/rules/workflow-input-injection.clean.yml`

```yaml
name: Workflow inputs
on:
  workflow_dispatch:
    inputs:
      version:
        type: string
        required: true
      dry_run:
        type: boolean
  workflow_call:
    inputs:
      label:
        type: string
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          VERSION: ${{ inputs.version }}
          LABEL: ${{ inputs.label || 'latest' }}
        run: echo "$VERSION $LABEL"
      - run: echo "${{ inputs.dry_run }}"
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        env:
          VERSION: ${{ inputs.version }}
        with:
          script: console.log(process.env.VERSION)
```

## `github-env-injection`

GITHUB_ENV and GITHUB_PATH must not be written from untrusted data or in privileged runs.

**Non-compliant**

`tests/fixtures/rules/github-env-injection.before.yml`

```yaml
name: Environment file writes
on:
  pull_request_target:
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "NAME=value" >> "$GITHUB_ENV" # expect: github-env-injection
      - run: | # expect: github-env-injection
          echo "$HOME/bin" >> $GITHUB_PATH
      - run: echo "out=1" >> "$GITHUB_OUTPUT"
      # Reading the paths writes nothing.
      - run: |
          echo "$GITHUB_ENV" > debug.txt
          cat "$GITHUB_PATH" | tee path.txt
```

**Compliant**

`tests/fixtures/rules/github-env-injection.clean.yml`

```yaml
name: Environment file writes
on:
  pull_request_target:
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      NAME: value
    steps:
      - run: echo "$HOME/bin/tool"
      - run: echo "out=1" >> "$GITHUB_OUTPUT"
      - run: echo "$GITHUB_ENV" > debug.txt
```

## `llm-prompt-injection`

AI agent actions must not receive untrusted event data or run on events outsiders trigger.

**Non-compliant**

`tests/fixtures/rules/llm-prompt-injection.before.yml`

```yaml
name: Agent on comments
on:
  issue_comment:
    types: [created]
permissions: {}
jobs:
  agent:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: anthropics/claude-code-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: llm-prompt-injection
        with:
          prompt: Review this issue
      - uses: example/labeler@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

**Compliant**

`tests/fixtures/rules/llm-prompt-injection.clean.yml`

```yaml
name: Agent on comments
on:
  issue_comment:
    types: [created]
permissions: {}
jobs:
  agent:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: example/labeler@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## `pwn-request`

Privileged triggers must not check out or run pull request code.

**Non-compliant**

`tests/fixtures/rules/pwn-request.before.yml`

```yaml
name: Privileged PR build
on:
  pull_request_target:
    types: [opened]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: pwn-request
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
      - run: gh pr checkout ${{ github.event.pull_request.number }} # expect: pwn-request
      - run: | # expect: pwn-request
          git fetch origin pull/${{ github.event.number }}/head:pr
          git checkout pr
      # The fork's default branch is the author's code even without a `ref`.
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: pwn-request
        with:
          repository: ${{ github.event.pull_request.head.repo.full_name }}
          persist-credentials: false
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: pwn-request
        with:
          ref: ${{ github.event.pull_request.merge_commit_sha }}
          persist-credentials: false
      - run: | # expect: pwn-request
          git fetch --depth 1 \
            origin "+refs/pull/${{ github.event.number }}/merge"
      - run: | # expect: pwn-request
          git remote add fork "https://github.com/${{ github.event.pull_request.head.repo.full_name }}"
          git fetch fork "${{ github.event.pull_request.head.sha }}" && git switch --detach FETCH_HEAD
      # Index syntax and upper case name the same head.
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: pwn-request
        with:
          ref: ${{ github.event.pull_request['head']['sha'] }}
          persist-credentials: false
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: pwn-request
        with:
          ref: ${{ github.event.pull_request.HEAD.sha }}
          persist-credentials: false
      - run: git fetch origin "${{ github.event.pull_request.head['ref'] }}" # expect: pwn-request
      # Global options before the subcommand, `pull`, and `clone` reach the same code.
      - run: git -C src fetch origin pull/1/head # expect: pwn-request
      - run: git -c protocol.version=2 fetch origin refs/pull/1/merge # expect: pwn-request
      - run: | # expect: pwn-request
          cd src && git --git-dir=.git --work-tree . pull \
            https://github.com/${{ github.event.pull_request.head.repo.full_name }} ${{ github.head_ref }}
      - run: git clone ${{ github.event.pull_request.head.repo.clone_url }} pr # expect: pwn-request
      - run: sudo -u runner /usr/bin/git fetch origin pull/1/head # expect: pwn-request
      # Fetching the base branch and naming the pull request elsewhere is not a checkout.
      - run: |
          git -C pull/ fetch origin main
          git commit -m "Apply review of ${{ github.head_ref }}"
          echo "git fetch origin pull/${{ github.event.number }}/head"
          git fetch origin main
          curl -fsS "https://api.github.com/repos/${{ github.repository }}/pulls/${{ github.event.number }}"
          echo "see https://github.com/${{ github.repository }}/pull/${{ github.event.number }}"
```

**Compliant**

`tests/fixtures/rules/pwn-request.clean.yml`

```yaml
name: Privileged PR build
on:
  pull_request_target:
    types: [opened]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
      - run: gh pr view ${{ github.event.pull_request.number }} --json title
      - run: |
          git fetch origin main
          echo "see https://github.com/${{ github.repository }}/pull/${{ github.event.number }}"
```

## `unchecked-comment-actor`

Jobs an issue comment starts must check who commented before they use secrets or write access.

**Non-compliant**

`tests/fixtures/rules/unchecked-comment-actor.before.yml`

```yaml
name: Comment commands
on:
  issue_comment:
    types: [created]
permissions: {}
jobs:
  deploy: # expect: unchecked-comment-actor
    if: github.event.comment.body == '/deploy'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  inherit: # expect: unchecked-comment-actor
    uses: ./.github/workflows/release.yml
    secrets: inherit
  write-all: # expect: unchecked-comment-actor
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions: write-all
    steps:
      - run: make comment
  gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "gate"
  # A condition of a job it needs does not reach this job unless the gate checks the actor.
  publish: # expect: unchecked-comment-actor
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
  # The job names the event, and the condition still runs it for a comment.
  agent: # expect: unchecked-comment-actor
    if: github.event_name == 'issue_comment' && contains(github.event.comment.body, '@agent')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
    steps:
      - run: make agent
  # `||` keeps a branch that runs for the comment, so the event does not exclude the job.
  sync: # expect: unchecked-comment-actor
    if: github.event_name != 'issue_comment' || contains(github.event.comment.body, '/sync')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make sync
        env:
          SYNC_KEY: ${{ secrets.SYNC_KEY }}
  # The `workflow_dispatch` alternative cannot hold for a comment, but the comment one checks nobody.
  dispatch-or-body: # expect: unchecked-comment-actor
    if: github.event_name == 'workflow_dispatch' || contains(github.event.comment.body, '/release')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make release
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # `!=` excludes one bot and lets every other person in.
  inequality-only: # expect: unchecked-comment-actor
    if: github.actor != 'dependabot[bot]' && contains(github.event.comment.body, '/deploy')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # One alternative of `||` lets everyone through.
  or-alternative: # expect: unchecked-comment-actor
    if: github.actor == 'alice' || github.event.comment.body == '/deploy'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
  # The issue's and the pull request's author are other people than the commenter.
  issue-role: # expect: unchecked-comment-actor
    if: github.event.issue.author_association == 'OWNER'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
  pull-request-role: # expect: unchecked-comment-actor
    if: github.event.pull_request.author_association == 'MEMBER'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
  # The PR-Agent action runs with write access and an API key, and its docs name no actor check.
  pr-agent: # expect: unchecked-comment-actor
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
      pull-requests: write
    steps:
      - uses: Codium-ai/pr-agent@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        env:
          OPENAI_KEY: ${{ secrets.OPENAI_API_KEY }}
  # Bots are let through by `allowed_bots`, so the action's write check does not apply to them.
  claude-bots: # expect: unchecked-comment-actor
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: anthropics/claude-code-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          allowed_bots: '*'
  # A cycle of `needs` checks nothing, so the job after it stays reported.
  loop-a:
    needs: loop-b
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "a"
  loop-b:
    needs: loop-a
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "b"
  cycled: # expect: unchecked-comment-actor
    needs: loop-a
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
  # Only the automatic token, with read access: nothing for this rule to protect.
  token-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: gh api "repos/${GITHUB_REPOSITORY}"
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

**Compliant**

`tests/fixtures/rules/unchecked-comment-actor.clean.yml`

```yaml
name: Comment commands
on:
  issue_comment:
    types: [created]
  push:
    branches: [main]
permissions: {}
jobs:
  # Comment bots answer any commenter, so `issues`, `pull-requests`, and `discussions` writes do not count.
  triage:
    if: github.event.comment.body == '/triage'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      issues: write
      pull-requests: write
      discussions: write
    steps:
      - run: gh issue edit "${NUMBER}" --add-label triage
        env:
          GH_TOKEN: ${{ github.token }}
          NUMBER: ${{ github.event.issue.number }}
  member-only:
    if: github.event.comment.author_association == 'MEMBER' && github.event.comment.body == '/deploy'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  listed-actors:
    if: ${{ contains(fromJSON('["alice","bob"]'), github.event.comment.user.login) }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  step-checks-actor:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - if: github.actor == 'alice'
        run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  environment-gated:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  lookup-by-script:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: |
          level=$(gh api "repos/${GITHUB_REPOSITORY}/collaborators/${ACTOR}/permission" --jq .permission)
          test "$level" = admin
        env:
          GH_TOKEN: ${{ github.token }}
          ACTOR: ${{ github.event.comment.user.login }}
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  lookup-by-action:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: example-org/check-user-permission@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # The action refuses commenters without write access, and no bypass input is set.
  claude-default:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: anthropics/claude-code-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          prompt: Review this comment
  # The commenter's role, read through `env`, is a check the job can make.
  env-role:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    env:
      ASSOC: ${{ github.event.comment.author_association }}
    steps:
      - run: test "$ASSOC" = MEMBER && make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  script-role:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          script: |
            if (context.payload.comment.author_association !== 'MEMBER') core.setFailed('not a member');
      - run: make deploy
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  checked-by-gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    if: github.event.comment.author_association == 'OWNER'
    steps:
      - run: echo "gate"
  # The gate is two jobs back, and a skipped gate skips every job after it.
  middle:
    needs: checked-by-gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "middle"
  transitive:
    needs: middle
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  publish:
    needs: checked-by-gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # A job that names the event may not run for the comment, so it is not an outsider's job.
  push-only:
    if: github.event_name == 'push'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make release
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # The `workflow_dispatch` alternative cannot hold for a comment, so the actor check of the other holds.
  dispatch-or-actor:
    if: github.event_name == 'workflow_dispatch' || github.actor == 'tagbot'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make release
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  # Only `push` runs this job, so the comment cannot start it.
  push-and-main:
    if: github.event_name != 'issue_comment' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make release
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
  read-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: make test
```

## `unchecked-label-actor`

Jobs a label starts must check who applied the label before they use secrets or write access.

**Non-compliant**

`tests/fixtures/rules/unchecked-label-actor.before.yml`

```yaml
name: Label triggers
on:
  pull_request_target:
    types: [labeled]
permissions: {}
jobs:
  # The label's name says what was requested, not who requested it.
  preview: # expect: unchecked-label-actor
    if: github.event.label.name == 'safe to test'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: make preview
        env:
          PREVIEW_TOKEN: ${{ secrets.PREVIEW_TOKEN }}
  # A head SHA pins the code, but it does not show who applied the label.
  review-build: # expect: unchecked-label-actor
    if: github.event.label.name == 'reviewed'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make build
        env:
          PUBLISH_TOKEN: ${{ secrets.PUBLISH_TOKEN }}
  # Only the automatic token with read access: nothing for this rule to protect.
  token-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: make test
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

**Compliant**

`tests/fixtures/rules/unchecked-label-actor.clean.yml`

```yaml
name: Label triggers
on:
  pull_request_target:
    types: [labeled, unlabeled]
permissions: {}
jobs:
  sender-only:
    if: github.event.sender.login == 'maintainer'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
        env:
          PUBLISH_TOKEN: ${{ secrets.PUBLISH_TOKEN }}
  step-checks-actor:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - if: contains(fromJSON('["maintainer","release-bot"]'), github.triggering_actor)
        run: make publish
        env:
          PUBLISH_TOKEN: ${{ secrets.PUBLISH_TOKEN }}
  environment-gated:
    environment: preview
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make preview
        env:
          PREVIEW_TOKEN: ${{ secrets.PREVIEW_TOKEN }}
  lookup-by-script:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          script: |
            const { data } = await github.rest.repos.getCollaboratorPermissionLevel({
              owner: context.repo.owner,
              repo: context.repo.repo,
              username: context.payload.sender.login,
            });
            if (data.permission !== 'admin') core.setFailed('not an admin');
      - run: make publish
        env:
          PUBLISH_TOKEN: ${{ secrets.PUBLISH_TOKEN }}
  checked-by-gate:
    if: github.event.sender.login == 'maintainer'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "gate"
  publish:
    needs: checked-by-gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: make publish
        env:
          PUBLISH_TOKEN: ${{ secrets.PUBLISH_TOKEN }}
  # A comment bot's `pull-requests` write does not count, and it reads no secret.
  comment:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - run: gh pr comment "${NUMBER}" --body "Queued"
        env:
          GH_TOKEN: ${{ github.token }}
          NUMBER: ${{ github.event.number }}
  # Nothing here is privileged: it reads no secret and writes nothing.
  label-gate:
    if: github.event.label.name == 'reviewed'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - run: make lint
```

## `unchecked-auto-merge`

Jobs that merge pull requests must check who opened them before they merge.

**Non-compliant**

`tests/fixtures/rules/unchecked-auto-merge.before.yml`

```yaml
name: Auto-merge
on:
  pull_request_target:
    types: [opened, labeled]
  push:
    branches: [main]
  workflow_dispatch:
  workflow_call:
  schedule:
    - cron: '30 2 * * *'
permissions: {}
jobs:
  gh-auto: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gh-admin: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --admin --merge 42
        env:
          GH_TOKEN: ${{ github.token }}
  enable-action: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - uses: peter-evans/enable-pull-request-automerge@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          pull-request-number: ${{ github.event.pull_request.number }}
  pascalgn-empty-labels: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
          MERGE_LABELS: ""
  # An `||` alternative that names nobody lets every pull request through.
  or-alternative: # expect: unchecked-auto-merge
    if: github.actor == 'dependabot[bot]' || contains(github.event.pull_request.title, 'deps')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # `!=` excludes one person and checks no one else.
  inequality: # expect: unchecked-auto-merge
    if: github.actor != 'alice'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # A condition on the title is not a condition on the author.
  title-only: # expect: unchecked-auto-merge
    if: contains(github.event.pull_request.title, '[auto]')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # Two people compared with each other name nobody.
  same-person: # expect: unchecked-auto-merge
    if: github.actor == github.event.pull_request.user.login
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-skip-verification: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          skip-verification: true
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-continue-on-error: # expect: unchecked-auto-merge
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        continue-on-error: true
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-open:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo gate
  # The gate does not check who opened the pull request, so the merge after it is reported.
  merge-after-gate-open: # expect: unchecked-auto-merge
    needs: gate-open
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # Guards: each condition names the author, the label, or the head repository, and a fetch step stops the job.
  dependabot-actor:
    if: github.actor == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  dependabot-author:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  member-author:
    if: github.event.pull_request.author_association == 'MEMBER'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  label-guard:
    if: github.event.label.name == 'automerge'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  own-repository:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  not-fork:
    if: github.event.pull_request.head.repo.fork == false
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  mixed-alternatives:
    if: github.actor == 'dependabot[bot]' || contains(github.event.pull_request.labels.*.name, 'automerge')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # The names are not in the file, but the condition still compares the author with one.
  variable-author:
    if: github.event.pull_request.user.login == vars.UPDATE_BOT
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  script-check:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: author
        run: |
          author="$(jq -r .pull_request.user.login "${GITHUB_EVENT_PATH}")"
          [ "$author" = "renovate[bot]" ] && echo "allowed=true" >> "${GITHUB_OUTPUT}"
      - if: steps.author.outputs.allowed == 'true'
        run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    outputs:
      dependabot: ${{ github.actor == 'dependabot[bot]' }}
    steps:
      - run: echo gate
  merge-after-gate-output:
    needs: gate-output
    if: needs.gate-output.outputs.dependabot == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-guard:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-skip-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          skip-commit-verification: true
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-guarded:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
  merge-after-gate-guarded:
    needs: gate-guarded
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  pascalgn-default-labels:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
  pascalgn-required-label:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
          MERGE_LABELS: automerge
  # Only a writer, the repository, or a calling workflow starts the events that this condition leaves.
  trusted-events:
    if: github.event_name != 'pull_request_target'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --admin --merge 42
        env:
          GH_TOKEN: ${{ github.token }}
  own-pull-request:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr create --fill --base main
        env:
          GH_TOKEN: ${{ github.token }}
      - run: gh pr merge --auto --squash
        env:
          GH_TOKEN: ${{ github.token }}
  read-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr view "$PR_URL" --json state
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
```

**Compliant**

`tests/fixtures/rules/unchecked-auto-merge.clean.yml`

```yaml
name: Auto-merge
on:
  pull_request_target:
    types: [opened, labeled]
  push:
    branches: [main]
  workflow_dispatch:
  workflow_call:
  schedule:
    - cron: '30 2 * * *'
permissions: {}
jobs:
  gh-auto:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gh-admin:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --admin --merge 42
        env:
          GH_TOKEN: ${{ github.token }}
  enable-action:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - uses: peter-evans/enable-pull-request-automerge@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          pull-request-number: ${{ github.event.pull_request.number }}
  pascalgn-empty-labels:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
          MERGE_LABELS: automerge
  or-alternative:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  inequality:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  title-only:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  same-person:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-skip-verification:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          skip-verification: false
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-continue-on-error:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        continue-on-error: false
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-open:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo gate
  merge-after-gate-open:
    needs: gate-open
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  dependabot-actor:
    if: github.actor == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  dependabot-author:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  member-author:
    if: github.event.pull_request.author_association == 'MEMBER'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  label-guard:
    if: github.event.label.name == 'automerge'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  own-repository:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  not-fork:
    if: github.event.pull_request.head.repo.fork == false
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  mixed-alternatives:
    if: github.actor == 'dependabot[bot]' || contains(github.event.pull_request.labels.*.name, 'automerge')
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  # The names are not in the file, but the condition still compares the author with one.
  variable-author:
    if: github.event.pull_request.user.login == vars.UPDATE_BOT
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  script-check:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: author
        run: |
          author="$(jq -r .pull_request.user.login "${GITHUB_EVENT_PATH}")"
          [ "$author" = "renovate[bot]" ] && echo "allowed=true" >> "${GITHUB_OUTPUT}"
      - if: steps.author.outputs.allowed == 'true'
        run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-output:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    outputs:
      dependabot: ${{ github.actor == 'dependabot[bot]' }}
    steps:
      - run: echo gate
  merge-after-gate-output:
    needs: gate-output
    if: needs.gate-output.outputs.dependabot == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-guard:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  fetch-skip-commit:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
        with:
          skip-commit-verification: true
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  gate-guarded:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      pull-requests: write
    steps:
      - id: metadata
        uses: dependabot/fetch-metadata@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v3
  merge-after-gate-guarded:
    needs: gate-guarded
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
  pascalgn-default-labels:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
  pascalgn-required-label:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: pascalgn/automerge-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.16.4
        env:
          GITHUB_TOKEN: ${{ github.token }}
          MERGE_LABELS: automerge
  # Only a writer, the repository, or a calling workflow starts the events that this condition leaves.
  trusted-events:
    if: github.event_name != 'pull_request_target'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr merge --admin --merge 42
        env:
          GH_TOKEN: ${{ github.token }}
  own-pull-request:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr create --fill --base main
        env:
          GH_TOKEN: ${{ github.token }}
      - run: gh pr merge --auto --squash
        env:
          GH_TOKEN: ${{ github.token }}
  read-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr view "$PR_URL" --json state
        env:
          GH_TOKEN: ${{ github.token }}
          PR_URL: ${{ github.event.pull_request.html_url }}
```

## `dangerous-trigger`

pull_request_target and workflow_run run with base repository privileges.

**Non-compliant**

`tests/fixtures/rules/dangerous-trigger.before.yml`

```yaml
name: Triggers
on:
  push:
    branches: [main]
  pull_request_target: # expect: dangerous-trigger
  workflow_run: # expect: dangerous-trigger
    workflows: [CI]
permissions: {}
jobs:
  noop:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo ok
```

**Compliant**

`tests/fixtures/rules/dangerous-trigger.clean.yml`

```yaml
name: Triggers
on:
  push:
    branches: [main]
  pull_request:
permissions: {}
jobs:
  noop:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo ok
```

## `unsafe-if-condition`

Conditions must not be constant, always true, or based on spoofable bot names.

**Non-compliant**

`tests/fixtures/rules/unsafe-if-condition.before.yml`

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ['v*']
  pull_request:
permissions: {}
jobs:
  build:
    # GitHub substitutes each `${{ }}` into one string, and a non-empty string is true.
    if: ${{ github.event_name == 'push' }} || ${{ github.event.pull_request.draft == false }} # expect: unsafe-if-condition
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: changes
        run: echo "lines=$(git diff --stat HEAD~1 | wc -l)" >> "${GITHUB_OUTPUT}"
      - if: ${{ steps.changes.outputs.lines }} == '0' # expect: unsafe-if-condition
        run: echo "nothing changed"
      - if: ${{ github.event.pull_request.additions > 10 }} && ${{ github.event.pull_request.draft }} # expect: unsafe-if-condition
        run: echo "large draft"
      # `&&` binds tighter than the `||` inside the first segment, so that segment is grouped.
      - if: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }} && ${{ !github.event.repository.fork }} # expect: unsafe-if-condition
        run: echo "publish"
      - if: (${{ github.event_name == 'push' }} || ${{ github.event_name == 'release' }}) && ${{ github.ref_type == 'tag' }} # expect: unsafe-if-condition
        run: echo "tagged"
      - if: ${{ github.run_attempt }} > 1 && ${{ github.event_name == 'push' }} != false # expect: unsafe-if-condition
        run: echo "retry"
      # A block scalar keeps its last line break, which ends up after `}}`.
      - if: | # expect: unsafe-if-condition
          ${{ github.event_name == 'push' }}
        run: echo "block"
      - if: |+ # expect: unsafe-if-condition
          ${{ github.event_name == 'push' &&
              github.ref == 'refs/heads/main' }}

        run: echo "kept"
      - if: > # expect: unsafe-if-condition
          ${{ github.event_name == 'push' }} &&
          ${{ startsWith(github.ref, 'refs/tags/') }}
        run: echo "folded"
      - if: # expect: unsafe-if-condition
          ${{ github.event_name == 'push' }} &&
          ${{ github.ref == 'refs/heads/main' }}
        run: echo "plain over two lines"
      - if: '${{ github.ref }} == ''refs/heads/main''' # expect: unsafe-if-condition
        run: echo "single-quoted"
      - if: "!${{ cancelled() }}" # expect: unsafe-if-condition
        run: echo "double-quoted"
      - {if: '${{ github.event_name }} == ''push''', run: echo "flow"} # expect: unsafe-if-condition
      # `}}` and `${{` inside a string literal neither end nor start a segment.
      - if: ${{ contains(github.event.head_commit.message, '}} ${{') }} && ${{ github.event_name == 'push' }} # expect: unsafe-if-condition
        run: echo "literal braces"
      # One expression already.
      - if: ${{ github.event_name == 'push' }}
        run: echo "single"
      - if: >-
          ${{ github.event_name == 'push' &&
              github.ref == 'refs/heads/main' }}
        run: echo "stripped"
      - if: ${{ contains(github.event.head_commit.message, '${{') }}
        run: echo "literal"
      - if: "${{ github.event_name == 'push' }}"
        run: echo "quoted"
```

**Compliant**

`tests/fixtures/rules/unsafe-if-condition.clean.yml`

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ['v*']
  pull_request:
permissions: {}
jobs:
  build:
    if: ${{ github.event_name == 'push' || github.event.pull_request.draft == false }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: changes
        run: echo "lines=$(git diff --stat HEAD~1 | wc -l)" >> "${GITHUB_OUTPUT}"
      - if: ${{ steps.changes.outputs.lines == '0' }}
        run: echo "nothing changed"
      - if: ${{ github.event.pull_request.additions > 10 && github.event.pull_request.draft }}
        run: echo "large draft"
      - if: ${{ (github.ref_type == 'tag' || github.ref == 'refs/heads/main') && !github.event.repository.fork }}
        run: echo "publish"
      - if: |-
          ${{ github.event_name == 'push' &&
              github.ref == 'refs/heads/main' }}
        run: echo "stripped"
      - if: '${{ github.ref == ''refs/heads/main'' }}'
        run: echo "single-quoted"
      - if: ${{ contains(github.event.head_commit.message, '}} ${{') && github.event_name == 'push' }}
        run: echo "literal braces"
```

## `artifact-poisoning`

Artifacts from other runs must not be extracted into the workspace.

**Non-compliant**

`tests/fixtures/rules/artifact-poisoning.before.yml`

```yaml
name: Report
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions: {}
jobs:
  report:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: artifact-poisoning
        with:
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
      - uses: dawidd6/action-download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: artifact-poisoning
        with:
          workflow: ci.yml
      - uses: actions/download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
          path: ${{ runner.temp }}/artifacts
      - uses: actions/download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          name: same-run
```

**Compliant**

`tests/fixtures/rules/artifact-poisoning.clean.yml`

```yaml
name: Report
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions: {}
jobs:
  report:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
          path: ${{ runner.temp }}/artifacts
      - uses: dawidd6/action-download-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          workflow: ci.yml
          path: /tmp/artifacts
```

## `cache-poisoning`

Caches must not be writable from low-trust triggers or restored into release builds.

**Non-compliant**

`tests/fixtures/rules/cache-poisoning.before.yml`

```yaml
name: Release
on:
  push:
    tags: ['v*']
  release:
    types: [published]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      # The release restore, and `~/.cargo` covers `credentials.toml`.
      - uses: actions/cache@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: cache-poisoning, cache-poisoning
        with:
          path: ~/.cargo
          key: cargo
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: cache-poisoning
        with:
          cache: npm
      - uses: actions/setup-go@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: cache-poisoning
      - uses: actions/setup-go@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          cache: false
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      # setup-go's `cache` input defaults to false before v4.
      - uses: actions/setup-go@v3
      - uses: actions/setup-go@v3.6.1 # expect: cache-poisoning
        with:
          cache: true
      - uses: actions/setup-go@v4 # expect: cache-poisoning
      # setup-uv caches by default from v5; from v10 its `auto` default skips release and tag runs.
      - uses: astral-sh/setup-uv@v4
      - uses: astral-sh/setup-uv@v7 # expect: cache-poisoning
      - uses: astral-sh/setup-uv@v10
      - uses: astral-sh/setup-uv@v10 # expect: cache-poisoning
        with:
          enable-cache: true
  publish:
    uses: ./.github/workflows/publish.yml
```

**Compliant**

`tests/fixtures/rules/cache-poisoning.clean.yml`

```yaml
name: Release
on:
  push:
    tags: ['v*']
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actions/setup-go@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          cache: false
```

## `obfuscation`

`uses` paths and expressions must not hide what they reference.

**Non-compliant**

`tests/fixtures/rules/obfuscation.before.yml`

```yaml
name: Obfuscation
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions//checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: obfuscation
      - uses: actions/cache/save/../restore@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: obfuscation
      - uses: github/codeql-action/./init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: obfuscation
      - run: echo ${{ 'hello' }} # expect: obfuscation
      - run: echo ${{ github['event']['issue']['title'] }} # expect: obfuscation
      - uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: docker://ghcr.io/danger/danger-kotlin:1.2.0
      - run: echo ${{ github.event.issue.number }} ${{ matrix['os'] }}
```

**Compliant**

`tests/fixtures/rules/obfuscation.clean.yml`

```yaml
name: Obfuscation
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actions/cache/restore@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: echo hello
      - run: echo ${{ github.event.issue.number }} ${{ matrix['os'] }}
```

## `excessive-permissions`

GITHUB_TOKEN must not get read-all, write-all, or workflow-level write scopes that several jobs inherit.

**Non-compliant**

`tests/fixtures/rules/excessive-permissions.before.yml`

```yaml
name: Permissions
on: [push]
permissions: write-all # expect: excessive-permissions
jobs:
  a:
    permissions: write-all # expect: excessive-permissions
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo a
  b:
    permissions:
      contents: write
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo b
```

**Compliant**

`tests/fixtures/rules/excessive-permissions.clean.yml`

```yaml
name: Permissions
on: [push]
permissions: {}
jobs:
  a:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo a
  b:
    permissions:
      contents: write
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo b
```

## `workflow-level-permissions`

Each job should declare its own `permissions` instead of sharing a workflow-level block.

**Non-compliant**

`tests/fixtures/rules/workflow-level-permissions.before.yml`

```yaml
name: Release
on: [push]
# Jobs without their own block get these scopes, and job blocks make it redundant.
permissions: # expect: workflow-level-permissions
  contents: write
  pull-requests: read
jobs:
  build: # expect: workflow-level-permissions
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Build
        run: make
  call: # expect: workflow-level-permissions
    name: Call
    uses: ./.github/workflows/reusable.yml
  publish:
    name: Publish
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - name: Publish
        run: make publish
```

**Compliant**

`tests/fixtures/rules/workflow-level-permissions.clean.yml`

```yaml
name: Release
on: [push]
# An empty block grants nothing, so it only guards jobs added later.
permissions: {}
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - name: Build
        run: make
  call:
    name: Call
    uses: ./.github/workflows/reusable.yml
    permissions:
      contents: read
  publish:
    name: Publish
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - name: Publish
        run: make publish
```

## `privileged-container`

Containers should not run with `--privileged` in `options`, which gives them every capability and host device.

**Non-compliant**

`tests/fixtures/rules/privileged-container.before.yml`

```yaml
name: Privileged containers
on: push
permissions: {}
jobs:
  job-container:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged # expect: privileged-container
    steps:
      - run: echo job
  job-container-true:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged=true # expect: privileged-container
    steps:
      - run: echo true
  service:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    services:
      dind:
        image: docker:dind
        options: --privileged # expect: privileged-container
    steps:
      - run: echo service
  among-others:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --cpus 1 --privileged --memory 1g # expect: privileged-container
    steps:
      - run: echo others
  last-wins-true:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged=false --privileged # expect: privileged-container
    steps:
      - run: echo last
  self-hosted:
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged # expect: privileged-container
    steps:
      - run: echo self-hosted
  expression-after:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged ${{ matrix.extra }} # expect: privileged-container
    steps:
      - run: echo after
```

**Compliant**

`tests/fixtures/rules/privileged-container.clean.yml`

```yaml
name: Unprivileged containers
on: push
permissions: {}
jobs:
  explicit-false:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged=false
    steps:
      - run: echo false
  last-wins-false:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged --privileged=false
    steps:
      - run: echo last
  quoted-label:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --label "x --privileged"
    steps:
      - run: echo label
  name-value:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    services:
      db:
        image: postgres:16
        options: --name --privileged
    steps:
      - run: echo name
  other-options:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --cpus 1 --health-cmd pg_isready
    steps:
      - run: echo other
  expression-before:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: ${{ matrix.flags }} --privileged
    steps:
      - run: echo before
  expression-glued:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged${{ matrix.suffix }}
    steps:
      - run: echo glued
  invalid-value:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    container:
      image: alpine:3
      options: --privileged=yes
    steps:
      - run: echo invalid
```

## `missing-permissions-block`

Jobs must declare GITHUB_TOKEN permissions instead of relying on defaults.

**Non-compliant**

`tests/fixtures/rules/missing-permissions-block.before.yml`

```yaml
name: Token permissions
on: [push]
jobs:
  build: # expect: missing-permissions-block
    runs-on: ubuntu-22.04
    timeout-minutes: 10
    steps:
      - run: cargo test
  publish:
    runs-on: ubuntu-22.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: echo 'Publish fixture'
  reuse: # expect: missing-permissions-block
    uses: ./.github/workflows/reusable.yml
```

**Compliant**

`tests/fixtures/rules/missing-permissions-block.clean.yml`

```yaml
name: Token permissions
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-22.04
    timeout-minutes: 10
    steps:
      - run: cargo test
  publish:
    runs-on: ubuntu-22.04
    timeout-minutes: 10
    permissions:
      contents: write
    steps:
      - run: echo 'Publish fixture'
  reuse:
    uses: ./.github/workflows/reusable.yml
```

## `oidc-missing-permission`

A step that needs an OIDC token or an attestation needs its scopes in the job's permissions.

**Non-compliant**

`tests/fixtures/rules/oidc-missing-permission.before.yml`

```yaml
name: OIDC missing permission
on: [push]
jobs:
  aws-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6 # expect: oidc-missing-permission
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-empty-block:
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - uses: aws-actions/configure-aws-credentials@v6 # expect: oidc-missing-permission
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-read-all:
    runs-on: ubuntu-24.04
    permissions: read-all
    steps:
      - uses: aws-actions/configure-aws-credentials@v6 # expect: oidc-missing-permission
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-write-all:
    runs-on: ubuntu-24.04
    permissions: write-all
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-chaining:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          role-chaining: true
          aws-region: us-east-1
  aws-token-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          web-identity-token-file: /tmp/token
          aws-region: us-east-1
  aws-mode-from-expression:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          role-chaining: ${{ inputs.chain }}
          aws-region: us-east-1
  aws-static-keys:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
  google-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: google-github-actions/auth@v3 # expect: oidc-missing-permission
        with:
          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g
          service_account: deploy@example.iam.gserviceaccount.com
  google-key-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: google-github-actions/auth@v3
        with:
          credentials_json: ${{ secrets.GOOGLE_CREDENTIALS }}
  azure-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: azure/login@v3 # expect: oidc-missing-permission
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
  azure-creds:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: azure/login@v3
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
  pypi-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1 # expect: oidc-missing-permission
  pypi-with-password:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_API_TOKEN }}
  vault-jwt:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: hashicorp/vault-action@v3 # expect: oidc-missing-permission
        with:
          method: jwt
          url: https://vault.example.com:8200
          role: deploy
  vault-private-key:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: hashicorp/vault-action@v3
        with:
          method: jwt
          role: deploy
          jwtPrivateKey: ${{ secrets.JWT_PRIVATE_KEY }}
  vault-approle:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: hashicorp/vault-action@v3
        with:
          method: approle
          roleId: ${{ secrets.VAULT_ROLE_ID }}
          secretId: ${{ secrets.VAULT_SECRET_ID }}
  attest-without-attestations:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/attest-build-provenance@v4 # expect: oidc-missing-permission
        with:
          subject-path: dist/app
  attest-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/attest@v4 # expect: oidc-missing-permission
        with:
          subject-path: dist/app
  attest-granted:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
      attestations: write
    steps:
      - uses: actions/attest@v4
        with:
          subject-path: dist/app
  sbom-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      attestations: write
      contents: read
    steps:
      - uses: actions/attest-sbom@v4 # expect: oidc-missing-permission
        with:
          subject-path: dist/app
          sbom-path: sbom.json
  pages-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      pages: write
    steps:
      - uses: actions/deploy-pages@v4 # expect: oidc-missing-permission
  pages-granted:
    runs-on: ubuntu-24.04
    permissions:
      pages: write
      id-token: write
    steps:
      - uses: actions/deploy-pages@v4
  no-permissions-anywhere:
    runs-on: ubuntu-24.04
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  reusable-call:
    uses: ./.github/workflows/deploy.yml
    permissions:
      contents: read
  aws-self-hosted-runner:
    runs-on: self-hosted
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-custom-label:
    runs-on: [self-hosted, linux]
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-runner-expression:
    runs-on: ${{ matrix.os }}
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-job-env-token-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    env:
      AWS_WEB_IDENTITY_TOKEN_FILE: /tmp/token
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-step-env-role-chaining:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        env:
          ROLE_CHAINING: "true"
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-earlier-run-sets-key:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: echo "AWS_ACCESS_KEY_ID=${{ secrets.AWS_ACCESS_KEY_ID }}" >> "${GITHUB_ENV}"
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-second-step-of-job:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6 # expect: oidc-missing-permission
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
```

**Compliant**

`tests/fixtures/rules/oidc-missing-permission.clean.yml`

```yaml
name: OIDC missing permission
on: [push]
jobs:
  aws-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-empty-block:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-read-all:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-write-all:
    runs-on: ubuntu-24.04
    permissions: write-all
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-chaining:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          role-chaining: true
          aws-region: us-east-1
  aws-token-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          web-identity-token-file: /tmp/token
          aws-region: us-east-1
  aws-mode-from-expression:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          role-chaining: ${{ inputs.chain }}
          aws-region: us-east-1
  aws-static-keys:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
  google-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: google-github-actions/auth@v3
        with:
          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g
          service_account: deploy@example.iam.gserviceaccount.com
  google-key-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: google-github-actions/auth@v3
        with:
          credentials_json: ${{ secrets.GOOGLE_CREDENTIALS }}
  azure-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: azure/login@v3
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
  azure-creds:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: azure/login@v3
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
  pypi-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
  pypi-with-password:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_API_TOKEN }}
  vault-jwt:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: hashicorp/vault-action@v3
        with:
          method: jwt
          url: https://vault.example.com:8200
          role: deploy
  vault-private-key:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: hashicorp/vault-action@v3
        with:
          method: jwt
          role: deploy
          jwtPrivateKey: ${{ secrets.JWT_PRIVATE_KEY }}
  vault-approle:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: hashicorp/vault-action@v3
        with:
          method: approle
          roleId: ${{ secrets.VAULT_ROLE_ID }}
          secretId: ${{ secrets.VAULT_SECRET_ID }}
  attest-without-attestations:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
      attestations: write
    steps:
      - uses: actions/attest-build-provenance@v4
        with:
          subject-path: dist/app
  attest-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
      attestations: write
    steps:
      - uses: actions/attest@v4
        with:
          subject-path: dist/app
  attest-granted:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
      attestations: write
    steps:
      - uses: actions/attest@v4
        with:
          subject-path: dist/app
  sbom-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      attestations: write
      contents: read
    steps:
      - uses: actions/attest-sbom@v4
        with:
          subject-path: dist/app
          sbom-path: sbom.json
  pages-without-grant:
    runs-on: ubuntu-24.04
    permissions:
      pages: write
      id-token: write
    steps:
      - uses: actions/deploy-pages@v4
  pages-granted:
    runs-on: ubuntu-24.04
    permissions:
      pages: write
      id-token: write
    steps:
      - uses: actions/deploy-pages@v4
  no-permissions-anywhere:
    runs-on: ubuntu-24.04
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  reusable-call:
    uses: ./.github/workflows/deploy.yml
    permissions:
      contents: read
  aws-self-hosted-runner:
    runs-on: self-hosted
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-custom-label:
    runs-on: [self-hosted, linux]
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-runner-expression:
    runs-on: ${{ matrix.os }}
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-job-env-token-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    env:
      AWS_WEB_IDENTITY_TOKEN_FILE: /tmp/token
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-step-env-role-chaining:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        env:
          ROLE_CHAINING: "true"
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-earlier-run-sets-key:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: echo "AWS_ACCESS_KEY_ID=${{ secrets.AWS_ACCESS_KEY_ID }}" >> "${GITHUB_ENV}"
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
  aws-second-step-of-job:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
```

## `long-lived-cloud-keys`

A cloud login should use OIDC instead of a long-lived key stored in `secrets`.

**Non-compliant**

`tests/fixtures/rules/long-lived-cloud-keys.before.yml`

```yaml
name: Long-lived cloud keys
on: [push]
jobs:
  aws-keys:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }} # expect: long-lived-cloud-keys
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
  aws-secret-only:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }} # expect: long-lived-cloud-keys
          aws-region: us-east-1
  google-key-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: google-github-actions/auth@v3
        with:
          credentials_json: ${{ secrets.GOOGLE_CREDENTIALS }} # expect: long-lived-cloud-keys
  azure-creds:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: azure/login@v3
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }} # expect: long-lived-cloud-keys
  aws-oidc:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_TO_ASSUME }}
          aws-region: us-east-1
  aws-keys-from-vars:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ vars.AWS_ACCESS_KEY_ID }}
          aws-region: us-east-1
  google-wif:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
    steps:
      - uses: google-github-actions/auth@v3
        with:
          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g
  aws-session-token:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ secrets.AWS_TEMP_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_TEMP_SECRET_ACCESS_KEY }}
          aws-session-token: ${{ secrets.AWS_TEMP_SESSION_TOKEN }}
          aws-region: us-east-1
```

**Compliant**

`tests/fixtures/rules/long-lived-cloud-keys.clean.yml`

```yaml
name: Long-lived cloud keys
on: [push]
jobs:
  aws-keys:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_TO_ASSUME }}
          aws-region: us-east-1
  aws-secret-only:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_TO_ASSUME }}
          aws-region: us-east-1
  google-key-file:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: google-github-actions/auth@v3
        with:
          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g
          service_account: deploy@example.iam.gserviceaccount.com
  azure-creds:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: azure/login@v3
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
  aws-oidc:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ secrets.AWS_ROLE_TO_ASSUME }}
          aws-region: us-east-1
  aws-keys-from-vars:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ vars.AWS_ACCESS_KEY_ID }}
          aws-region: us-east-1
  google-wif:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
    steps:
      - uses: google-github-actions/auth@v3
        with:
          workload_identity_provider: projects/1/locations/global/workloadIdentityPools/p/providers/g
  aws-session-token:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          aws-access-key-id: ${{ secrets.AWS_TEMP_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_TEMP_SECRET_ACCESS_KEY }}
          aws-session-token: ${{ secrets.AWS_TEMP_SESSION_TOKEN }}
          aws-region: us-east-1
```

## `secrets-exposure`

Secrets must not be exposed to every step, printed by a step, or read in bulk.

**Non-compliant**

`tests/fixtures/rules/secrets-exposure.before.yml`

```yaml
name: Secrets
on: [push]
permissions: {}
env:
  TOKEN: ${{ secrets.DEPLOY_TOKEN }} # expect: secrets-exposure
  T2: ${{ SECRETS.OTHER }} # expect: secrets-exposure
  T3: ${{ secrets['THIRD'] }} # expect: secrets-exposure
  T4: ${{ secrets [ 'FOURTH' ] }} # expect: secrets-exposure
  # Text that only looks like the context, in a literal or a longer name.
  NOT_SECRET: ${{ 'secrets.NOPE' }}
  NOT_SECRET_2: ${{ env.my_secrets.value }}
  MODE: production
  PARSED: ${{ fromJSON(secrets.CREDS).password }} # expect: secrets-exposure
jobs:
  deploy:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo '${{ toJSON(secrets) }}' > secrets.json # expect: secrets-exposure
      - env:
          VALUE: ${{ secrets[format('TOKEN_{0}', github.ref_name)] }} # expect: secrets-exposure
        run: ./deploy
      - env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
        run: ./deploy
  parse:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          PASSWORD: ${{ fromJSON(secrets.CREDS).password }} # expect: secrets-exposure
          KEY: ${{ FROMJSON(secrets['CREDS_KEY']).key }} # expect: secrets-exposure
          WHOLE: ${{ fromJSON(toJSON(secrets)).DEPLOY_TOKEN }} # expect: secrets-exposure
        run: ./deploy
      # A parsed input or literal, and a secret that is not parsed, are not this check.
      - env:
          INPUT: ${{ fromJSON(inputs.json).secrets }}
          LITERAL: ${{ fromJSON('{"secrets.x":1}').x }}
          PLAIN: ${{ secrets.CREDS }}
        run: ./deploy
```

**Compliant**

`tests/fixtures/rules/secrets-exposure.clean.yml`

```yaml
name: Secrets
on: [push]
permissions: {}
env:
  MODE: production
jobs:
  deploy:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
        run: ./deploy
```

## `job-level-secrets`

A secret in a job's `env` reaches every step; pass it to the step that reads it.

**Non-compliant**

`tests/fixtures/rules/job-level-secrets.before.yml`

```yaml
name: Job env
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      NPM_TOKEN: ${{ secrets.NPM_TOKEN }} # expect: job-level-secrets
      MODE: release
    steps:
      - run: make
      - run: make publish
  mixed:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      REGISTRY: https://${{ secrets.REGISTRY_HOST }}/npm # expect: job-level-secrets
      GH_TOKEN: ${{ secrets.GITHUB_TOKEN }} # expect: job-level-secrets
    steps:
      - run: make
      - run: make publish
  one-step:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
    steps:
      - run: make publish
  not-secrets:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      TOKEN: ${{ github.token }}
      NOT_SECRET: ${{ 'secrets.NOPE' }}
      TEXT: ${{ env.my_secrets.value }}
      SELECTED: ${{ secrets[format('KEY_{0}', github.ref_name)] }}
    steps:
      - run: make
      - run: make publish
  step-env:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: make publish
      - run: make
  fallback:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      NPM_TOKEN: ${{ secrets.NPM_TOKEN || '' }} # expect: job-level-secrets
      HAS_NPM: ${{ secrets.NPM_TOKEN != '' }}
    steps:
      - run: make
      - run: make publish
```

**Compliant**

`tests/fixtures/rules/job-level-secrets.clean.yml`

```yaml
name: Job env
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      MODE: release
    steps:
      - run: make
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: make publish
  mixed:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
      - env:
          REGISTRY: https://${{ secrets.REGISTRY_HOST }}/npm
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: make publish
  one-step:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
    steps:
      - run: make publish
  not-secrets:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      TOKEN: ${{ github.token }}
      NOT_SECRET: ${{ 'secrets.NOPE' }}
      TEXT: ${{ env.my_secrets.value }}
      SELECTED: ${{ secrets[format('KEY_{0}', github.ref_name)] }}
    steps:
      - run: make
      - run: make publish
  step-env:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: make publish
      - run: make
  fallback:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      HAS_NPM: ${{ secrets.NPM_TOKEN != '' }}
    steps:
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN || '' }}
        run: make
      - run: make publish
```

## `secrets-inherit`

Reusable workflow calls should pass only the secrets they need.

**Non-compliant**

`tests/fixtures/rules/secrets-inherit.before.yml`

```yaml
name: Reusable workflow secrets
on: [workflow_dispatch]
permissions: { contents: read }
jobs:
  local:
    uses: ./.github/workflows/build.yml
    secrets: inherit # expect: secrets-inherit
  remote:
    uses: example/workflows/.github/workflows/deploy.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    secrets: inherit # expect: secrets-inherit
  selected:
    uses: example/workflows/.github/workflows/deploy.yml@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    secrets:
      deploy-token: ${{ secrets.DEPLOY_TOKEN }}
  none:
    uses: ./.github/workflows/build.yml
```

**Compliant**

`tests/fixtures/rules/secrets-inherit.clean.yml`

```yaml
name: Reusable workflow secrets
on: [workflow_dispatch]
permissions: { contents: read }
jobs:
  local:
    uses: ./.github/workflows/build.yml
  remote:
    uses: example/workflows/.github/workflows/deploy.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    secrets:
      deploy-token: ${{ secrets.DEPLOY_TOKEN }}
  selected:
    uses: example/workflows/.github/workflows/deploy.yml@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    secrets:
      deploy-token: ${{ secrets.DEPLOY_TOKEN }}
  none:
    uses: ./.github/workflows/build.yml
```

## `hardcoded-credentials`

Passwords and access tokens must not be written in workflows.

**Non-compliant**

`tests/fixtures/rules/hardcoded-credentials.before.yml`

```yaml
name: Credentials
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: ghcr.io/example/app:1
      credentials:
        username: ci
        password: hunter2 # expect: hardcoded-credentials
    services:
      db:
        image: postgres:16
        credentials:
          username: ci
          password: ${{ secrets.DB_PASSWORD }}
    steps:
      - run: | # expect: hardcoded-credentials
          curl -H "Authorization: token ghp_000000000000000000000000000000000000" https://api.github.com
      - env:
          AWS_ACCESS_KEY_ID: AKIAIOSFODNN7EXAMPLE # expect: hardcoded-credentials
          REGION: us-east-1
        run: ./deploy
```

**Compliant**

`tests/fixtures/rules/hardcoded-credentials.clean.yml`

```yaml
name: Credentials
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: ghcr.io/example/app:1
      credentials:
        username: ci
        password: ${{ secrets.REGISTRY_PASSWORD }}
    steps:
      - env:
          TOKEN: ${{ secrets.API_TOKEN }}
        run: |
          curl -H "Authorization: token $TOKEN" https://api.github.com
      - env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          REGION: us-east-1
        run: ./deploy
```

## `persist-credentials`

actions/checkout must not leave the token on disk for later steps; there is no automatic fix when a later step pushes with it, `true` is explicit, or the checkout predates v2.

**Non-compliant**

`tests/fixtures/rules/persist-credentials.before.yml`

```yaml
name: Checkout credentials
on: [push]
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0 # expect: persist-credentials
      - name: Build
        run: cargo test
  package:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout for packaging
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0 # expect: persist-credentials
        with:
          fetch-depth: 0 # Keep tags for release notes.
      - uses: actions/cache@9a2ac9cf5c153b7fae9bf08707503731d4c640be # v4.2.0
        with:
          path: target
          key: build-cache
      - name: Checkout release notes
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0 # expect: persist-credentials
        with:
          path: release-notes
  already-safe:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with: { persist-credentials: false }
  mixed-case:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      # GitHub resolves action names case-insensitively.
      - uses: Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0 # expect: persist-credentials
      - run: make docs
  tag-notes:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0 # expect: persist-credentials
      - name: Print the tag command
        run: echo "Tag ready; publish it with git push origin v1.2.3"
      - run: git log -1 --format=%H
```

`tests/fixtures/actions/persist-credentials.before.yml`

```yaml
name: Check out with tags
description: Checks out the repository with its tags for version detection.
runs:
  using: composite
  steps:
    # Not fixed: the steps that run after the action are in the caller's workflow.
    - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0 # expect: persist-credentials
      with:
        fetch-depth: 0
    - name: Describe
      shell: bash
      run: git describe --tags
```

**Compliant**

`tests/fixtures/rules/persist-credentials.clean.yml`

```yaml
name: Checkout credentials
on: [push]
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - name: Build
        run: cargo test
  package:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout for packaging
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0 # Keep tags for release notes.
          persist-credentials: false # No push is needed here.
      - uses: actions/cache@9a2ac9cf5c153b7fae9bf08707503731d4c640be # v4.2.0
        with:
          path: target
          key: build-cache
      - name: Checkout release notes
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          path: release-notes
          persist-credentials: false
  already-safe:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with: { persist-credentials: false }
  mixed-case:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: make docs
  tag-notes:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - name: Print the tag command
        run: echo "Tag ready; publish it with git push origin v1.2.3"
      - run: git log -1 --format=%H
```

`tests/fixtures/actions/persist-credentials.clean.yml`

```yaml
name: Check out with tags
description: Checks out the repository with its tags for version detection.
runs:
  using: composite
  steps:
    - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0
      with:
        fetch-depth: 0
        persist-credentials: false
    - name: Describe
      shell: bash
      run: git describe --tags
```

## `oidc-misconfig`

`id-token: write` must be scoped to the job that needs it.

**Non-compliant**

`tests/fixtures/rules/oidc-misconfig.before.yml`

```yaml
name: OIDC
on: [push]
permissions:
  contents: read
  id-token: write # expect: oidc-misconfig
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo test
  deploy:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo deploy
```

**Compliant**

`tests/fixtures/rules/oidc-misconfig.clean.yml`

```yaml
name: OIDC
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo test
  deploy:
    permissions:
      id-token: write
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo deploy
```

## `unprotected-deployment`

Jobs that deploy must name an environment, so its protection rules can hold the deployment.

**Non-compliant**

`tests/fixtures/rules/unprotected-deployment.before.yml`

```yaml
name: Deploy
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
permissions: {}
jobs:
  kubectl-apply: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kubectl-namespace: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: aws-actions/configure-aws-credentials@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
      - run: kubectl -n prod --context prod-cluster apply -f prod.yml
  helm-upgrade: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      id-token: write
      contents: read
    steps:
      - run: helm lint ./chart
      - run: helm upgrade --install web ./chart --namespace prod
  kubectl-self-hosted: # expect: unprotected-deployment
    runs-on: [self-hosted, prod]
    timeout-minutes: 10
    steps:
      - run: kubectl patch deployment web -p '{}'
  terraform-apply: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform -chdir=infra apply -auto-approve
  sam-deploy: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: sam deploy --no-confirm-changeset
  pages: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
  gh-pages-branch: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: peaceiris/actions-gh-pages@b9fa2717ebe8607b70f4407b3286c90b4983a6a1
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: ./public
  wrangler-deploy: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          apiToken: ${{ secrets.CLOUDFLARE_API_TOKEN }}
  wrangler-pages-deploy: # expect: unprotected-deployment
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          command: pages deploy dist
  wrangler-whoami:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          command: whoami
  kubectl-no-access:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
  kubectl-dry-run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply --dry-run=server -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  helm-dry-run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: helm upgrade --install web ./chart --dry-run
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kind-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kind create cluster
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  minikube-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: minikube start
      - run: helm upgrade --install web ./chart
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  k3d-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: k3d cluster create ci
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kind-action-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: helm/kind-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  container-tools-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: container-tools/kind-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: helm install web ./chart
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  setup-kind-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: engineerd/setup-kind@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  setup-minikube-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: medyagh/setup-minikube@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  k3d-action-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: AbsaOSS/k3d-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  minikube-kubectl:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: ./ci/start.sh && minikube kubectl -- get nodes
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  # The job creates the cloud cluster that it changes, so nobody uses it.
  own-cloud-cluster:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: aws-actions/configure-aws-credentials@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/test
      - run: eksctl create cluster -f cluster.yml
      - run: helm install web ./chart
  named:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  expression:
    environment: ${{ inputs.environment }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform apply -auto-approve
  mapping:
    environment:
      name: production
      url: https://example.com
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
  empty-environment: # expect: unprotected-deployment
    environment:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform apply -auto-approve
  read-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl get pods -n prod
      - run: terraform plan -out=tfplan
      - run: helm lint ./chart
  # A reusable workflow call has no steps, so the called workflow is checked in its own file.
  called:
    uses: ./.github/workflows/deploy.yml
    secrets: inherit
```

**Compliant**

`tests/fixtures/rules/unprotected-deployment.clean.yml`

```yaml
name: Deploy
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
permissions: {}
jobs:
  kubectl-apply:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kubectl-namespace:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: aws-actions/configure-aws-credentials@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
      - run: kubectl -n prod --context prod-cluster apply -f prod.yml
  helm-upgrade:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      id-token: write
      contents: read
    steps:
      - run: helm lint ./chart
      - run: helm upgrade --install web ./chart --namespace prod
  kubectl-self-hosted:
    environment: production
    runs-on: [self-hosted, prod]
    timeout-minutes: 10
    steps:
      - run: kubectl patch deployment web -p '{}'
  terraform-apply:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform -chdir=infra apply -auto-approve
  sam-deploy:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: sam deploy --no-confirm-changeset
  pages:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
  gh-pages-branch:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: peaceiris/actions-gh-pages@b9fa2717ebe8607b70f4407b3286c90b4983a6a1
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: ./public
  wrangler-deploy:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          apiToken: ${{ secrets.CLOUDFLARE_API_TOKEN }}
  wrangler-pages-deploy:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          command: pages deploy dist
  wrangler-whoami:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: cloudflare/wrangler-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          command: whoami
  kubectl-no-access:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
  kubectl-dry-run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply --dry-run=server -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  helm-dry-run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: helm upgrade --install web ./chart --dry-run
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kind-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kind create cluster
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  minikube-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: minikube start
      - run: helm upgrade --install web ./chart
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  k3d-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: k3d cluster create ci
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  kind-action-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: helm/kind-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  container-tools-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: container-tools/kind-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: helm install web ./chart
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  setup-kind-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: engineerd/setup-kind@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  setup-minikube-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: medyagh/setup-minikube@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  k3d-action-local:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: AbsaOSS/k3d-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  minikube-kubectl:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: ./ci/start.sh && minikube kubectl -- get nodes
      - run: kubectl apply -f deploy.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  # The job creates the cloud cluster that it changes, so nobody uses it.
  own-cloud-cluster:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: aws-actions/configure-aws-credentials@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/test
      - run: eksctl create cluster -f cluster.yml
      - run: helm install web ./chart
  named:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl apply -f prod.yml
        env:
          KUBE_CONFIG: ${{ secrets.KUBE_CONFIG }}
  expression:
    environment: ${{ inputs.environment }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform apply -auto-approve
  mapping:
    environment:
      name: production
      url: https://example.com
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346
  empty-environment:
    environment: production
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: terraform apply -auto-approve
  read-only:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: kubectl get pods -n prod
      - run: terraform plan -out=tfplan
      - run: helm lint ./chart
  # A reusable workflow call has no steps, so the called workflow is checked in its own file.
  called:
    uses: ./.github/workflows/deploy.yml
    secrets: inherit
```

## `runtime-monitoring`

Jobs should start with a runtime monitor such as harden-runner.

**Non-compliant**

`tests/fixtures/rules/runtime-monitoring.before.yml`

```yaml
name: Monitoring
on: [push]
permissions: {}
jobs:
  build: # expect: runtime-monitoring
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
  hardened:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
  reuse:
    uses: ./.github/workflows/reusable.yml
  # harden-runner needs sudo on the VM, so it cannot monitor a container job on a hosted runner:
  # https://github.com/step-security/harden-runner/blob/main/docs/limitations.md
  in-container:
    runs-on: ubuntu-24.04
    container: node:22@sha256:0000000000000000000000000000000000000000000000000000000000000000
    timeout-minutes: 10
    steps:
      - run: npm test
  slim:
    runs-on: ubuntu-slim
    timeout-minutes: 10
    steps:
      - run: echo slim
  self-hosted-container: # expect: runtime-monitoring
    runs-on: [self-hosted, linux]
    container: node:22@sha256:0000000000000000000000000000000000000000000000000000000000000000
    timeout-minutes: 10
    steps:
      - run: npm test
  # Audit on a Linux runner: reported at the input, in every job that names one.
  audit-self-hosted:
    runs-on: [self-hosted, linux]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
  audit-self-hosted-container:
    runs-on: [self-hosted, linux]
    container: node:22@sha256:0000000000000000000000000000000000000000000000000000000000000000
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
  # `core.getInput` trims the value, so surrounding spaces still select audit mode.
  audit-spaces:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: " audit " # expect: runtime-monitoring
  audit-late: # expect: runtime-monitoring
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
  # `use-policy-store: false` fetches no policy, so the audit stays.
  audit-store-off:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
          use-policy-store: false
  audit-matrix:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-24.04, ubuntu-22.04]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
  audit-matrix-path:
    runs-on: ${{ matrix.config.os }}
    strategy:
      matrix:
        config:
          - os: [self-hosted, linux]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit # expect: runtime-monitoring
```

**Compliant**

`tests/fixtures/rules/runtime-monitoring.clean.yml`

```yaml
name: Monitoring
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: block
          allowed-endpoints: github.com:443
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  reuse:
    uses: ./.github/workflows/reusable.yml
  # Audit is reported only on a Linux runner, so these jobs run it where it is the only mode.
  audit-windows:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  audit-macos:
    runs-on: macos-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  audit-self-hosted-windows:
    runs-on: [self-hosted, windows]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  # The labels show no system, so the runner is not known to be Linux.
  audit-no-system-label:
    runs-on: [self-hosted, x64]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  audit-custom-label:
    runs-on: [self-hosted, linux, gpu]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  # harden-runner does not monitor ubuntu-slim, nor a container job on a hosted runner.
  audit-slim:
    runs-on: ubuntu-slim
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  audit-hosted-container:
    runs-on: ubuntu-24.04
    container: node:22@sha256:0000000000000000000000000000000000000000000000000000000000000000
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  # Only the literal `audit` counts. `Audit` fails the job, so it is not a silent audit.
  audit-capitalized:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: Audit
  # An expression may be `block`, and a missing input is `block` by default.
  expression-policy:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: ${{ inputs.egress }}
  missing-policy-input:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          allowed-endpoints: github.com:443
  # A named policy or the policy store may set the egress mode, so the input is not read here.
  named-policy:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
          policy: team-policy
  policy-store:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
          use-policy-store: true
  policy-store-expression:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
          use-policy-store: ${{ inputs.store }}
  # A matrix counts only when every value it shows is a Linux label.
  matrix-with-windows:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-latest]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
  matrix-with-expression:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-24.04, "${{ inputs.os }}"]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          egress-policy: audit
```

## `runner-versioning`

`runs-on` should name a fixed image version, not `-latest`.

**Non-compliant**

`tests/fixtures/rules/runner-versioning.before.yml`

```yaml
name: Runner labels
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest # expect: runner-versioning
    timeout-minutes: 10
    steps:
      - run: echo a
  b:
    runs-on: [windows-latest] # expect: runner-versioning
    timeout-minutes: 10
    steps:
      - run: echo b
  c:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo c
  d:
    strategy:
      matrix:
        os: [ubuntu-24.04, macos-latest]
    runs-on: ${{ matrix.os }} # expect: runner-versioning
    timeout-minutes: 10
    steps:
      - run: echo d
```

**Compliant**

`tests/fixtures/rules/runner-versioning.clean.yml`

```yaml
name: Runner labels
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo a
  b:
    runs-on: [windows-2025]
    timeout-minutes: 10
    steps:
      - run: echo b
```

## `missing-timeout`

Jobs should set `timeout-minutes`.

**Non-compliant**

`tests/fixtures/rules/missing-timeout.before.yml`

```yaml
name: Job timeouts
on: [push]
permissions: { contents: read }
jobs:
  build: # expect: missing-timeout
    runs-on: [self-hosted, linux]
    steps:
      - run: cargo build --release
      - run: cargo test
  verify:
    runs-on: ubuntu-22.04
    timeout-minutes: 20
    steps:
      - run: cargo fmt --check
  deploy: # expect: missing-timeout
    runs-on: ubuntu-22.04
    environment: staging
    steps:
      - run: echo 'Deploy fixture'
  reuse:
    uses: ./.github/workflows/reusable.yml
```

**Compliant**

`tests/fixtures/rules/missing-timeout.clean.yml`

```yaml
name: Job timeouts
on: [push]
permissions: { contents: read }
jobs:
  build:
    runs-on: [self-hosted, linux]
    timeout-minutes: 15
    steps:
      - run: cargo build --release
      - run: cargo test
  verify:
    runs-on: ubuntu-22.04
    timeout-minutes: 20
    steps:
      - run: cargo fmt --check
  deploy:
    runs-on: ubuntu-22.04
    environment: staging
    timeout-minutes: 10
    steps:
      - run: echo 'Deploy fixture'
  reuse:
    uses: ./.github/workflows/reusable.yml
```

## `error-suppression`

`continue-on-error: true` hides failures, and so do actions that pass when they find nothing to upload, attach, or publish; create-pull-request and versions before the fail-fast input have no automatic fix.

**Non-compliant**

`tests/fixtures/rules/error-suppression.before.yml`

```yaml
name: Errors
on: [push]
permissions: {}
jobs:
  a:
    continue-on-error: true # expect: error-suppression
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make lint
        continue-on-error: true # expect: error-suppression
      - run: make test
        continue-on-error: ${{ github.event_name == 'schedule' }}
      - run: make build
        continue-on-error: false
```

**Compliant**

`tests/fixtures/rules/error-suppression.clean.yml`

```yaml
name: Errors
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make lint
      - run: make test
        continue-on-error: ${{ github.event_name == 'schedule' }}
      - run: make build
```

## `missing-concurrency`

CI workflows should cancel superseded runs with a concurrency group.

**Non-compliant**

`tests/fixtures/rules/missing-concurrency.before.yml`

```yaml
name: CI
on: [push, pull_request] # expect: missing-concurrency
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

**Compliant**

`tests/fixtures/rules/missing-concurrency.clean.yml`

```yaml
name: CI
on: [push, pull_request]
permissions: {}
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

## `broad-trigger`

push and pull_request triggers should filter branches, tags, or paths.

**Non-compliant**

`tests/fixtures/rules/broad-trigger.before.yml`

```yaml
name: Triggers
on:
  push: # expect: broad-trigger
  pull_request: # expect: broad-trigger
    types: [opened, synchronize]
  workflow_dispatch:
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

**Compliant**

`tests/fixtures/rules/broad-trigger.clean.yml`

```yaml
name: Triggers
on:
  push:
    branches: [main]
  pull_request:
    types: [opened, synchronize]
    paths: ['src/**']
  workflow_dispatch:
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

## `missing-fork-guard`

Scheduled jobs should skip forks.

**Non-compliant**

`tests/fixtures/rules/missing-fork-guard.before.yml`

```yaml
name: Nightly
on:
  schedule:
    - cron: '0 3 * * *'
permissions: {}
jobs:
  nightly: # expect: missing-fork-guard
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  guarded:
    if: github.repository == 'example/project'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  owner-guarded:
    if: ${{ github.repository_owner == 'example' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  fork-flag-guarded:
    if: ${{ !github.event.repository.fork }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  full-name-guarded:
    if: github.event.repository.full_name == 'example/project'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  publish:
    needs: guarded
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make publish
  announce:
    needs: [nightly, publish]
    if: success()
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make announce
  report: # expect: missing-fork-guard
    needs: guarded
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make report
  cleanup: # expect: missing-fork-guard
    needs: publish
    if: ${{ !cancelled() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make cleanup
  mixed-case-guarded:
    if: GitHub.Repository == 'example/project'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  reversed-guarded:
    if: ${{ 'example/project' == github.repository }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  fork-flag-false:
    if: github.event.repository.fork == false
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  schedule-or-success: # expect: missing-fork-guard
    needs: guarded
    if: success() || github.event_name == 'schedule'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  fork-only: # expect: missing-fork-guard
    if: github.repository != 'example/project'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  not-fork-flag: # expect: missing-fork-guard
    if: github.event.repository.fork
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  negated-guard: # expect: missing-fork-guard
    if: ${{ !(github.repository == 'example/project') }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  negated-fork-only:
    if: ${{ !(github['repository'] != 'example/project') }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
```

**Compliant**

`tests/fixtures/rules/missing-fork-guard.clean.yml`

```yaml
name: Nightly
on:
  schedule:
    - cron: '0 3 * * *'
permissions: {}
jobs:
  nightly:
    if: github.repository == 'example/project'
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make nightly
  publish:
    needs: nightly
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make publish
  report:
    needs: publish
    if: ${{ always() && github.repository == 'example/project' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make report
```

## `missing-matrix`

CI should test more than one OS or toolchain version.

**Non-compliant**

`tests/fixtures/rules/missing-matrix.before.yml`

```yaml
name: CI
on: [push]
permissions: {}
jobs: # expect: missing-matrix
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

**Compliant**

`tests/fixtures/rules/missing-matrix.clean.yml`

```yaml
name: CI
on: [push]
permissions: {}
jobs:
  test:
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    steps:
      - run: make test
```

## `cache-misuse`

Use the setup action's `cache` input instead of a separate actions/cache step.

**Non-compliant**

`tests/fixtures/rules/cache-misuse.before.yml`

```yaml
name: Cache
on: [push]
permissions: {}
jobs:
  node:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actions/cache@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: cache-misuse
        with:
          path: ~/.npm
          key: npm
  rust:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/cache@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          path: ~/.cargo
          key: cargo
  dotnet:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/setup-dotnet@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: actions/cache@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: cache-misuse
        with:
          path: ~/.nuget/packages
          key: nuget
```

**Compliant**

`tests/fixtures/rules/cache-misuse.clean.yml`

```yaml
name: Cache
on: [push]
permissions: {}
jobs:
  node:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          cache: npm
  rust:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/cache@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          path: ~/.cargo
          key: cargo
  dotnet:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/setup-dotnet@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          cache: true
```

## `duplicated-steps`

A job should not repeat a step verbatim.

**Non-compliant**

`tests/fixtures/rules/duplicated-steps.before.yml`

```yaml
name: Duplicates
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
      - run: make test
      - name: Test again
        run: make test # expect: duplicated-steps
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: duplicated-steps
        with:
          persist-credentials: false
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
          path: other
  regenerate:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: before
        run: echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}"
      - run: make generate
      - id: after
        run: echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}"
      - if: steps.before.outputs.sha != steps.after.outputs.sha
        run: echo "generate moved HEAD"
      - name: Snapshot again
        run: echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}" # expect: duplicated-steps
  bench:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: t1
        run: ./clock.sh
      - run: make work
      - id: t2
        run: ./clock.sh
      - run: echo "took $(( ${{ steps['t2'].outputs.ms }} - ${{ steps['t1'].outputs.ms }} ))"
  measure:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: m1
        run: ./measure.sh
      - id: m2
        run: ./measure.sh # expect: duplicated-steps
      - run: |
          # steps.m2 used to feed the summary.
          echo done
```

**Compliant**

`tests/fixtures/rules/duplicated-steps.clean.yml`

```yaml
name: Duplicates
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
      - run: make test
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          persist-credentials: false
          path: other
  regenerate:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - id: before
        run: echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}"
      - run: make generate
      - id: after
        run: echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}"
      - if: steps.before.outputs.sha != steps.after.outputs.sha
        run: echo "generate moved HEAD"
```

## `redundant-setting`

`env` should not be empty, a `shell` should not repeat the default it inherits, and steps that share a shell should set it once in `defaults.run.shell`.

**Non-compliant**

`tests/fixtures/rules/redundant-setting.before.yml`

```yaml
name: Build
on: [push]
permissions: {}
env: {} # expect: redundant-setting
defaults:
  run:
    shell: bash
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env: {} # expect: redundant-setting
    # The job's default repeats the workflow's.
    defaults:
      run:
        shell: bash # expect: redundant-setting
    steps:
      - name: Compile
        run: make
        shell: bash # expect: redundant-setting
        env: {} # expect: redundant-setting
      - name: Checkout
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        env: {} # expect: redundant-setting
        with:
          persist-credentials: false
      - { name: Flow, run: make test, shell: bash } # expect: redundant-setting
      # An explicit shell that differs from the default, even in its arguments, is a choice.
      - name: Strict
        run: make strict
        shell: bash -e {0}
      - name: Python
        run: print(1)
        shell: python
      - name: Variables
        run: make vars
        env:
          # filled in later
      - name: Dynamic
        run: make dynamic
        env: ${{ fromJSON(vars.STEP_ENV) }}
  windows:
    name: Windows
    runs-on: windows-2025
    timeout-minutes: 10
    defaults:
      run:
        shell: pwsh
        working-directory: src
    steps:
      # The nearest default wins: the job's `pwsh` replaces the workflow's `bash`.
      - name: Bash
        run: make
        shell: bash
      - name: Pwsh
        run: Get-ChildItem
        shell: pwsh # expect: redundant-setting
      - name: Default
        run: Get-Item .
  plain:
    name: Plain
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    defaults:
      run:
        working-directory: src
        shell: bash # expect: redundant-setting
    steps:
      - name: Make
        run: make
```

`tests/fixtures/actions/redundant-setting.before.yml`

```yaml
# A composite action has no `defaults`, so every `run` step setting `shell: bash` is required.
name: Release
description: Builds and uploads the release archive.
runs:
  using: composite
  steps:
    - name: Build
      shell: bash
      env: {} # expect: redundant-setting
      run: make dist
    - name: Checksum
      shell: bash
      run: sha256sum dist/* > dist/sha256.sum
    - name: Upload
      uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
      env: {} # expect: redundant-setting
      with:
        name: dist
        path: dist/
        if-no-files-found: error
```

**Compliant**

`tests/fixtures/rules/redundant-setting.clean.yml`

```yaml
name: Build
on: [push]
permissions: {}
defaults:
  run:
    shell: bash
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Compile
        run: make
      - name: Strict
        run: make strict
        shell: bash -e {0}
      - name: Dynamic
        run: make dynamic
        env: ${{ fromJSON(vars.STEP_ENV) }}
  windows:
    name: Windows
    runs-on: windows-2025
    timeout-minutes: 10
    defaults:
      run:
        shell: pwsh
    steps:
      - name: Bash
        run: make
        shell: bash
      - name: Pwsh
        run: Get-ChildItem
```

`tests/fixtures/actions/redundant-setting.clean.yml`

```yaml
name: Release
description: Builds and uploads the release archive.
runs:
  using: composite
  steps:
    - name: Build
      shell: bash
      run: make dist
    - name: Checksum
      shell: bash
      run: sha256sum dist/* > dist/sha256.sum
    - name: Upload
      uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
      with:
        name: dist
        path: dist/
        if-no-files-found: error
```

## `complex-job`

Workflows, jobs, scripts, and conditions should stay small enough to review.

**Non-compliant**

`tests/fixtures/rules/complex-job.before.yml`

```yaml
name: Complexity
on: [push]
permissions: {}
jobs:
  long: # expect: complex-job
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo step 0
      - run: echo step 1
      - run: echo step 2
      - run: echo step 3
      - run: echo step 4
      - run: echo step 5
      - run: echo step 6
      - run: echo step 7
      - run: echo step 8
      - run: echo step 9
      - run: echo step 10
      - run: echo step 11
      - run: echo step 12
      - run: echo step 13
      - run: echo step 14
      - run: echo step 15
      - run: echo step 16
      - run: echo step 17
      - run: echo step 18
      - run: echo step 19
      - run: echo step 20
  script:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: | # expect: complex-job
          echo line 0
          echo line 1
          echo line 2
          echo line 3
          echo line 4
          echo line 5
          echo line 6
          echo line 7
          echo line 8
          echo line 9
          echo line 10
          echo line 11
          echo line 12
          echo line 13
          echo line 14
          echo line 15
          echo line 16
          echo line 17
          echo line 18
          echo line 19
          echo line 20
      - if: github.event_name == 'push' && github.ref == 'refs/heads/main' && github.actor != 'bot' || github.run_attempt > 1 # expect: complex-job
        run: echo conditional
      - if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: echo simple
```

**Compliant**

`tests/fixtures/rules/complex-job.clean.yml`

```yaml
name: Complexity
on: [push]
permissions: {}
jobs:
  long:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: ./scripts/steps.sh
  script:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: ./scripts/lines.sh
      - if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: echo simple
```

## `readability`

Workflows, jobs, and run steps should have names, lower-case kebab IDs, and a stated shell; conditions and token references should say what they mean.

**Non-compliant**

`tests/fixtures/rules/readability.before.yml`

```yaml
on: [push] # expect: readability
permissions: {}
jobs:
  test:
    name: Test
    if: github.repository == 'octo-org/octo-repo' # expect: readability
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    defaults:
      run:
        shell: bash
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
      - run: make test # expect: readability
      - name: Lint
        run: make lint
      # `always()` also runs after a cancel, and a negation hides which statuses run the step.
      - name: Upload report
        if: ${{ always() }} # expect: readability
        run: make upload
      - name: Upload bare
        if: always() # expect: readability, readability
        run: make upload
      - name: Notify
        if: ${{ !cancelled() }} # expect: readability
        run: make notify
      - name: Notify quoted
        if: "! failure() && github.event_name == 'push'" # expect: readability, readability
        run: make notify
      - name: Cleanup
        if: ${{ !Always() }} # expect: readability, readability
        run: make clean
      # Parentheses that hold only the call do not hide the negation.
      - name: Notify grouped
        if: ${{ !(cancelled()) }} # expect: readability
        run: make notify
      - name: Notify nested
        if: ${{ github.event_name == 'push' && ! ( (failure()) ) }} # expect: readability
        run: make notify
      - name: Block
        if: | # expect: readability
          github.event_name == 'push' &&
          success()
        run: make block
      # A leading `!` starts a YAML tag.
      - name: Tag
        if: ! startsWith(github.ref, 'refs/tags/') # expect: readability
        run: make tag
      - name: Tag name
        if: !cancelled() # expect: readability
        run: make tag
      # Positive status checks, negations of other functions, and text in string literals.
      - name: Report
        if: ${{ success() || failure() }}
        run: make report
      - name: Any status
        if: ${{ success() || failure() || cancelled() }}
        run: make report
      # A `!` before a group that holds more negates the group, not the status check.
      - name: Group
        if: ${{ !(cancelled() || github.event_name == 'schedule') }}
        run: make group
      - name: Branch
        if: ${{ !startsWith(github.ref, 'refs/tags/') && github.event_name != 'schedule' }}
        run: make branch
      - name: Message
        if: ${{ contains(github.event.head_commit.message, '!cancelled()') }}
        run: make message
      - name: Output
        if: ${{ steps.always.outputs.failure == 'true' }}
        run: make output
      - name: Constant
        if: true
        run: make constant
  # ghlint's ID and name checks: an ID other than lower-case kebab, no name or a blank one.
  Build_All: # expect: readability, readability
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Build
        id: build
        shell: bash
        run: make build
      # Within two edits of an earlier ID, a swap of two letters counting as one.
      - name: Build again
        id: build2 # expect: readability
        shell: bash
        run: make build
      - name: Unit
        id: test-unit
        shell: bash
        run: make unit
      - name: Unit swapped
        id: test-uint # expect: readability
        shell: bash
        run: make unit
      - name: Mixed case
        id: Test_Run # expect: readability
        shell: bash
        run: make run
      # A repeated ID is not a similar one, and IDs three edits apart are not reported.
      - name: Build once more
        id: build
        shell: bash
        run: make build
      - name: Deploy
        id: deploy-prod
        shell: bash
        run: make deploy
      - name: Deploy dev
        id: deploy-dev
        shell: bash
        run: make deploy
      - name: No shell
        run: make lint # expect: readability
      # A token that YAML anchors or aliases is reported but not rewritten: the anchor holds it.
      - name: Anchored
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          token: &token ${{ secrets.GITHUB_TOKEN }} # expect: readability
          persist-credentials: false
      - name: Aliased
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          token: *token # expect: readability
          persist-credentials: false
  blank: # expect: readability
    name: " "
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    # `github.token` is null outside steps, so job env and reusable workflow inputs keep the secret.
    env:
      GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    steps:
      - name: Literal
        shell: bash
        run: echo "${{ 'secrets.GITHUB_TOKEN' }} secrets.GITHUB_TOKEN ${{ secrets.GITHUB_TOKEN_2 }}"
  reuse: # expect: readability
    uses: ./.github/workflows/reusable.yml
    with:
      token: ${{ secrets.GITHUB_TOKEN }}
    secrets:
      token: ${{ secrets.GITHUB_TOKEN }}
  matrix:
    name: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-24.04]
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    defaults:
      run:
        shell: bash
    steps:
      - name: Default shell
        run: make
```

`tests/fixtures/actions/readability.before.yml`

```yaml
# An action has no workflow name, job ID, or job name to check, and its `run` steps must set
# `shell`, which `schema-validity` reports.
name: Build
description: Builds the project and reports its size.
runs:
  using: composite
  steps:
    - id: Build_Step # expect: readability
      name: Build
      shell: bash
      run: make build
    - run: du -sh build # expect: readability
      shell: bash
    - id: size
      name: Size
      run: du -sh dist
    - id: sizes # expect: readability
      name: Sizes
      shell: bash
      run: du -h dist
    - name: Report
      if: always() # expect: readability, readability
      shell: bash
      run: echo done
```

**Compliant**

`tests/fixtures/rules/readability.clean.yml`

```yaml
name: Tests
on: [push]
permissions: {}
defaults:
  run:
    shell: bash
jobs:
  test:
    name: Test
    if: ${{ github.repository == 'octo-org/octo-repo' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - name: Test
        run: make test
      - name: Upload report
        if: ${{ success() || failure() }}
        run: make upload
      - name: Notify
        if: ${{ (success() || cancelled()) && github.event_name == 'push' }}
        run: make notify
  build-all:
    name: Build all
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Build
        id: build
        run: make build
      - name: Build again
        id: rebuild-docs
        run: make build
      - name: Run
        id: test-run
        run: make run
      - name: Token
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          token: ${{ github.token }}
          persist-credentials: false
  reuse:
    name: Reuse
    uses: ./.github/workflows/reusable.yml
```

`tests/fixtures/actions/readability.clean.yml`

```yaml
name: Build
description: Builds the project and reports its size.
runs:
  using: composite
  steps:
    - id: build
      name: Build
      shell: bash
      run: make build
    - name: Size
      shell: bash
      run: du -sh build
    - id: report-sizes
      name: Report sizes
      if: ${{ success() || failure() }}
      shell: bash
      run: du -h dist
```

## `deprecated-command`

Deprecated workflow commands and removed opt-out variables must not be used.

**Non-compliant**

`tests/fixtures/rules/deprecated-command.before.yml`

```yaml
name: Deprecated
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: false
    steps:
      - run: echo "::set-output name=x::1" # expect: deprecated-command
      - run: echo "::save-state name=y::2" # expect: deprecated-command
      - run: | # expect: deprecated-command
          echo "::add-path::/opt/bin"
      # echo would read this path as its `-n` option and write nothing.
      - run: echo "::add-path::-n" # expect: deprecated-command
      - run: echo '::add-path::/opt/$tool' # expect: deprecated-command
      - run: echo "x=2" >> "${GITHUB_OUTPUT}"
      - run: echo "::add-mask::value"
      # A comment that names a command runs nothing.
      - run: |
          # migrated from ::set-output to GITHUB_OUTPUT
          echo "x=1" >> "${GITHUB_OUTPUT}"
      - run: |
          echo "x=1" >> "${GITHUB_OUTPUT}" # was ::set-output
      # Every command of the step is rewritten; comments, indentation, and other lines stay.
      - id: meta
        run: | # expect: deprecated-command
          # still uses the old form
          version="$(git describe --tags --abbrev=0)"
          echo "::set-output name=version::${version#v}"
          echo '::set-output name=matrix::{"os":["ubuntu-24.04","macos-15"]}'
          echo ::set-output name=sha::$GITHUB_SHA
          for dir in packages/*; do
            echo "::add-path::$PWD/$dir/bin"
          done
          if [ -f .nvmrc ]; then
            echo "::set-env name=NODE_VERSION::$(cat .nvmrc)"
          fi
      - run: |- # expect: deprecated-command
          echo "::set-output name=url::https://example.com/${{ steps.meta.outputs.version }}"
      - shell: sh
        run: echo "::set-env name=CI_STAGE::deploy" # expect: deprecated-command
      - shell: /usr/bin/bash -e {0}
        run: echo "::set-output name=empty::" # expect: deprecated-command
  windows:
    runs-on: windows-2025
    timeout-minutes: 10
    defaults:
      run:
        shell: bash
    steps:
      - run: echo "::set-output name=os::windows" # expect: deprecated-command
```

`tests/fixtures/actions/deprecated-command.before.yml`

```yaml
name: Version
description: Reads the version from Cargo.toml and exports it.
outputs:
  version:
    description: The crate version.
    value: ${{ steps.read.outputs.version }}
runs:
  using: composite
  steps:
    - id: read
      name: Read the version
      shell: bash
      run: | # expect: deprecated-command
        version="$(cargo pkgid | cut -d@ -f2)"
        echo "::set-output name=version::$version"
    - name: Export
      shell: bash
      run: echo "::set-env name=CRATE_VERSION::${{ steps.read.outputs.version }}" # expect: deprecated-command
```

**Compliant**

`tests/fixtures/rules/deprecated-command.clean.yml`

```yaml
name: Deprecated
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: false
    steps:
      - run: echo "x=1" >> "${GITHUB_OUTPUT}"
      - run: echo "y=2" >> "${GITHUB_STATE}"
      - run: printf '%s\n' "/opt/bin" >> "${GITHUB_PATH}"
      - run: printf '%s\n' "-n" >> "${GITHUB_PATH}"
      - run: printf '%s\n' '/opt/$tool' >> "${GITHUB_PATH}"
      - run: echo "::add-mask::value"
      - id: meta
        run: |
          version="$(git describe --tags --abbrev=0)"
          echo "version=${version#v}" >> "${GITHUB_OUTPUT}"
          echo 'matrix={"os":["ubuntu-24.04","macos-15"]}' >> "${GITHUB_OUTPUT}"
          echo sha=$GITHUB_SHA >> "${GITHUB_OUTPUT}"
          for dir in packages/*; do
            printf '%s\n' "$PWD/$dir/bin" >> "${GITHUB_PATH}"
          done
          if [ -f .nvmrc ]; then
            echo "NODE_VERSION=$(cat .nvmrc)" >> "${GITHUB_ENV}"
          fi
      - shell: sh
        run: echo "CI_STAGE=deploy" >> "${GITHUB_ENV}"
  windows:
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - run: '"os=windows" >> $env:GITHUB_OUTPUT'
```

`tests/fixtures/actions/deprecated-command.clean.yml`

```yaml
name: Version
description: Reads the version from Cargo.toml and exports it.
outputs:
  version:
    description: The crate version.
    value: ${{ steps.read.outputs.version }}
runs:
  using: composite
  steps:
    - id: read
      name: Read the version
      shell: bash
      run: |
        version="$(cargo pkgid | cut -d@ -f2)"
        echo "version=$version" >> "$GITHUB_OUTPUT"
    - name: Export
      shell: bash
      run: echo "CRATE_VERSION=${{ steps.read.outputs.version }}" >> "$GITHUB_ENV"
```

## `removed-feature`

Retired runner images, shut-down action versions, and removed action inputs must not be used.

**Non-compliant**

`tests/fixtures/rules/removed-feature.before.yml`

```yaml
name: Retired
on: [push]
permissions: {}
jobs:
  linux:
    runs-on: ubuntu-20.04 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - uses: actions/upload-artifact@v3 # expect: removed-feature
        with: { name: dist, path: dist, if-no-files-found: error }
      - uses: Actions/Upload-Artifact@v3 # expect: removed-feature
        with: { name: logs, path: logs, if-no-files-found: error }
      - uses: actions/download-artifact@c850b930e6ba138125429b7e5c93fc707a7f8427 # v4.1.4
      - uses: actions/download-artifact@9bc31d5ccc31df68ecc42ccf4149144866c47d8a # v3.0.2 # expect: removed-feature
      - uses: actions/cache@v2 # expect: removed-feature
        with: { path: ~/.cargo, key: cargo }
      - uses: actions/cache@v3.3.1 # expect: removed-feature
        with: { path: ~/.npm, key: npm }
      - uses: actions/cache@v4.1.2 # expect: removed-feature
        with: { path: ~/.m2, key: m2 }
      - uses: actions/cache@v3
        with: { path: ~/.gradle, key: gradle }
      - uses: actions/cache@v4.2.0
        with: { path: ~/.ivy2, key: ivy }
  matrix:
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2019]
    runs-on: ${{ matrix.os }} # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo matrix
  included:
    strategy:
      matrix:
        os: [ubuntu-24.04]
        include:
          - os: ubuntu-20.04
            legacy: true
    runs-on: ${{ matrix.os }} # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo include
  self-hosted:
    runs-on: [self-hosted, ubuntu-20.04]
    timeout-minutes: 10
    steps:
      - run: echo self-hosted
  windows:
    runs-on: [windows-2019] # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo windows
  mac:
    runs-on: macos-13 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo mac
  group:
    runs-on: { group: builders, labels: [macos-13] }
    timeout-minutes: 10
    steps:
      - run: echo group
  old:
    runs-on: ubuntu-18.04 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo old
  xenial:
    runs-on: ubuntu-16.04 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo xenial
  server-2016:
    runs-on: windows-2016 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo server-2016
  catalina:
    runs-on: macos-10.15 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo catalina
  big-sur:
    runs-on: macos-11 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo big-sur
  monterey:
    runs-on: macos-12 # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo monterey
  nested:
    strategy:
      matrix:
        config: [{ os: ubuntu-24.04 }, { os: ubuntu-20.04 }]
    runs-on: ${{ matrix.config.os }} # expect: removed-feature
    timeout-minutes: 10
    steps:
      - run: echo nested
```

**Compliant**

`tests/fixtures/rules/removed-feature.clean.yml`

```yaml
name: Retired
on: [push]
permissions: {}
jobs:
  linux:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/upload-artifact@v4
        with: { name: dist, path: dist, if-no-files-found: error }
      - uses: actions/cache@v4.2.0
        with: { path: ~/.cargo, key: cargo }
  windows:
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: 17
  mac:
    runs-on: macos-15
    timeout-minutes: 10
    steps:
      - run: echo mac
```

## `schema-validity`

Workflows and actions must use only the keys GitHub's syntax defines.

**Non-compliant**

`tests/fixtures/rules/schema-validity.before.yml`

```yaml
name: Schema
on: [push]
permissions: {}
permisions: read-all # expect: schema-validity
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    timeout: 10 # expect: schema-validity
    steps:
      - name: Both # expect: schema-validity
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
        run: echo both
      - name: Neither # expect: schema-validity
      - run: echo ok
        working-dir: src # expect: schema-validity
      - parallel:
          - run: echo one
          - run: echo two
      - run: sleep 5
        id: sleeper
        background: true
      - wait: [sleeper]
  orphan: # expect: schema-validity
    timeout-minutes: 10
    steps:
      - run: echo orphan
```

`tests/fixtures/actions/schema-validity.before.yml`

```yaml
name: Build and test
runs: # expect: schema-validity
  using: composite
  steps:
    - name: Build
      run: make build # expect: schema-validity
    - name: Test
      shell: bash
      run: make test
      with: # expect: schema-validity
        target: all
    - name: Restore the cache
      uses: ./.github/actions/cache
      working-directory: build # expect: schema-validity
      timeout-minutes: 5 # expect: schema-validity
    - name: Lint # expect: schema-validity
      shell: bash
    - name: Package # expect: schema-validity
      shell: bash
      run: make package
      uses: ./.github/actions/package
    - name: Publish
      id: publish
      if: ${{ github.ref == 'refs/heads/main' }}
      shell: bash
      env:
        TARGET: dist
      working-directory: build
      continue-on-error: true
      run: make publish
```

**Compliant**

`tests/fixtures/rules/schema-validity.clean.yml`

```yaml
name: Schema
description: Checks the keys GitHub's workflow schema defines.
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout
        uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: echo ok
        working-directory: src
      - parallel:
          - run: echo one
          - run: echo two
      - run: sleep 5
        id: sleeper
        background: true
      - wait: [sleeper]
```

`tests/fixtures/actions/schema-validity.clean.yml`

```yaml
name: Build and test
description: Builds, tests, and packages the project.
runs:
  using: composite
  steps:
    - name: Build
      shell: bash
      run: make build
    - name: Restore the cache
      uses: ./.github/actions/cache
      with:
        path: build
    - name: Package
      shell: bash
      working-directory: build
      run: make package
```

## `embedded-script-lint`

Shell scripts must quote, brace, and append to environment file paths.

**Non-compliant**

`tests/fixtures/rules/embedded-script-lint.before.yml`

```yaml
name: Shell
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "a=1" >> $GITHUB_ENV # expect: embedded-script-lint
      # SC2250: a quoted path still needs braces.
      - run: echo "b=2" >> "$GITHUB_OUTPUT" # expect: embedded-script-lint
      - run: | # expect: embedded-script-lint
          echo "## Summary" >> ${GITHUB_STEP_SUMMARY}
      - shell: pwsh
        run: echo "c=3" >> $env:GITHUB_ENV
      - shell: /usr/bin/bash -e {0}
        run: echo "d=4" >> $GITHUB_ENV # expect: embedded-script-lint
      - shell: /bin/sh -eu {0}
        run: echo "e=5" >> $GITHUB_OUTPUT # expect: embedded-script-lint
      - shell: /usr/bin/pwsh -command ". '{0}'"
        run: echo "f=6" >> $env:GITHUB_ENV
      - shell: /usr/bin/env bash -e {0}
        run: echo "g=7" >> $GITHUB_ENV # expect: embedded-script-lint
      - shell: /usr/bin/env -S pwsh -File {0}
        run: echo "h=8" >> $env:GITHUB_ENV
      # Every redirect target of a step is quoted, and the rest of the line keeps its bytes.
      - run: | # expect: embedded-script-lint, embedded-script-lint
          echo "sha=$(git rev-parse HEAD)" >> $GITHUB_OUTPUT
          echo 'name=a b' >>$GITHUB_OUTPUT # one word
          echo "a=1" > $GITHUB_ENV; echo "b=2" >> ${GITHUB_ENV}
          if [ -d "$HOME/bin" ]; then
            printf '%s\n' "$HOME/bin" >> $GITHUB_PATH
          fi
          {
            echo "x=$(( 1 + 2 ))"
          } >> $GITHUB_OUTPUT
          ./lint 2>> $GITHUB_STEP_SUMMARY || echo "lint=failed" >>$GITHUB_OUTPUT
      # A heredoc body is data; the redirect on its first line is shell code.
      - run: | # expect: embedded-script-lint
          cat <<EOF >> $GITHUB_STEP_SUMMARY
          ## Build
          Built $(git rev-parse --short HEAD) for ${{ github.ref_name }}.
          EOF
          cat <<'EOF' >> $GITHUB_STEP_SUMMARY
          Done: "$GITHUB_ENV" unchanged, 'it's' literal
          EOF
      # `>` truncates the file: each step starts with empty environment files, so a second `>`
      # drops what the step wrote before. The fix appends and keeps the path's quoting, so a step
      # that also misses quotes or braces gets one rewrite for each finding.
      - run: echo "x=1" > "${GITHUB_OUTPUT}" # expect: embedded-script-lint
      - run: | # expect: embedded-script-lint, embedded-script-lint
          echo "tag=${GITHUB_REF_NAME}" > "$GITHUB_OUTPUT"
          if [ -n "$RELEASE" ]; then
            echo "release=true" >"${GITHUB_OUTPUT}"
          fi
          {
            echo "JAVA_HOME=${JAVA_HOME_17_X64}"
            echo "GRADLE_OPTS=-Xmx2g"
          } > $GITHUB_ENV
          printf 'v=%s\n' "$(cat VERSION)" 1>"${GITHUB_STATE}"
          echo "## Release" >> "${GITHUB_STEP_SUMMARY}"
      - run: | # expect: embedded-script-lint
          cat > "${GITHUB_OUTPUT}" <<EOF
          notes<<NOTES
          $(git log -1 --format=%B)
          NOTES
          EOF
          for dir in "$HOME/.local/bin" "$HOME/go/bin"; do
            echo "$dir" > "${GITHUB_PATH}"
          done
  # `run` defaults to pwsh on Windows runners, where `$GITHUB_ENV` word splitting does not apply:
  # https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsshell
  windows:
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - run: echo "a=1" >> $GITHUB_ENV
      - shell: bash
        run: echo "a=1" >> $GITHUB_ENV # expect: embedded-script-lint
  self-hosted-windows:
    runs-on: [self-hosted, Windows, X64]
    timeout-minutes: 10
    steps:
      - run: echo "a=1" >> $GITHUB_ENV
  both:
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025]
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    steps:
      - run: echo "a=1" >> $GITHUB_ENV # expect: embedded-script-lint
```

**Compliant**

`tests/fixtures/rules/embedded-script-lint.clean.yml`

```yaml
name: Shell
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "a=1" >> "${GITHUB_ENV}"
      - run: echo "b=2" >> "${GITHUB_OUTPUT}"
      - run: |
          echo "## Summary" >> "${GITHUB_STEP_SUMMARY}"
      - shell: pwsh
        run: echo "c=3" >> $env:GITHUB_ENV
      - shell: /usr/bin/bash -e {0}
        run: echo "d=4" >> "${GITHUB_ENV}"
      - shell: /bin/sh -eu {0}
        run: echo "e=5" >> "${GITHUB_OUTPUT}"
      - run: |
          echo "sha=$(git rev-parse HEAD)" >> "${GITHUB_OUTPUT}"
          echo 'name=a b' >>"${GITHUB_OUTPUT}" # one word
          echo "a=1" >> "${GITHUB_ENV}"; echo "b=2" >> "${GITHUB_ENV}"
          if [ -d "$HOME/bin" ]; then
            printf '%s\n' "$HOME/bin" >> "${GITHUB_PATH}"
          fi
          ./lint 2>> "${GITHUB_STEP_SUMMARY}" || echo "lint=failed" >>"${GITHUB_OUTPUT}"
      - run: |
          cat <<EOF >> "${GITHUB_STEP_SUMMARY}"
          ## Build
          EOF
      - run: echo "x=1" >> "${GITHUB_OUTPUT}"
      - run: |
          echo "tag=${GITHUB_REF_NAME}" >> "${GITHUB_OUTPUT}"
          {
            echo "JAVA_HOME=${JAVA_HOME_17_X64}"
          } >> "${GITHUB_ENV}"
          printf 'v=%s\n' "$(cat VERSION)" 1>>"${GITHUB_STATE}"
      - run: |
          cat >> "${GITHUB_OUTPUT}" <<EOF
          notes<<NOTES
          $(git log -1 --format=%B)
          NOTES
          EOF
```

## `insecure-protocol`

URLs must use an encrypted scheme.

**Non-compliant**

`tests/fixtures/rules/insecure-protocol.before.yml`

```yaml
name: URLs
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    services:
      httpstatus:
        image: ghcr.io/example/httpstatus@sha256:0000000000000000000000000000000000000000000000000000000000000000
    env:
      ASPNETCORE_URLS: http://+:80
    steps:
      - run: curl -fsSL http://example.com/tool.tar.gz -o tool.tgz # expect: insecure-protocol
      - run: curl http://localhost:8080/health
      - run: curl http://[::1]:8080/health
      - run: curl http://[2001:db8::1]/tool.tar.gz # expect: insecure-protocol
      # Service containers and other single-label hosts never leave the runner's network.
      - run: curl http://httpstatus/200
      - run: curl http://${{ env.MIRROR }}/tool.tar.gz # expect: insecure-protocol
      - uses: example/deploy@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          registry: http://registry.example.com # expect: insecure-protocol
      - run: git clone git://example.com/repo.git # expect: insecure-protocol
      - run: curl https://example.com
```

**Compliant**

`tests/fixtures/rules/insecure-protocol.clean.yml`

```yaml
name: URLs
on: [push]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    services:
      httpstatus:
        image: ghcr.io/example/httpstatus@sha256:0000000000000000000000000000000000000000000000000000000000000000
    env:
      ASPNETCORE_URLS: http://+:80
    steps:
      - run: curl -fsSL https://example.com/tool.tar.gz -o tool.tgz
      - run: curl http://localhost:8080/health
      - run: curl http://[::1]:8080/health
      - run: curl https://[2001:db8::1]/tool.tar.gz
      - run: curl http://httpstatus/200
      - run: curl https://${{ env.MIRROR }}/tool.tar.gz
      - uses: example/deploy@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          registry: https://registry.example.com
      - run: git clone https://example.com/repo.git
```

## `gh-cli-environment`

Steps that run `gh` must set its token, and a repository for commands that read one.

**Non-compliant**

`tests/fixtures/rules/gh-cli-environment.before.yml`

```yaml
name: Pull request housekeeping
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
  pull-requests: write
jobs:
  # No checkout, no GH_TOKEN, and no GH_REPO: ghlint's non-compliant examples and their variants.
  triage:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh pr edit 1 --add-label triage # expect: gh-cli-environment, gh-cli-environment
      # An operand known only at run time may be a pull request URL, which names the repository.
      - run: gh pr edit "$NUMBER" --add-label triage # expect: gh-cli-environment
        env:
          NUMBER: ${{ github.event.pull_request.number }}
      - name: Comment through a pipe
        run: echo "Thanks!" | gh pr comment 1 --body-file - # expect: gh-cli-environment, gh-cli-environment
      - name: Read through command substitution
        run: | # expect: gh-cli-environment, gh-cli-environment
          title="$(gh release view --json name --jq .name)"
          echo "Latest release: ${title}"
      - run: sudo gh run list --limit 5 # expect: gh-cli-environment, gh-cli-environment
      # A token for this command alone; the repository is still missing.
      - run: env GH_TOKEN="${TOKEN}" gh workflow list # expect: gh-cli-environment
        env:
          TOKEN: ${{ github.token }}
      - run: GH_TOKEN="${TOKEN}" gh release download v1.2.0 # expect: gh-cli-environment
        env:
          TOKEN: ${{ github.token }}
      # `gh api` needs a repository only for its placeholders.
      - run: gh api repos/{owner}/{repo}/pulls --jq length # expect: gh-cli-environment, gh-cli-environment
      - run: gh api /user --jq .login # expect: gh-cli-environment
      - shell: pwsh
        run: gh issue list --state open # expect: gh-cli-environment, gh-cli-environment
      # The first command that lacks each part is reported once per step.
      - run: | # expect: gh-cli-environment, gh-cli-environment
          if ! gh label list --search triage | grep -q triage; then
            gh label create triage --color FBCA04
          fi
      # A plain assignment makes a shell variable, which gh does not inherit.
      - run: | # expect: gh-cli-environment
          GH_REPO="${GITHUB_REPOSITORY}"
          gh pr list --state open
        env:
          GH_TOKEN: ${{ github.token }}
      # Text in quotes and heredoc bodies is printed, not run.
      - run: |
          echo 'Usage: gh pr list; gh issue list'
          echo "Run gh release view && gh run list to check"
          cat <<'EOF'
          gh pr list --state merged
          EOF
        env:
          GH_TOKEN: ${{ github.token }}
      # Commands that need neither a token nor a repository.
      - run: gh --version && gh help environment
      - run: gh auth status || true
      - run: gh release download v1.2.0 --repo cli/cli --pattern '*.deb'
      - run: command -v gh
      - shell: python
        run: print("gh pr list")
  # ghlint's MissingGhHost: an Enterprise Server token without its host.
  enterprise:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      GH_ENTERPRISE_TOKEN: ${{ secrets.GHES_TOKEN }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: gh pr list # expect: gh-cli-environment
      - run: gh api /meta --hostname ghes.example.com
  # A host without its Enterprise Server token, set on the job's container.
  container:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: ghcr.io/octo-org/ci-tools:2026.11
      env:
        GH_HOST: ghes.example.com
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: gh issue list # expect: gh-cli-environment
  # The token and repository arrive from earlier steps and earlier in the script.
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: gh release list # expect: gh-cli-environment, gh-cli-environment
      - run: |
          echo "GH_TOKEN=${{ github.token }}" >> "${GITHUB_ENV}"
          echo "GH_REPO=${{ github.repository }}" >> "${GITHUB_ENV}"
      - run: gh release create "v${VERSION}" --generate-notes
        env:
          VERSION: 1.2.0
  login:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo "${TOKEN}" | gh auth login --with-token
        env:
          TOKEN: ${{ secrets.BOT_TOKEN }}
      - run: |
          gh repo clone octo-org/octo-repo
          cd octo-repo
          gh pr list --state merged
      - run: gh secret set DEPLOY_KEY --org octo-org --body "${KEY}"
        env:
          KEY: ${{ secrets.DEPLOY_KEY }}
  scripted:
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - run: |
          $env:GH_TOKEN = "${{ github.token }}"
          gh api /rate_limit
      - shell: bash
        run: |
          export GH_TOKEN="${{ github.token }}"
          git clone "https://github.com/${GITHUB_REPOSITORY}" source
          cd source && gh pr checks 1
      - shell: bash
        run: |
          GH_REPO="${GITHUB_REPOSITORY}"
          export GH_REPO
          declare -x GH_TOKEN="${{ github.token }}"
          gh issue list
      - shell: cmd
        run: |
          set "GH_TOKEN=${{ github.token }}"
          set GH_REPO=%GITHUB_REPOSITORY%
          gh run list
      # Dependabot's auto-merge example: the operand is a pull request URL.
      - shell: bash
        run: gh pr merge --auto --merge "$PR_URL"
        env:
          PR_URL: ${{ github.event.pull_request.html_url }}
          GH_TOKEN: ${{ github.token }}
  dynamic:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env: ${{ fromJSON(vars.GH_ENVIRONMENT) }}
    steps:
      - run: gh pr list
```

**Compliant**

`tests/fixtures/rules/gh-cli-environment.clean.yml`

```yaml
name: Pull request housekeeping
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
  pull-requests: write
# GH_REPO at the workflow level names the repository for jobs without a checkout.
env:
  GH_REPO: ${{ github.repository }}
jobs:
  triage:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      GH_TOKEN: ${{ github.token }}
    steps:
      - run: gh pr edit 1 --add-label triage
      - name: Comment through a pipe
        run: echo "Thanks!" | gh pr comment 1 --body-file -
      - name: Read through command substitution
        run: |
          title="$(gh release view --json name --jq .name)"
          echo "Latest release: ${title}"
      - run: sudo gh run list --limit 5
      - run: gh workflow list
      - run: gh release download v1.2.0
      - run: gh api repos/{owner}/{repo}/pulls --jq length
      - shell: pwsh
        run: gh issue list --state open
  # A checkout gives the repository, and each step sets a token.
  checkout:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: |
          if ! gh label list --search triage | grep -q triage; then
            gh label create triage --color FBCA04
          fi
        env:
          GITHUB_TOKEN: ${{ github.token }}
      - run: gh release list --repo "${GITHUB_REPOSITORY}"
        env:
          GH_TOKEN: ${{ github.token }}
  enterprise:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    env:
      GH_ENTERPRISE_TOKEN: ${{ secrets.GHES_TOKEN }}
      GH_HOST: ghes.example.com
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: gh pr list
  container:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: ghcr.io/octo-org/ci-tools:2026.11
      env:
        GH_HOST: ghes.example.com
        GH_ENTERPRISE_TOKEN: ${{ secrets.GHES_TOKEN }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - run: gh issue list
```

## `retired-runtime`

JavaScript actions must not declare a retired Node.js runtime.

**Non-compliant**

`tests/fixtures/rules/retired-runtime.before.yml`

```yaml
name: Retired runtimes
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4 # expect: retired-runtime
        with: { persist-credentials: false }
      - uses: Actions/Setup-Node@v3 # expect: retired-runtime
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0 # expect: retired-runtime
      - uses: actions/cache/restore@v4.2.0 # expect: retired-runtime
        with: { path: ~/.npm, key: npm }
      - uses: actions/github-script@v7 # expect: retired-runtime
        with: { script: "core.info('x')" }
      - uses: actions/upload-artifact@v4 # expect: retired-runtime
        with: { name: dist, path: dist, if-no-files-found: error }
      - uses: actions/create-release@v1 # expect: retired-runtime
      # v1 of checkout ran as a runner plugin, not on Node.js.
      - uses: actions/checkout@v1
        with: { persist-credentials: false }
      # Latest v3 artifact releases were rebuilt on node24; removed-feature reports the shutdown.
      - uses: actions/upload-artifact@v3
        with: { name: logs, path: logs, if-no-files-found: error }
      - uses: actions/checkout@main
        with: { persist-credentials: false }
      - uses: actions/upload-pages-artifact@v3
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.20
```

`tests/fixtures/actions/retired-runtime.before.yml`

```yaml
name: Release notes
description: Drafts release notes from the pull requests merged since the last tag.
inputs:
  token:
    description: Token that reads pull requests.
    default: ${{ github.token }}
outputs:
  notes:
    description: The drafted notes.
runs:
  using: Node20 # expect: retired-runtime
  main: dist/index.js
  post: dist/cleanup.js
```

**Compliant**

`tests/fixtures/rules/retired-runtime.clean.yml`

```yaml
name: Current runtimes
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v5
        with: { persist-credentials: false }
      - uses: actions/setup-node@v5
      - uses: actions/setup-python@v6
      - uses: actions/cache/restore@v5
        with: { path: ~/.npm, key: npm }
      - uses: actions/github-script@v8
        with: { script: "core.info('x')" }
      - uses: actions/upload-artifact@v6
        with: { name: dist, path: dist, if-no-files-found: error }
```

`tests/fixtures/actions/retired-runtime.clean.yml`

```yaml
name: Release notes
description: Drafts release notes from the pull requests merged since the last tag.
inputs:
  token:
    description: Token that reads pull requests.
    default: ${{ github.token }}
outputs:
  notes:
    description: The drafted notes.
runs:
  using: node24
  main: dist/index.js
  post: dist/cleanup.js
```

## `unpinned-action`

Actions, reusable workflows, and container images must be pinned to a full commit SHA or image digest.

**Non-compliant**

`tests/fixtures/rules/unpinned-action.before.yml`

```yaml
# Synthetic references for syntax-only checks; do not run this workflow.
name: Reference pinning
on: [push]
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-22.04
    timeout-minutes: 15
    container:
      image: ghcr.io/example/build:stable # expect: unpinned-action
    services:
      database:
        image: postgres:16 # expect: unpinned-action
    steps:
      - uses: example/setup@v2 # expect: unpinned-action
      - uses: example/build@abc1234 # expect: unpinned-action
      - uses: docker://alpine:3.20 # expect: unpinned-action
      - uses: example/pinned@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:1111111111111111111111111111111111111111111111111111111111111111
  reuse:
    uses: example/shared/.github/workflows/build.yml@main # expect: unpinned-action
  local-reuse:
    uses: ./.github/workflows/build.yml
  pinned-reuse:
    uses: example/shared/.github/workflows/build.yml@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

`tests/fixtures/actions/unpinned-action.before.yml`

```yaml
name: Lint
description: Runs the linter image from the registry.
runs:
  using: docker
  image: docker://ghcr.io/example/linter:1.4 # expect: unpinned-action
  args:
    - --format=github
```

**Compliant**

`tests/fixtures/rules/unpinned-action.clean.yml`

```yaml
# Synthetic references for syntax-only checks; do not run this workflow.
name: Reference pinning
on: [push]
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-22.04
    timeout-minutes: 15
    container:
      image: ghcr.io/example/build@sha256:2222222222222222222222222222222222222222222222222222222222222222
    services:
      database:
        image: postgres@sha256:3333333333333333333333333333333333333333333333333333333333333333
    steps:
      - uses: example/setup@cccccccccccccccccccccccccccccccccccccccc
      - uses: example/build@dddddddddddddddddddddddddddddddddddddddd
      - uses: docker://alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444
      - uses: example/pinned@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:1111111111111111111111111111111111111111111111111111111111111111
  reuse:
    uses: example/shared/.github/workflows/build.yml@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
  local-reuse:
    uses: ./.github/workflows/build.yml
  pinned-reuse:
    uses: example/shared/.github/workflows/build.yml@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

`tests/fixtures/actions/unpinned-action.clean.yml`

```yaml
name: Lint
description: Runs the linter image from the registry.
runs:
  using: docker
  image: docker://ghcr.io/example/linter@sha256:0f5ab2d1c3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0
  args:
    - --format=github
```

## `forbidden-action`

`uses` must match the configured allowlist or denylist.

**Non-compliant**

`tests/fixtures/rules/forbidden-action.before.yml`

```yaml
name: Configured
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with: { persist-credentials: false }
      - uses: tj-actions/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: forbidden-action
      - uses: tj-actions/verify-changed-files/sub@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # expect: forbidden-action
      - uses: docker://alpine:3.20
```

**Compliant**

`tests/fixtures/rules/forbidden-action.clean.yml`

```yaml
name: Configured
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: docker://alpine:3.20
```

## `self-hosted-runner`

Self-hosted runners must not run jobs from pull requests or issues.

**Non-compliant**

`tests/fixtures/rules/self-hosted-runner.before.yml`

```yaml
name: Self-hosted
on: [pull_request]
permissions: {}
jobs:
  a:
    runs-on: self-hosted # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo a
  b:
    runs-on: [self-hosted, linux] # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo b
  c:
    runs-on: # expect: self-hosted-runner
      group: private
      labels: [self-hosted, gpu]
    timeout-minutes: 10
    steps:
      - run: echo c
  d:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo d
  # Self-hosted runners get OS and architecture labels by default; hosted runners never use them:
  # https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/use-in-a-workflow
  e:
    runs-on: [Linux, X64] # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo e
  f:
    runs-on: ARM64 # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo f
  g:
    runs-on: [windows-2025, ubuntu-24.04-arm]
    timeout-minutes: 10
    steps:
      - run: echo g
  h:
    strategy:
      matrix:
        runner: [ubuntu-24.04, [self-hosted, linux]]
    runs-on: ${{ matrix.runner }} # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo h
  i:
    strategy:
      matrix:
        runner: [ubuntu-24.04]
        include:
          - runner: [self-hosted, gpu]
    runs-on: ${{ matrix.runner }} # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo i
  j:
    strategy:
      matrix:
        runner: [[ubuntu-24.04], [windows-2025]]
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 10
    steps:
      - run: echo j
  k:
    strategy:
      matrix:
        config: [{ os: ubuntu-24.04 }, { os: self-hosted }]
    runs-on: ${{ matrix.config.os }} # expect: self-hosted-runner
    timeout-minutes: 10
    steps:
      - run: echo k
  l:
    strategy:
      matrix:
        config: [{ os: ubuntu-24.04 }]
        include:
          - config: { os: windows-2025 }
    runs-on: ${{ matrix.config.os }}
    timeout-minutes: 10
    steps:
      - run: echo l
```

**Compliant**

`tests/fixtures/rules/self-hosted-runner.clean.yml`

```yaml
name: Self-hosted
on: [pull_request]
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: echo a
  h:
    strategy:
      matrix:
        runner: [[ubuntu-24.04], [windows-2025]]
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 10
    steps:
      - run: echo h
```

## `known-vulnerable-action`

Referenced action versions must not have published advisories.

**Non-compliant**

`tests/fixtures/online/known-vulnerable-action.before.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: tj-actions/changed-files@v35 # expect: known-vulnerable-action
      - uses: tj-actions/changed-files@1111111111111111111111111111111111111111 # v35.0.0 # expect: known-vulnerable-action
      - uses: actions/checkout@v4
        with: { persist-credentials: false }
      - uses: example/unversioned@main
      - uses: example/moving@v4
      - uses: example/moving@v4.0.0 # expect: known-vulnerable-action
```

**Compliant**

`tests/fixtures/online/known-vulnerable-action.clean.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: tj-actions/changed-files@v46.0.5
      - uses: actions/checkout@v4
      - uses: example/moving@v4
```

## `outdated-action`

Referenced action versions should not lag behind the latest release.

**Non-compliant**

`tests/fixtures/online/outdated-action.before.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v3 # expect: outdated-action
        with: { persist-credentials: false }
      - uses: actions/checkout@v4
        with: { persist-credentials: false }
      - uses: actions/setup-node@4444444444444444444444444444444444444444 # v4.0.0 # expect: outdated-action
      - uses: actions/setup-node@4444444444444444444444444444444444444444 # v4.1.0
```

**Compliant**

`tests/fixtures/online/outdated-action.clean.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@4444444444444444444444444444444444444444 # v4.1.0
```

## `version-comment-mismatch`

The version comment next to a pinned SHA must name that SHA's tag.

**Non-compliant**

`tests/fixtures/online/version-comment-mismatch.before.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
        with: { persist-credentials: false }
      - uses: actions/checkout@2222222222222222222222222222222222222222 # v4.2.2 # expect: version-comment-mismatch
        with: { persist-credentials: false }
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v9.9.9 # expect: version-comment-mismatch
        with: { persist-credentials: false }
```

**Compliant**

`tests/fixtures/online/version-comment-mismatch.clean.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
```

## `impostor-commit`

A pinned SHA must belong to the named repository, not to a fork.

**Non-compliant**

`tests/fixtures/online/impostor-commit.before.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
        with: { persist-credentials: false }
      - uses: actions/checkout@2222222222222222222222222222222222222222 # expect: impostor-commit
        with: { persist-credentials: false }
      - uses: actions/checkout@3333333333333333333333333333333333333333
        with: { persist-credentials: false }
      - uses: example/many-tags@abababababababababababababababababababab
      - uses: example/many-tags@cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd # expect: impostor-commit
```

**Compliant**

`tests/fixtures/online/impostor-commit.clean.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.2
      - uses: actions/checkout@3333333333333333333333333333333333333333
      - uses: example/many-tags@abababababababababababababababababababab
```

## `archived-action`

Actions from archived repositories receive no security fixes.

**Non-compliant**

`tests/fixtures/rules/archived-action.before.yml`

```yaml
name: Archived actions offline
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/create-release@0cb9c9b65d5d1901c1f53e5e66eaf4afd303e70e # v1.1.4 # expect: archived-action
      - uses: Actions-RS/Toolchain@v1 # expect: archived-action
      - uses: actions-rs/cargo@v1 # expect: archived-action
      # Unknown offline: only online mode can tell whether other repositories are archived.
      - uses: example/abandoned-release@v1
      - uses: actions/checkout@v5
        with: { persist-credentials: false }
```

`tests/fixtures/online/archived-action.before.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: example/abandoned-release@v1 # expect: archived-action
      - uses: actions/checkout@v4
        with: { persist-credentials: false }
```

**Compliant**

`tests/fixtures/rules/archived-action.clean.yml`

```yaml
name: Archived actions offline
on: [push]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: softprops/action-gh-release@v2
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --locked
      - uses: actions/checkout@v5
        with: { persist-credentials: false }
```

`tests/fixtures/online/archived-action.clean.yml`

```yaml
name: Online
on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - run: gh release create "$GITHUB_REF_NAME"
```

## `missing-release-cooldown`

Dependabot updates should wait for a minimum release age.

**Non-compliant**

`tests/fixtures/repos/missing-release-cooldown/.github/dependabot.yml`

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

**Compliant**

`tests/fixtures/repos/hardened/.github/dependabot.yml`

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

## `missing-security-tooling`

Repositories should run dependency updates, CodeQL, dependency review, OpenSSF Scorecard, a secret scanner, and a workflow scanner.

**Non-compliant**

`tests/fixtures/repos/missing-security-tooling/.github/workflows/ci.yml`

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

**Compliant**

`tests/fixtures/repos/hardened/.github/dependabot.yml`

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

`tests/fixtures/repos/hardened/.github/workflows/security.yml`

```yaml
name: Security
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions: {}
jobs:
  codeql:
    permissions:
      security-events: write
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    strategy:
      matrix:
        language: [javascript-typescript]
        include:
          - language: actions
    steps:
      - uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          languages: ${{ matrix.language }}
      - uses: github/codeql-action/analyze@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  review:
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          allow-licenses: MIT, Apache-2.0
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          config-file: ./.github/dependency-review.yml
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          deny-licenses: GPL-3.0
  scorecard:
    permissions:
      security-events: write
      id-token: write
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: ossf/scorecard-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  secrets:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: gitleaks/gitleaks-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: trufflesecurity/trufflehog@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: gitleaks git --redact .
      - run: trufflehog filesystem --results=verified .
  scanners:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: zizmorcore/zizmor-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: raven-actions/actionlint@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: reset-ufc/crosgha@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: zizmor --format plain .
      - run: actionlint
      - run: crosgha .github/workflows
      - run: ${{ steps.download.outputs.actionlint }} -color
  super-linter:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: super-linter/super-linter@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## `unlocked-action`

An action used by an onboarded workflow must be listed in the workflow dependency lockfile.

**Non-compliant**

`tests/fixtures/repos/unlocked-action/.github/workflows/actions.lock`

```yaml
# This file is machine-generated by `gh actions-lock`.
# Do not edit by hand; run `gh actions-lock` to update.
# Docs: https://gh.io/actions-lockfile
version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - 'actions/checkout@v4.2.2'
    '.github/workflows/release.yml':
        - 'actions/cache@v4.2.0'
        - 'actions/checkout@v4.2.2'
dependencies:
    'actions/cache@v4.2.0':
        ref: 'v4.2.0'
        commit: 'sha1-1bd1e32a3bdc45362d1e726936510720a7c30a57'
        owner_id: 44036562
        repo_id: 215566462
    'actions/checkout@v4.2.2':
        ref: 'v4.2.2'
        commit: 'sha1-11bd71901bbe5b1630ceea73d27597364c9af683'
        owner_id: 44036562
        repo_id: 197814629
```

`tests/fixtures/repos/unlocked-action/.github/workflows/ci.yml`

```yaml
name: CI
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4.2.2
      # Not in the lockfile: reported.
      - uses: actions/setup-node@v4
      # Local and container actions are not in the lockfile: not reported.
      - uses: ./.github/actions/build
      - uses: docker://alpine:3.20
  deploy:
    # A reusable workflow call is not in the lockfile: not reported.
    uses: octo-org/deploy/.github/workflows/deploy.yml@v1
```

**Compliant**

`tests/fixtures/repos/hardened/.github/workflows/actions.lock`

```yaml
# This file is machine-generated by `gh actions-lock`.
# Do not edit by hand; run `gh actions-lock` to update.
# Docs: https://gh.io/actions-lockfile
version: 'v0.0.3'
workflows:
    '.github/workflows/security.yml':
        - 'actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'github/codeql-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'ossf/scorecard-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'gitleaks/gitleaks-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'trufflesecurity/trufflehog@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'zizmorcore/zizmor-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'raven-actions/actionlint@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'reset-ufc/crosgha@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        - 'super-linter/super-linter@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
dependencies:
    'actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa':
        ref: 'v4.8.2'
        commit: 'sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        owner_id: 44036562
        repo_id: 415183235
    'github/codeql-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa':
        ref: 'v4.31.0'
        commit: 'sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        owner_id: 9919
        repo_id: 259445878
    'ossf/scorecard-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa':
        ref: 'v2.4.3'
        commit: 'sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        owner_id: 67707773
        repo_id: 415183236
```

`tests/fixtures/repos/hardened/.github/workflows/security.yml`

```yaml
name: Security
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions: {}
jobs:
  codeql:
    permissions:
      security-events: write
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    strategy:
      matrix:
        language: [javascript-typescript]
        include:
          - language: actions
    steps:
      - uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          languages: ${{ matrix.language }}
      - uses: github/codeql-action/analyze@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  review:
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          allow-licenses: MIT, Apache-2.0
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          config-file: ./.github/dependency-review.yml
      - uses: actions/dependency-review-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          deny-licenses: GPL-3.0
  scorecard:
    permissions:
      security-events: write
      id-token: write
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: ossf/scorecard-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  secrets:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: gitleaks/gitleaks-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: trufflesecurity/trufflehog@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: gitleaks git --redact .
      - run: trufflehog filesystem --results=verified .
  scanners:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: zizmorcore/zizmor-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: raven-actions/actionlint@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: reset-ufc/crosgha@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: zizmor --format plain .
      - run: actionlint
      - run: crosgha .github/workflows
      - run: ${{ steps.download.outputs.actionlint }} -color
  super-linter:
    permissions:
      contents: read
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: super-linter/super-linter@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## `repo-org-settings`

Repository Actions settings must not grant write tokens or pull request approval by default.

This rule reads the repository's Actions settings through the GitHub API, so no YAML shows it.
Its test responses are in `tests/fixtures/online/api.json`.

## `workflow-run-chain`

Workflows chained by workflow_run should stay within three levels, or the deeper ones never run.

**Non-compliant**

`tests/fixtures/repos/workflow-run-chain/.github/workflows/01-build.yml`

```yaml
name: Build
on: push
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/02-test.yml`

```yaml
name: Test
on:
  workflow_run:
    workflows: [Build]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/03-package.yml`

```yaml
name: Package
on:
  workflow_run:
    workflows: [Test]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/04-publish.yml`

```yaml
name: Publish
on:
  workflow_run:
    workflows: [Package]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/05-notify.yml`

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

**Compliant**

`tests/fixtures/repos/workflow-run-chain/.github/workflows/07-lint.yml`

```yaml
name: Lint
on: push
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/08-scan.yml`

```yaml
name: Scan
on:
  workflow_run:
    workflows: [Lint]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/09-report.yml`

```yaml
name: Report
on:
  workflow_run:
    workflows: [Scan]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```

`tests/fixtures/repos/workflow-run-chain/.github/workflows/10-upload.yml`

```yaml
name: Upload
on:
  workflow_run:
    workflows: [Report]
    types: [completed]
permissions: {}
jobs:
  run:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make
```
