# Architecture

crosgha detects smells in GitHub Actions workflows and actions, and fixes some of them with verified edits.
Module interfaces, the rule contract, and fix safety are in [docs/ARCHITECTURE.md](../../ARCHITECTURE.md).

## Stack

- Rust, pinned in `mise.toml`; one binary crate with its logic in the library.
- `yamlpath`, `yamlpatch`, `yaml_serde` for YAML; `clap` for the CLI; `ureq` for the GitHub API.
- Bash for the composite Action (`action/entrypoint.sh`), POSIX `sh` for the installer (`install.sh`).
- End-to-end tests in `tests/`, driven by YAML fixtures.

## Modules

- `src/cli.rs`: options, orchestration, exit status.
- `src/engine.rs`: inspects one file: parse, run rules, prepare the fix.
- `src/rules/`: rules, and the traversal, expression, and shell helpers they share.
- `src/fix.rs`: applies and validates fix proposals.
- `src/workflow.rs`: YAML parsing and structure validation.
- `src/filesystem.rs`: discovery and verified writes.
- `src/tree.rs`: one read interface for a local directory or a GitHub commit.
- `src/github.rs`: cached, read-only GitHub REST client.
- `src/follow.rs`: checks actions called from other repositories.
- `src/config.rs`, `src/policy.rs`: configuration, personas, severities, failure threshold.
- `src/report.rs`: every output format and the rule catalog.
- `src/migrate.rs`, `src/hook.rs`: the `migrate` and `hook` subcommands.

## Dependency rules

- `main.rs` only enters `cli`. The hook and the Action run the binary and contain no detector.
- `rules` never imports `cli`, `engine`, `fix`, `follow`, `report`, `migrate`, or `hook`, and never writes files.
- `workflow` imports no other module of the crate.
- Only `engine` calls `fix`.
- Only `github` opens network connections, and only `hook` runs a process.
- Fixes and migrations write workflow and action files only through `filesystem::replace`.
- No other detector is embedded, vendored, or run (`AGENTS.md`, rule 1).
- Known import cycle: `config`, `engine`, `filesystem`, `fix`, `policy`, `report`, `rules`, and `tree` all reach each other.
  `tree` imports `report` only to print a warning.
