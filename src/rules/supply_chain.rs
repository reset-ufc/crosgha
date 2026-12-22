use yaml_serde::Value;

use super::common::{self, Step};
use super::shell::{self, Arg, Program, Spec};
use super::{Finding, Options, Rule};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

// Khatami et al. (SCAM 2024), KZ-20 "Specify package versions", and zizmor's
// `adhoc-packages`/`unpinned-tools` audits: https://docs.zizmor.sh/audits/
pub const UNPINNED_PACKAGE: Rule = Rule {
    id: "unpinned-package",
    summary: "Tools installed in run steps must name an exact version.",
    tag: "unpinned-package",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[("zizmor", "adhoc-packages"), ("zizmor", "unpinned-tools")],
    configurable: false,
    relational: false,
};

// Frozen installs of npm, pnpm, Bun, uv, and pipenv, cited where `unfrozen_command` names them. zizmor's
// audits do not cover them (`docs/audits.md` at cb7d0e4035c43ead75fef24cd84e40cf7c92422f).
pub const UNFROZEN_INSTALL: Rule = Rule {
    id: "unfrozen-install",
    summary: "Installs must fail on a lock file that does not match the manifest, not accept it.",
    tag: "unpinned-package",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// Poutine `unverified_script_exec` and Semgrep `curl-eval`: a downloaded script runs
// before anything checks its integrity.
pub const REMOTE_SCRIPT: Rule = Rule {
    id: "unverified-remote-script",
    summary: "Downloaded scripts must not run before their integrity is checked.",
    tag: "unverified-remote-script",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// zizmor `typosquat-uses`: an owner one edit away from a well-known publisher.
pub const TYPOSQUATTING: Rule = Rule {
    id: "typosquatted-action",
    summary: "Action owners one edit away from a well-known publisher may be typosquats.",
    tag: "typosquatting/impostor-commit",
    severity: Severity::Error,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "typosquat-uses")],
    configurable: false,
    relational: false,
};

// zizmor `forbidden-uses`: an allowlist or denylist of `uses` repository patterns. It does
// nothing until configured. https://docs.zizmor.sh/audits/#forbidden-uses
pub const FORBIDDEN: Rule = Rule {
    id: "forbidden-action",
    summary: "`uses` must match the configured allowlist or denylist.",
    tag: "untrusted-3rd-party-action",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "forbidden-uses")],
    configurable: true,
    relational: false,
};

pub fn forbidden(workflow: &Workflow, options: Options) -> Result<Vec<Finding>, String> {
    let patterns = |key: &str| -> Option<Vec<&str>> {
        let list = options?.get(key)?.as_sequence()?;
        Some(list.iter().filter_map(Value::as_str).collect())
    };
    let (allow, deny) = (patterns("allow"), patterns("deny"));
    if allow.is_none() && deny.is_none() {
        return Ok(Vec::new());
    }
    let matches = |list: &Option<Vec<&str>>, uses: &str| {
        list.as_ref().is_some_and(|list| {
            list.iter()
                .any(|pattern| common::pattern_specificity(pattern, uses).is_some())
        })
    };
    let mut findings = Vec::new();
    for (route, location, uses) in common::all_uses(workflow) {
        // Repository refs only, like zizmor: local paths and `docker://` images are skipped.
        if common::parse_uses(uses).is_none() || uses.starts_with("docker://") {
            continue;
        }
        let forbidden = matches(&deny, uses) || (allow.is_some() && !matches(&allow, uses));
        if forbidden {
            findings.push(common::finding(
                workflow,
                &FORBIDDEN,
                route,
                location,
                format!("`{uses}` is not allowed by the forbidden-uses policy"),
            )?);
        }
    }
    Ok(findings)
}

pub fn unpinned_package(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            let Some(script) = step.run() else { continue };
            let commands = shell::commands(script);
            let unpinned = commands
                .iter()
                .filter_map(|command| shell::program(&command.words))
                .find(unpinned_install);
            if let Some(program) = unpinned {
                findings.push(common::finding(
                    workflow,
                    &UNPINNED_PACKAGE,
                    step.key("run"),
                    step.location.clone(),
                    format!(
                        "`{} {}` fetches a package without an exact version",
                        program.path,
                        program.args.join(" ")
                    ),
                )?);
            }
        }
    }
    Ok(findings)
}

pub fn unfrozen_install(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        let steps = common::steps(&job);
        // A job that commits or sets a frozen variable for its later steps decides its lock file
        // itself, so its installs are not reported.
        if steps.iter().any(writes_lockfile) || sets_frozen_variable(&steps) {
            continue;
        }
        for step in &steps {
            let Some(script) = step.run() else { continue };
            let commands = shell::commands(script);
            let unfrozen = commands
                .iter()
                .filter_map(|command| shell::program(&command.words))
                .find_map(|program| {
                    let frozen_env = |name: &str| env_set(workflow, &job, step, name);
                    let drift = unfrozen_command(&program, &frozen_env)?;
                    Some((
                        format!("{} {}", program.path, program.args.join(" ")),
                        drift,
                    ))
                });
            if let Some((invocation, drift)) = unfrozen {
                findings.push(common::finding(
                    workflow,
                    &UNFROZEN_INSTALL,
                    step.key("run"),
                    step.location.clone(),
                    format!(
                        "`{invocation}` {}; `{}` fails instead",
                        drift.what, drift.frozen
                    ),
                )?);
            }
        }
    }
    Ok(findings)
}

/// Steps that commit or open a pull request: a run command of `git commit` or `gh pr create`, or
/// one of these actions, matched by owner and name.
const COMMITTING_ACTIONS: &[&str] = &[
    "peter-evans/create-pull-request",
    "stefanzweifel/git-auto-commit-action",
    "EndBug/add-and-commit",
];

fn writes_lockfile(step: &common::Step) -> bool {
    let commits = step.run().is_some_and(|script| {
        let commands = shell::commands(script);
        commands
            .iter()
            .filter_map(|command| shell::program(&command.words))
            .any(|program| {
                matches!(shell::git_subcommand(&program), Some(("commit", _)))
                    || (program.name == "gh" && matches!(program.args, ["pr", "create", ..]))
            })
    });
    commits
        || COMMITTING_ACTIONS
            .iter()
            .any(|action| step.uses_action(action))
}

/// Variables that make `uv sync` frozen.
const FROZEN_VARIABLES: &[&str] = &["UV_LOCKED", "UV_FROZEN"];

/// Whether a run step writes a frozen variable to `GITHUB_ENV`, which sets it for the later steps.
fn sets_frozen_variable(steps: &[common::Step]) -> bool {
    steps.iter().filter_map(|step| step.run()).any(|script| {
        script.lines().any(|line| {
            line.contains("GITHUB_ENV") && FROZEN_VARIABLES.iter().any(|name| line.contains(name))
        })
    })
}

/// Whether the most specific `env` that names `name` (step, job, then workflow) sets it. A value
/// counts as set unless clap reads it as false: the empty string, `n`, `no`, `f`, `false`, `off`,
/// or `0` (`clap_builder/src/util/str_to_bool.rs` and `FalseyValueParser` at
/// 275db34ea9ac56b0f07bba784ab77a535bb492cc). An expression counts as set, since it may be true.
fn env_set(workflow: &Workflow, job: &common::Job, step: &common::Step, name: &str) -> bool {
    let value = [step.value, job.value, &workflow.value]
        .into_iter()
        .find_map(|scope| scope.get("env")?.get(name));
    let Some(value) = value else { return false };
    let text = value
        .as_str()
        .map(str::to_owned)
        .or_else(|| value.as_bool().map(|flag| flag.to_string()))
        .or_else(|| value.as_i64().map(|number| number.to_string()))
        .unwrap_or_default();
    text.contains("${{")
        || !matches!(
            text.to_ascii_lowercase().as_str(),
            "" | "n" | "no" | "f" | "false" | "off" | "0"
        )
}

/// What an unfrozen install does with the lock file, and the frozen command that fails when the lock
/// file does not match the manifest.
struct Drift {
    what: &'static str,
    frozen: &'static str,
}

/// The drift of `program` when it is a plain install that does not freeze its lock file.
fn unfrozen_command(program: &Program, env_set: &dyn Fn(&str) -> bool) -> Option<Drift> {
    let spec = match program.name {
        "npm" => &NPM,
        "pnpm" => &PNPM,
        "bun" | "uv" => &Spec::NONE,
        "pipenv" => &PIPENV,
        _ => return None,
    };
    let (leading, rest) = shell::leading_options(program.args, spec);
    let (&subcommand, args) = rest.split_first()?;
    let flags: Vec<Arg<'_>> = leading.into_iter().chain(shell::args(args, spec)).collect();
    let short = |letter: char| {
        flags
            .iter()
            .any(|arg| matches!(arg, Arg::Short(found, _) if *found == letter))
    };
    let long = |name: &str| {
        flags
            .iter()
            .any(|arg| matches!(arg, Arg::Long(found, _) if *found == name))
    };
    // Global installs, update-only installs, and installs that name something are not plain.
    if short('g') || long("global") || long("package-lock-only") || long("lockfile-only") {
        return None;
    }
    // `uv sync` takes no package, so its values are options, not targets.
    if program.name != "uv" && names_target(args, spec) {
        return None;
    }
    match (program.name, subcommand) {
        ("npm", subcommand) if NPM_INSTALL.contains(&subcommand) => Some(Drift {
            what: "accepts a lock file that does not match `package.json`",
            frozen: "npm ci",
        }),
        ("pnpm", "install" | "i") if long("no-frozen-lockfile") => Some(Drift {
            what: "accepts a lock file that does not match `package.json`",
            frozen: "pnpm install --frozen-lockfile",
        }),
        // Bun does not freeze on CI by itself; `--production` implies `--frozen-lockfile`
        // (oven-sh/bun `docs/pm/cli/install.mdx` at 17e422faab768e31eebbcbdb6902a9cf4fbd71c2).
        // The other spellings: `src/install/PackageManager/CommandLineArguments.rs`.
        ("bun", "install" | "i")
            if !["frozen-lockfile", "immutable", "production", "prod"]
                .into_iter()
                .any(long)
                && !short('p')
                && !short('P') =>
        {
            Some(Drift {
                what: "accepts a `bun.lock` that does not match `package.json`",
                frozen: "bun ci",
            })
        }
        // uv sync takes no package, and its `--locked` and `--frozen` read `UV_LOCKED` and
        // `UV_FROZEN` unless the matching `--no-` flag turns them off.
        ("uv", "sync")
            if !(long("locked") || (!long("no-locked") && env_set("UV_LOCKED")))
                && !(long("frozen") || (!long("no-frozen") && env_set("UV_FROZEN"))) =>
        {
            Some(Drift {
                what: "accepts a `uv.lock` that is out of date",
                frozen: "uv sync --locked",
            })
        }
        // `-r` and `--requirements` import packages, so they name something to install. `--skip-lock`
        // installs "from Pipfile bypassing lock mechanisms" (pypa/pipenv `pipenv/cli/options.py` at
        // 5e3485d7696f84ab3c302c95242ed7b977e77534).
        ("pipenv", "install") if !long("deploy") && !short('r') && !long("requirements") => {
            Some(Drift {
                what: if long("skip-lock") {
                    "bypasses `Pipfile.lock`, even one that is out of date"
                } else {
                    "accepts a `Pipfile.lock` that is out of date"
                },
                frozen: "pipenv install --deploy",
            })
        }
        _ => None,
    }
}

/// Whether the arguments of an install name something to install: a package, path, tarball, or
/// variable. A redirect (`>log`, `2>&1`, or a bare `>` whose target is the next word) names nothing.
fn names_target(args: &[&str], spec: &Spec) -> bool {
    let mut operands = shell::args(args, spec).filter_map(|arg| match arg {
        Arg::Operand(word) => Some(word),
        _ => None,
    });
    while let Some(word) = operands.next() {
        match word.find(['<', '>']) {
            None => return true,
            Some(at)
                if word[at..]
                    .trim_start_matches(['<', '>', '&', '|'])
                    .is_empty() =>
            {
                operands.next();
            }
            Some(_) => {}
        }
    }
    false
}

/// The subcommands npm runs as `install`: npm/cli `lib/utils/cmd-list.js` at
/// a5fec08348add7e75fa2498e6a9efe608b20aa8b. `install-clean` and `isntall-clean` map to `ci`,
/// which is frozen, so they are not listed.
const NPM_INSTALL: &[&str] = &[
    "install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
    "isntall",
];

/// pipenv's `install` options that take a value: `docs/cli.md` at 5e3485d7696f84ab3c302c95242ed7b977e77534.
const PIPENV: Spec = Spec {
    short: &['r'],
    long: &["categories", "requirements", "extra-pip-args", "python"],
};

/// Options that take a value. npm: `workspaces/config/lib/definitions/definitions.js` and
/// `bin/npx-cli.js` in npm/cli at cfd03796843cc9ae26c7034ab99bae6c002a4ba4; pnpm:
/// `versioned_docs/version-10.x/cli/{dlx,add}.md` in pnpm/pnpm.io at
/// 2e1e747c7acf3656cfb90a10e51398376990af84 (`-c`/`--shell-mode` and `-s`/`--silent` take none).
const PIP: Spec = Spec {
    short: &['r', 'c', 'e', 'i', 'f', 't'],
    long: &[
        "requirement",
        "constraint",
        "editable",
        "index-url",
        "extra-index-url",
        "find-links",
        "target",
    ],
};
// `subparsers.add_parser("run", ...)` in pypa/pipx `src/pipx/main.py` at
// de64bcc609ffdf7be84392751e46af0cd0fc5faa.
pub(super) const PIPX_RUN: Spec = Spec {
    short: &['i'],
    long: &[
        "spec",
        "index-url",
        "python",
        "pip-args",
        "python-args",
        "fetch-python",
        "cooldown",
        "backend",
        "with",
    ],
};
const NPM: Spec = Spec {
    short: &['w'],
    long: &[
        "prefix",
        "registry",
        "workspace",
        "loglevel",
        "omit",
        "include",
        "tag",
    ],
};
const NPX: Spec = Spec {
    short: &['p', 'c', 'w', 'C', 'L'],
    long: &[
        "package",
        "call",
        "shell",
        "script-shell",
        "userconfig",
        "cache",
        "prefix",
        "registry",
        "workspace",
        "loglevel",
        "omit",
        "include",
        "tag",
        "location",
        "allow-scripts",
    ],
};
const PNPM: Spec = Spec {
    short: &['F', 'C'],
    long: &[
        "registry",
        "loglevel",
        "filter",
        "dir",
        "package",
        "allow-build",
    ],
};
// `--cwd`: https://classic.yarnpkg.com/en/docs/cli/#toc-cwd
const YARN: Spec = Spec {
    short: &[],
    long: &["prefix", "registry", "cwd"],
};
// `ToolInstallArgs` and `ToolRunArgs` in astral-sh/uv `crates/uv-cli/src/lib.rs` at
// 7f396534d58321e60b5ba204151326712d912ece.
pub(super) const UV_TOOL: Spec = Spec {
    short: &['p', 'i', 'f', 'c', 'b', 'w', 'P', 'C'],
    long: &[
        "from",
        "with",
        "with-editable",
        "with-requirements",
        "python",
        "python-platform",
        "torch-backend",
        "index",
        "default-index",
        "index-url",
        "extra-index-url",
        "find-links",
        "constraints",
        "constraint",
        "overrides",
        "override",
        "excludes",
        "build-constraints",
        "build-constraint",
        "env-file",
        "upgrade-package",
        "upgrade-group",
        "config-setting",
        "config-settings",
        "config-settings-package",
        "link-mode",
        "generate-shell-completion",
    ],
};
const GO: Spec = Spec {
    short: &['C', 'o'],
    long: &[],
};
const CONDA: Spec = Spec {
    short: &['c', 'n', 'p', 'r'],
    long: &["channel", "name", "prefix", "file", "root-prefix"],
};
const CARGO: Spec = Spec {
    short: &['F', 'j'],
    long: &[
        "root", "features", "target", "jobs", "profile", "bin", "example", "registry", "index",
        "branch", "tag", "rev",
    ],
};
const GEM: Spec = Spec {
    short: &['s', 'i'],
    long: &["source", "install-dir"],
};

fn unpinned_install(program: &Program) -> bool {
    let words: Vec<&str> = std::iter::once(program.name)
        .chain(program.args.iter().copied())
        .collect();
    let words: Vec<&str> = match words.as_slice() {
        ["python" | "python3", "-m", rest @ ..] => rest.to_vec(),
        _ => words,
    };
    let words: Vec<&str> = match words.as_slice() {
        ["uv", "pip", rest @ ..] => [&["pip"][..], rest].concat(),
        ["uv", "tool", rest @ ..] => [&["uv tool"][..], rest].concat(),
        ["uvx", rest @ ..] => [&["uv tool", "run"][..], rest].concat(),
        ["pnpx", rest @ ..] => [&["pnpm", "dlx"][..], rest].concat(),
        _ => words,
    };
    if let ["npx", args @ ..] = words.as_slice() {
        return npx_unpinned(args);
    }
    // Global flags may precede the subcommand, as in `npm --prefix ./tools install`.
    let spec = match words.first().copied() {
        Some("pip" | "pip3") => &PIP,
        Some("uv tool") => &UV_TOOL,
        Some("npm") => &NPM,
        Some("pnpm") => &PNPM,
        Some("yarn") => &YARN,
        Some("go") => &GO,
        Some("conda" | "mamba" | "micromamba") => &CONDA,
        Some("cargo") => &CARGO,
        Some("gem") => &GEM,
        _ => &Spec::NONE,
    };
    let (leading, subcommand) = shell::leading_options(&words[1..], spec);
    let words: Vec<&str> = words.iter().take(1).chain(subcommand).copied().collect();
    let pip_unpinned = |package: &str| !package.contains("==") && !is_local_or_url(package);
    let npm_unpinned = |package: &str| !has_npm_version(package) && !is_local_or_url(package);
    match words.as_slice() {
        ["pip" | "pip3" | "pipx", "install", args @ ..] => packages(args, &PIP).any(pip_unpinned),
        ["pipx", "run", args @ ..] => {
            let (options, rest) = shell::leading_options(args, &PIPX_RUN);
            let specs: Vec<&str> = options
                .iter()
                .filter_map(|arg| match arg {
                    Arg::Long("spec", value) => *value,
                    _ => None,
                })
                .collect();
            // With `--path`, the operand is a local script rather than a package.
            let local = options
                .iter()
                .any(|arg| matches!(arg, Arg::Long("path", _)));
            unpinned_spec_or_first(specs, if local { &[] } else { rest }, pip_unpinned)
        }
        // uv also pins with `name@version`; `name@latest` moves (astral-sh/uv docs/concepts/tools.md
        // at e4c55567ada966de4911513b5c526070e6cddd3f).
        ["uv tool", "install", args @ ..] => uv_tool_packages(args)
            .into_iter()
            .any(is_unpinned_uv_package),
        ["uv tool", "run", args @ ..] => uv_tool_run_packages(args)
            .into_iter()
            .any(is_unpinned_uv_package),
        ["npm", "install" | "i" | "add", args @ ..] => packages(args, &NPM).any(npm_unpinned),
        ["pnpm", "install" | "i" | "add", args @ ..] => packages(args, &PNPM).any(npm_unpinned),
        ["pnpm", "dlx", args @ ..] => {
            let (dlx_options, rest) = shell::leading_options(args, &PNPM);
            let specs: Vec<&str> = leading
                .iter()
                .chain(&dlx_options)
                .filter_map(|arg| match arg {
                    Arg::Long("package", value) => *value,
                    _ => None,
                })
                .collect();
            unpinned_spec_or_first(specs, rest, npm_unpinned)
        }
        ["yarn", "global", "add", args @ ..] => packages(args, &YARN).any(npm_unpinned),
        // An exact module version is `v<major.minor.patch>` or a commit hash; `latest`, branch names,
        // and the prefixes `v1` and `v1.2` move (https://go.dev/ref/mod, Version queries).
        ["go", "install", args @ ..] => packages(args, &GO).any(|module| {
            !is_local_or_url(module)
                && module
                    .rsplit_once('@')
                    .is_none_or(|(_, version)| !is_exact_go_version(version))
        }),
        // `go run` without `@version` builds from the main module pinned by `go.sum`
        // (golang/go `src/cmd/go/internal/run/run.go` at 62495edba78805d112da70c78ecc40fb28405ab4).
        ["go", "run", args @ ..] => shell::leading_options(args, &GO)
            .1
            .first()
            .copied()
            .filter(|arg| is_named_package(arg))
            .is_some_and(|module| {
                !is_local_or_url(module)
                    && module
                        .rsplit_once('@')
                        .is_some_and(|(_, version)| !is_exact_go_version(version))
            }),
        // conda's match spec pins with `name=version` or `name==version`.
        ["conda" | "mamba" | "micromamba", "install", args @ ..] => packages(args, &CONDA)
            .any(|package| !package.contains('=') || package.contains(['<', '>'])),
        ["cargo", "install", args @ ..] => {
            let pinned_by_flag = shell::args(args, &CARGO)
                .any(|arg| matches!(arg, Arg::Long("version" | "vers" | "path" | "git", _)));
            !pinned_by_flag && packages(args, &CARGO).any(|name| !name.contains('@'))
        }
        ["gem", "install", args @ ..] => {
            let pinned_by_flag = shell::args(args, &GEM)
                .any(|arg| matches!(arg, Arg::Short('v', _) | Arg::Long("version", _)));
            !pinned_by_flag && packages(args, &GEM).any(|name| !name.contains(':'))
        }
        _ => false,
    }
}

/// Operands that name a package, skipping shell variables, expressions, and redirects.
fn packages<'a>(args: &'a [&'a str], spec: &'a Spec) -> impl Iterator<Item = &'a str> + 'a {
    shell::args(args, spec)
        .filter_map(|arg| match arg {
            Arg::Operand(operand) => Some(operand),
            _ => None,
        })
        .filter(|arg| is_named_package(arg))
}

fn is_named_package(arg: &str) -> bool {
    !arg.contains("${{") && !arg.starts_with('$') && !arg.starts_with('>')
}

/// `npx` runs the local project binary unless an explicit `@version` is given, so only moving
/// `@version` specifiers are unpinned (npm/cli `docs/lib/content/commands/npx.md` at
/// cfd03796843cc9ae26c7034ab99bae6c002a4ba4).
fn npx_unpinned(args: &[&str]) -> bool {
    let (options, rest) = shell::leading_options(args, &NPX);
    let specs: Vec<&str> = options
        .into_iter()
        .filter_map(|arg| match arg {
            Arg::Short('p', value) | Arg::Long("package", value) => value,
            _ => None,
        })
        .collect();
    unpinned_spec_or_first(specs, rest, |package| {
        !is_local_or_url(package)
            && package.rfind('@').is_some_and(|index| index > 0)
            && !has_npm_version(package)
    })
}

fn unpinned_spec_or_first(
    specs: Vec<&str>,
    rest: &[&str],
    unpinned: impl Fn(&str) -> bool,
) -> bool {
    if !specs.is_empty() {
        specs
            .into_iter()
            .filter(|arg| is_named_package(arg))
            .any(unpinned)
    } else {
        rest.first()
            .copied()
            .filter(|arg| is_named_package(arg))
            .is_some_and(unpinned)
    }
}

fn is_unpinned_uv_package(package: &str) -> bool {
    !package.contains("==")
        && !is_local_or_url(package)
        && package
            .rsplit_once('@')
            .is_none_or(|(_, version)| version.eq_ignore_ascii_case("latest"))
}

fn is_exact_go_version(version: &str) -> bool {
    version.strip_prefix('v').is_some_and(is_exact_semver)
        || version.len() >= 7 && version.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// What `uv tool install` installs: `--with` values, and `--from`'s value or else the operand,
/// which with `--from` only names the executable.
fn uv_tool_packages<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let from = shell::args(args, &UV_TOOL).any(|arg| matches!(arg, Arg::Long("from", _)));
    shell::args(args, &UV_TOOL)
        .filter_map(|arg| match arg {
            Arg::Long("from" | "with", value) | Arg::Short('w', value) => value,
            Arg::Operand(operand) if !from => Some(operand),
            _ => None,
        })
        .filter(|arg| is_named_package(arg))
        .collect()
}

/// What `uv tool run` / `uvx` fetches before tool arguments start at the first operand.
fn uv_tool_run_packages<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let (options, rest) = shell::leading_options(args, &UV_TOOL);
    let from = options
        .iter()
        .any(|arg| matches!(arg, Arg::Long("from", _)));
    options
        .into_iter()
        .filter_map(|arg| match arg {
            Arg::Long("from" | "with", value) | Arg::Short('w', value) => value,
            _ => None,
        })
        .chain((!from).then(|| rest.first().copied()).flatten())
        .filter(|arg| is_named_package(arg))
        .collect()
}

fn is_local_or_url(argument: &str) -> bool {
    argument.starts_with(['.', '/', '~'])
        || argument.contains("://")
        || argument.starts_with("git+")
        || argument.starts_with("file:")
        || [".whl", ".tar.gz", ".zip", ".tgz"]
            .iter()
            .any(|suffix| argument.ends_with(suffix))
}

/// An exact `major.minor.patch` version after the name, with optional prerelease or build
/// metadata. Dist-tags (`latest`), wildcards (`*`, `1.x`), partial versions, and ranges move.
fn has_npm_version(package: &str) -> bool {
    let Some(index) = package.rfind('@').filter(|index| *index > 0) else {
        return false;
    };
    is_exact_semver(package[index + 1..].trim_start_matches(['v', '=']))
}

fn is_exact_semver(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

pub fn remote_script(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            let Some(script) = step.run() else { continue };
            if pipes_download_to_interpreter(script) || runs_downloaded_file(script) {
                findings.push(common::finding(
                    workflow,
                    &REMOTE_SCRIPT,
                    step.key("run"),
                    step.location.clone(),
                    "downloaded script runs without an integrity check",
                )?);
            }
        }
    }
    Ok(findings)
}

/// `script` without shell comments: a `#` that starts a word outside quotes ends the line.
// ponytail: quotes are tracked per line, so a comment inside a multi-line string is dropped too.
fn without_comments(script: &str) -> String {
    script
        .lines()
        .map(|line| {
            let mut quote = None;
            let mut previous = ' ';
            for (index, character) in line.char_indices() {
                match (quote, character) {
                    (None, '"' | '\'') => quote = Some(character),
                    (Some(open), _) if open == character => quote = None,
                    (None, '#') if previous.is_whitespace() => return &line[..index],
                    _ => {}
                }
                previous = character;
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Interpreters, the short options that make them run code from an argument and leave stdin as
/// data (`bash -c`, `python3 -c`/`-m`, `perl -ne`, `node -e`/`-p`; `bash -s` still runs stdin),
/// and the short options that take a value, as in `perl -I/usr/share/perl5`.
/// From bash(1), https://docs.python.org/3/using/cmdline.html, perlrun(1), ruby(1), and
/// https://nodejs.org/api/cli.html.
const INTERPRETERS: &[(&str, &[char], Spec)] = &[
    ("sh", &['c'], SHELL),
    ("bash", &['c'], SHELL),
    ("zsh", &['c'], SHELL),
    ("dash", &['c'], SHELL),
    ("ksh", &['c'], SHELL),
    ("python", &['c', 'm'], PYTHON),
    ("python3", &['c', 'm'], PYTHON),
    (
        "perl",
        &['e', 'E'],
        Spec {
            short: &['0', 'C', 'd', 'D', 'i', 'I', 'l', 'm', 'M', 'x', 'V'],
            long: &[],
        },
    ),
    (
        "ruby",
        &['e'],
        Spec {
            short: &['0', 'C', 'E', 'F', 'i', 'I', 'r', 'T', 'W', 'x'],
            long: &[],
        },
    ),
    (
        "node",
        &['e', 'p'],
        Spec {
            short: &['r', 'C'],
            long: &[],
        },
    ),
];
const SHELL: Spec = Spec {
    short: &['o', 'O'],
    long: &[],
};
const PYTHON: Spec = Spec {
    short: &['W', 'X'],
    long: &[],
};

/// When `program` is an interpreter: whether its options make it run code from an argument, and
/// the words from its first operand (the script) on.
fn interpreter<'a, 'w>(program: &Program<'a, 'w>) -> Option<(bool, &'w [&'a str])> {
    let (_, code, spec) = INTERPRETERS
        .iter()
        .find(|(name, ..)| *name == program.name)?;
    let (options, operands) = shell::leading_options(program.args, spec);
    let runs_argument = options.iter().any(|option| match option {
        Arg::Short(letter, _) => code.contains(letter),
        Arg::Long(name, _) => matches!(*name, "eval" | "print"),
        Arg::Operand(_) => false,
    });
    Some((runs_argument, operands))
}

/// Whether a download reaches an interpreter that runs its stdin, through a pipe or a process
/// or command substitution.
fn pipes_download_to_interpreter(script: &str) -> bool {
    let substituted = without_comments(script)
        .replace("\\\n", " ")
        .lines()
        .any(|line| {
            line.contains("<(curl")
                || line.contains("<(wget")
                || (line.contains("$(curl") || line.contains("$(wget"))
                    && ["sh -c", "bash -c", "eval"]
                        .iter()
                        .any(|runner| line.contains(runner))
        });
    let mut downloaded = false;
    substituted
        || shell::commands(script).iter().any(|command| {
            downloaded &= command.piped;
            let runs_stdin = shell::program(&command.words)
                .and_then(|program| interpreter(&program))
                .is_some_and(|(runs_argument, _)| !runs_argument);
            let pipes = downloaded && runs_stdin;
            downloaded |= command
                .words
                .iter()
                .any(|word| word.contains("curl") || word.contains("wget"));
            pipes
        })
}

/// Checksum and signature tools; running one after a download counts as its integrity check.
const VERIFIERS: &[&str] = &[
    "sha256sum",
    "sha512sum",
    "shasum",
    "gpg",
    "cosign",
    "minisign",
];

/// Short options of curl(1) and wget(1) that take a value, plus the output options.
const CURL: Spec = Spec {
    short: &[
        'A', 'b', 'c', 'C', 'd', 'D', 'e', 'E', 'F', 'H', 'K', 'm', 'o', 'P', 'Q', 'r', 't', 'T',
        'u', 'U', 'w', 'x', 'X', 'y', 'Y', 'z',
    ],
    long: &["output"],
};
const WGET: Spec = Spec {
    short: &[
        'a', 'A', 'B', 'D', 'e', 'i', 'I', 'l', 'o', 'O', 'P', 'Q', 'R', 't', 'T', 'U', 'w', 'X',
    ],
    long: &["output-document"],
};

/// File names a `curl` or `wget` command saves: curl's `-o file` and `-O` (the URL's last
/// segment), and wget's `-O file` or, without it, the URL's last segment. `-O -` is stdout.
fn saved_files(program: &Program) -> Vec<String> {
    let (output, remote, spec) = match program.name {
        "curl" => ('o', Some('O'), &CURL),
        "wget" => ('O', None, &WGET),
        _ => return Vec::new(),
    };
    let url_name = || {
        program
            .args
            .iter()
            .find(|word| word.contains("://"))
            .and_then(|url| url.split(['?', '#']).next())
            .and_then(|url| url.rsplit('/').next())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    };
    let mut files = Vec::new();
    let mut named = false;
    for arg in shell::args(program.args, spec) {
        let value = match arg {
            Arg::Short(letter, value) if letter == output => value,
            Arg::Long("output" | "output-document", value) => value,
            // curl's `-O` saves under the URL's last segment.
            Arg::Short(letter, _) if Some(letter) == remote => Some(""),
            Arg::Long("remote-name", _) if remote.is_some() => Some(""),
            _ => None,
        };
        match value {
            None => continue,
            Some("-") => {}
            Some("") => files.extend(url_name()),
            Some(file) => files.push(file.to_owned()),
        }
        named = true;
    }
    if !named && program.name == "wget" {
        files.extend(url_name());
    }
    files
}

/// Whether a script saves a download to a file and then runs that file before any checksum or
/// signature tool runs.
fn runs_downloaded_file(script: &str) -> bool {
    let mut downloaded: Vec<String> = Vec::new();
    for command in shell::commands(script) {
        let Some(program) = shell::program(&command.words) else {
            continue;
        };
        if VERIFIERS.contains(&program.name) {
            downloaded.clear();
            continue;
        }
        downloaded.extend(
            saved_files(&program)
                .iter()
                .map(|file| shell::basename(file).to_owned()),
        );
        let runs = match interpreter(&program) {
            Some((false, operands)) => operands.first().copied(),
            Some((true, _)) => None,
            None if matches!(program.name, "source" | ".") => program.args.first().copied(),
            None if program.path.contains('/') => Some(program.path),
            None => None,
        };
        if runs.is_some_and(|file| {
            downloaded
                .iter()
                .any(|saved| saved == shell::basename(file))
        }) {
            return true;
        }
    }
    false
}

// ponytail: A fixed list of high-traffic publishers; load a curated
// popularity list when a larger corpus justifies it.
const KNOWN_OWNERS: &[&str] = &[
    "actions",
    "github",
    "docker",
    "aws-actions",
    "azure",
    "google-github-actions",
    "hashicorp",
    "gradle",
    "pypa",
    "codecov",
    "step-security",
    "anthropics",
];

/// Legitimate publishers one edit away from a known owner, seen in the benchmark corpus.
const KNOWN_NEIGHBORS: &[&str] = &["actionsx"];

pub fn typosquatting(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for (route, location, uses) in common::all_uses(workflow) {
        let Some(reference) = common::parse_uses(uses) else {
            continue;
        };
        let owner = reference.owner.to_ascii_lowercase();
        if KNOWN_NEIGHBORS.contains(&owner.as_str()) {
            continue;
        }
        if let Some(known) = KNOWN_OWNERS
            .iter()
            .find(|known| **known != owner && one_edit_apart(&owner, known))
        {
            findings.push(common::finding(
                workflow,
                &TYPOSQUATTING,
                route,
                location,
                format!(
                    "owner `{}` is one edit away from `{known}`",
                    reference.owner
                ),
            )?);
        }
    }
    Ok(findings)
}

// Release assets need a signature or an attestation that consumers can check. OWASP CICD-SEC-09
// asks for artifact signing and verification (Sigstore and SLSA are its examples):
// https://github.com/OWASP/www-project-top-10-ci-cd-security-risks/blob/74b2c790d5512998f232480dde61d4d42fa692ae/CICD-SEC-09-Improper-Artifact-Integrity-Validation.md
// The tag is `artifact-poisoning`, the taxonomy's tag for artifacts that reach consumers without an
// integrity check. No tag names a missing signature, so this one is the closest.
// The SBOM is left out: OpenSSF OSPS-QA-02.02 asks for one with compiled assets only, which the
// file does not show (https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-QA.yaml#L72).
pub const UNSIGNED_RELEASE: Rule = Rule {
    id: "unsigned-release",
    summary: "Release assets uploaded by a workflow need a signature or an attestation in the same workflow.",
    tag: "artifact-poisoning",
    severity: Severity::Warning,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// Actions that upload one input's files as release assets, with the separators of that input.
/// softprops/action-gh-release reads `files` as newline-delimited globs, and ncipollo/release-action
/// reads `artifacts` as a comma-delimited list, both in their READMEs:
/// https://github.com/softprops/action-gh-release/blob/81bcb42c54f46a088f17b147b5c05d4110f4e171/README.md#L92
/// https://github.com/ncipollo/release-action/blob/4197432cf2a5d841d2b2bd8b3dff50ec1284542b/README.md#L20
/// actions/upload-release-asset takes one required `asset_path` (action.yml line 8), and
/// svenstaro/upload-release-action one `file`, a local file or a glob (README line 10):
/// https://github.com/actions/upload-release-asset/blob/ef2adfe8cb8ebfa540930c452c576b3819990faa/action.yml#L8
/// https://github.com/svenstaro/upload-release-action/blob/29e53e917877a24fad85510ded594ab3c9ca12de/README.md#L10
const UPLOAD_ACTIONS: &[(&str, &str, &[char])] = &[
    ("softprops/action-gh-release", "files", &['\n']),
    ("ncipollo/release-action", "artifacts", &['\n', ',']),
    ("actions/upload-release-asset", "asset_path", &[]),
    ("svenstaro/upload-release-action", "file", &[]),
];

// `gh release create [<tag>] [<files>...]` and `gh release upload <tag> <files>...` in cli/cli at
// 6fa5b58fbc9b54cb7fd57e63ad6315864467598b: pkg/cmd/release/create/create.go (`Use`, line 82, and
// the flags, lines 212-224), and pkg/cmd/release/upload/upload.go (`Use`, line 40). The `--repo`
// flag is persistent, from pkg/cmdutil/repo_override.go line 37.
const RELEASE_CREATE: Spec = Spec {
    short: &['F', 'R', 'n', 't'],
    long: &[
        "discussion-category",
        "notes",
        "notes-file",
        "notes-start-tag",
        "repo",
        "target",
        "title",
    ],
};
const RELEASE_UPLOAD: Spec = Spec {
    short: &['R'],
    long: &["repo"],
};

// Scorecard's Signed-Releases probe counts these release asset names as signatures
// (probes/releasesAreSigned/impl.go line 43 at 4c48271472229429091d1e65621856a377c13982), and
// `*.intoto.jsonl` as SLSA provenance (docs/checks.md line 643 at the same commit).
const SIGNATURE_EXTENSIONS: &[&str] = &[
    ".asc",
    ".minisig",
    ".sig",
    ".sign",
    ".sigstore",
    ".sigstore.json",
    ".intoto.jsonl",
];

/// Steps that sign or attest what they publish, or whose signing a configuration decides. The attest
/// actions create signed attestations (actions/attest at 8328c6e79c9e5a3aad215ba0398509307198c365,
/// README lines 11-12; attest-build-provenance at 9d57eef8c06cd9d6b433effeeb7a6a77b3ff94ad, lines
/// 9-10; attest-sbom, a wrapper of actions/attest, at 4c8abdcbea4a6b66f70fd1169e70af4bf5b13701, line
/// 10). Sigstore's gh-action-sigstore-python signs files (8e4c09de85da1cf66a669af499d63732eeb28399,
/// README line 8). GoReleaser signs when its configuration enables signing (goreleaser-action at
/// b03eb69ccd2fde0f105714b562641f3b8d8850ab, README lines 152-156), and PyPI attests distribution
/// files by default with Trusted Publishing (pypa/gh-action-pypi-publish at
/// 291acab77c1c711c0667da4695ad2f428dcf00f3, README lines 118-120). crazy-max/ghaction-import-gpg
/// imports a signing key (d841757ac5238e3fe43026108ae9f7496cc95157, README line 10), so a workflow
/// that imports one signs somewhere. The file cannot show whether those configurations or keys
/// are used, so these steps count as signers.
const SIGNERS: &[&str] = &[
    "actions/attest",
    "actions/attest-build-provenance",
    "actions/attest-sbom",
    "sigstore/gh-action-sigstore-python",
    "goreleaser/goreleaser-action",
    "pypa/gh-action-pypi-publish",
    "crazy-max/ghaction-import-gpg",
];

/// Whether `script` runs a command that signs files or attests them. `gpg` signs with `--sign`,
/// `--clearsign`, or `--detach-sign` (`-s` or `-b`), and accepts an unambiguous abbreviation of a
/// long option: `--detach-sig` and `--detach-si` both sign, as `gpg` 2.4.4 showed (the manual's
/// text on abbreviations: gpg/gnupg a17cd7e9089bb4b89cb0edc5731778c4d1906a0f, doc/gpg.texi lines
/// 137-162 and 4181-4183). `cosign sign-blob` and `cosign attest-blob` sign files and attest them
/// (sigstore/cosign f3f035b91096657a55e06b250a0c60218b92c76d, doc/cosign_attest-blob.md).
/// `minisign -S` signs files (jedisct1/minisign 96eba7c33b85d3861f8a2be532ec8dca65c382b7,
/// share/man/man1/minisign.1 line 46). `codesign --sign` signs code (keith/xcode-man-pages
/// c69a3ad8c757ab11c521842ba21c0b1620869c02, docs/codesign.1.html line 314). `signtool sign`
/// (MicrosoftDocs/win32 bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583, desktop-src/SecCrypto/signtool.md
/// line 40), `apksigner sign` (https://developer.android.com/tools/apksigner), and `jarsigner`,
/// which signs unless given `-verify` (https://docs.oracle.com/en/java/javase/21/docs/specs/man/jarsigner.html),
/// sign too. `goreleaser release` runs the release, which signs when the configuration enables it
/// (goreleaser/goreleaser 241b44bb91dbdcf324efc717386aa976de7b05cf, cmd/release.go line 48;
/// www/content/customization/sign/sign.md). `npm publish` generates provenance with Trusted
/// Publishing or the `provenance` option (npm/cli 7acc37758c66bd6c7fb04d80e21b61c2e886a71a,
/// workspaces/config/lib/definitions/definitions.js lines 2007-2019). `cosign sign` signs images,
/// not files, so it does not count.
fn signs(script: &str) -> bool {
    shell::commands(script).iter().any(|command| {
        shell::program(&command.words).is_some_and(|program| match program.name {
            "gpg" | "gpg2" => gpg_signs(program.args),
            "cosign" => program
                .args
                .iter()
                .any(|word| matches!(*word, "sign-blob" | "attest-blob")),
            "minisign" => shell::args(program.args, &shell::Spec::NONE)
                .any(|arg| matches!(arg, Arg::Short('S', _))),
            "codesign" => shell::args(program.args, &shell::Spec::NONE)
                .any(|arg| matches!(arg, Arg::Short('s', _) | Arg::Long("sign", _))),
            "signtool" | "apksigner" => program.args.first().copied() == Some("sign"),
            "jarsigner" => !program.args.contains(&"-verify"),
            "goreleaser" => program.args.first().copied() == Some("release"),
            "npm" => program.args.first().copied() == Some("publish"),
            _ => false,
        })
    })
}

/// Whether `args` of `gpg` sign: a short `-s` or `-b` in any cluster, or a long option that names a
/// signature, including an abbreviation of `detach-sign` of at least `detach-s`.
fn gpg_signs(args: &[&str]) -> bool {
    shell::args(args, &shell::Spec::NONE).any(|arg| match arg {
        Arg::Short(letter, _) => matches!(letter, 's' | 'b'),
        Arg::Long(name, _) => {
            matches!(name, "sign" | "clearsign" | "clear-sign")
                || (name.len() >= "detach-s".len() && "detach-sign".starts_with(name))
        }
        Arg::Operand(_) => false,
    })
}

/// Whether a file name is nothing but `${{ }}` expressions, which proves no file is uploaded.
fn only_expressions(name: &str) -> bool {
    let mut rest = name.trim();
    while !rest.is_empty() {
        let Some(after) = rest.strip_prefix("${{") else {
            return false;
        };
        let Some(end) = after.find("}}") else {
            return false;
        };
        rest = after[end + 2..].trim_start();
    }
    true
}

/// The publisher that `step` uploads release assets with, and the file names it uploads that are
/// not nothing but expressions. A name with text and an expression, such as
/// `dist/app-${{ github.ref_name }}.tar.gz`, counts. `None` when the step uploads no such name.
/// For `gh release create`, the tag is optional, so a single operand may be a file and is not
/// counted.
fn upload_of<'a>(step: &Step<'a>) -> Option<(String, Vec<&'a str>)> {
    let names: (String, Vec<&'a str>) = if step.uses().is_some() {
        let (action, input, separators) = UPLOAD_ACTIONS
            .iter()
            .find(|(action, ..)| step.uses_action(action))?;
        let names = step
            .input_str(input)?
            .split(|c| separators.contains(&c))
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        ((*action).to_owned(), names)
    } else {
        let commands = shell::commands(step.run()?);
        commands.iter().find_map(|command| {
            let program = shell::program(&command.words)?;
            if program.name != "gh" {
                return None;
            }
            let [release, sub, rest @ ..] = program.args else {
                return None;
            };
            let spec = match (*release, *sub) {
                ("release", "create") => &RELEASE_CREATE,
                ("release", "upload") => &RELEASE_UPLOAD,
                _ => return None,
            };
            let names = shell::args(rest, spec)
                .filter_map(|arg| match arg {
                    Arg::Operand(word) => Some(word),
                    _ => None,
                })
                .skip(1)
                .collect();
            Some((format!("gh release {sub}"), names))
        })?
    };
    let (publisher, names) = names;
    let files: Vec<&str> = names
        .into_iter()
        .filter(|name| !only_expressions(name))
        .collect();
    (!files.is_empty()).then_some((publisher, files))
}

/// Release uploads with no signing or attesting step anywhere in the workflow file, one finding per
/// uploading step. A signature file in an upload's names signs the release. A job that calls a
/// reusable workflow, or a step that calls a local action (`./`), may sign in a file this scan
/// does not read, so the whole workflow gets no finding then.
pub fn unsigned_release(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let jobs = common::jobs(workflow);
    if jobs.iter().any(|job| job.get("uses").is_some()) {
        return Ok(Vec::new());
    }
    let steps: Vec<Step> = jobs.iter().flat_map(common::steps).collect();
    if steps
        .iter()
        .any(|step| step.uses().is_some_and(|uses| uses.starts_with("./")))
    {
        return Ok(Vec::new());
    }
    let uploads: Vec<(&Step, String, Vec<&str>)> = steps
        .iter()
        .filter_map(|step| {
            let (publisher, files) = upload_of(step)?;
            Some((step, publisher, files))
        })
        .collect();
    let signature_file = uploads.iter().any(|(_, _, files)| {
        files
            .iter()
            .any(|file| SIGNATURE_EXTENSIONS.iter().any(|ext| file.ends_with(ext)))
    });
    let signed = signature_file
        || steps.iter().any(|step| {
            SIGNERS.iter().any(|action| step.uses_action(action)) || step.run().is_some_and(signs)
        });
    if signed {
        return Ok(Vec::new());
    }
    uploads
        .into_iter()
        .map(|(step, publisher, _)| {
            common::finding(
                workflow,
                &UNSIGNED_RELEASE,
                step.anchor(),
                step.location.clone(),
                format!("`{publisher}` uploads release assets, but no step in this workflow signs or attests them"),
            )
        })
        .collect()
}

/// Optimal string alignment distance of exactly one: an insertion, deletion,
/// substitution, or adjacent transposition.
fn one_edit_apart(left: &str, right: &str) -> bool {
    let (a, b) = (left.as_bytes(), right.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[prefix..], &b[prefix..]);
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => {
            a[1..] == b[1..] || (a.len() >= 2 && a[0] == b[1] && a[1] == b[0] && a[2..] == b[2..])
        }
        std::cmp::Ordering::Less => a == &b[1..],
        std::cmp::Ordering::Greater => &a[1..] == b,
    }
}
