//! Rules that read repository files next to the workflows, not a single workflow.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use yaml_serde::Value;
use yamlpath::Route;

use super::common::{Job, Step};
use super::{Finding, Options, Rule, common, shell, supply_chain};
use crate::github::{ApiError, GitHub};
use crate::policy::{Persona, Severity};
use crate::tree::Tree;
use crate::workflow::Workflow;

// zizmor `dependabot-cooldown` and Dependabot's `cooldown` option:
// https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#cooldown-
pub const COOLDOWN: Rule = Rule {
    id: "missing-release-cooldown",
    summary: "Dependabot updates should wait for a minimum release age.",
    tag: "missing-release-cooldown",
    severity: Severity::Note,
    persona: Persona::Pedantic,
    equivalents: &[("zizmor", "dependabot-cooldown")],
    configurable: true,
    relational: false,
};

// Fares et al. (arXiv 2601.14455) FGB-05 "Hardening Gap Weakness" and the StepSecurity
// secure-repo checks (Dependabot, CodeQL, dependency review, OpenSSF Scorecard).
// The policy files (SECURITY.md, code owners) share this rule: each gap is one finding, named by its file.
pub const TOOLING: Rule = Rule {
    id: "missing-security-tooling",
    summary: "Repositories should have a SECURITY.md and code owners, update dependencies, and run code, dependency, secret, license, and workflow scanners.",
    tag: "missing-security-tooling",
    severity: Severity::Note,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// The workflow dependency lockfile, which `gh actions-lock` writes and no one edits by hand.
pub const LOCKFILE: &str = ".github/workflows/actions.lock";

// GitHub: once a workflow is onboarded, every action dependency it uses must be present in the lockfile.
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/concepts/security/workflow-dependency-lockfiles.md#L30
// The lockfile keys each entry by `owner/repo@ref`, without a sub-path, and lists the entries of each workflow:
// https://github.com/github/actions-lockfile/blob/54969dc7fee8b1e0e22b06bd4b591c44232f831c/go/pkg/lockfile/pin.go#L13-L16
// https://github.com/github/actions-lockfile/blob/54969dc7fee8b1e0e22b06bd4b591c44232f831c/go/pkg/lockfile/lockfile.go#L75
// Reusable workflow calls, `./` and `$/` actions, and container images are not in the lockfile:
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/concepts/security/workflow-dependency-lockfiles.md#L18
// https://github.com/github/gh-actions-lock/blob/0f2448c295a1595a53f7a1c341e28099bbddf69f/internal/workflowfile/images.go#L10
pub const UNLOCKED: Rule = Rule {
    id: "unlocked-action",
    summary: "An action used by an onboarded workflow must be listed in the workflow dependency lockfile.",
    tag: "unpinned-action",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// GitHub runs at most three levels of workflow_run chains. Its words and the example that counts them:
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md#L1210
// "You can't use `workflow_run` to chain together more than three levels of workflows. For example, if you attempt to
// trigger five workflows (named `B` to `F`) to run sequentially after an initial workflow `A` has run (that is:
// `A` → `B` → `C` → `D` → `E` → `F`), workflows `E` and `F` will not be run."
// A is level zero, so B, C, and D are levels one to three, and E, at level four, never runs.
pub const WORKFLOW_RUN_CHAIN: Rule = Rule {
    id: "workflow-run-chain",
    summary: "Workflows chained by workflow_run should stay within three levels, or the deeper ones never run.",
    tag: "syntax/schema-validity",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// The deepest level GitHub runs: a workflow at level four or deeper never starts.
const LAST_LEVEL: usize = 3;

/// What the chain rule needs from one workflow, read while the scan parses it.
#[derive(Clone, Default)]
pub struct RunNode {
    /// The `name`, or `None` when the workflow has none and GitHub knows it by its path.
    pub name: Option<String>,
    /// Starts without a `workflow_run` completing. A trigger the rule cannot read counts as one,
    /// so the rule never reports a workflow that might run.
    pub root: bool,
    /// The names in `workflow_run.workflows`.
    pub parents: Vec<String>,
}

/// The `RunNode` of each workflow file of the scan, keyed by `Tree::identity` of its path.
pub type RunNodes = HashMap<PathBuf, RunNode>;

/// The chain facts of a parsed workflow.
pub fn run_node(workflow: &Workflow) -> RunNode {
    let name = workflow
        .value
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let on = workflow.value.get("on");
    let events: Option<Vec<&str>> = match on {
        Some(Value::String(event)) => Some(vec![event]),
        Some(Value::Sequence(events)) => events.iter().map(Value::as_str).collect(),
        Some(Value::Mapping(events)) => events.keys().map(Value::as_str).collect(),
        _ => None,
    };
    let Some(events) = events else {
        return RunNode {
            name,
            root: true,
            parents: Vec::new(),
        };
    };
    let other = events.iter().any(|event| *event != "workflow_run");
    // An expression in the list could name any workflow, so the list is not used.
    let listed: Option<Vec<&str>> = on
        .and_then(|on| on.get("workflow_run"))
        .and_then(|run| run.get("workflows"))
        .and_then(Value::as_sequence)
        .and_then(|names| names.iter().map(Value::as_str).collect());
    let usable =
        listed.filter(|names| !names.is_empty() && names.iter().all(|name| !name.contains("${{")));
    let root = other || events.is_empty() || (events.contains(&"workflow_run") && usable.is_none());
    RunNode {
        name,
        root,
        parents: usable
            .unwrap_or_default()
            .into_iter()
            .map(str::to_owned)
            .collect(),
    }
}

pub struct Located {
    pub path: PathBuf,
    pub place: Place,
    pub finding: Finding,
}

/// What a repository finding's lines point into.
pub enum Place {
    /// The text of the file at `path`.
    File(String),
    /// The repository as a whole, named by its `.github` directory or the scanned input. A
    /// directory is not a file, so annotations and SARIF place the finding on `anchor`, a scanned
    /// workflow inside it, which the scan sets once the workflows are known.
    Repository { anchor: Option<PathBuf> },
}

/// zizmor's default for `rules.dependabot-cooldown.config.days`.
const DEFAULT_COOLDOWN_DAYS: u64 = 7;

/// Dependabot waits this long when `cooldown` or its `default-days` is absent:
/// https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#cooldown-
const DEPENDABOT_DEFAULT_DAYS: u64 = 3;

pub fn cooldown(
    tree: &dyn Tree,
    honor_ignores: bool,
    options: Options,
) -> Result<Vec<Located>, String> {
    let mut found = Vec::new();
    for path in [".github/dependabot.yml", ".github/dependabot.yaml"] {
        if let Some(source) = tree.read(path)? {
            found.extend(cooldown_file(
                &tree.path(path),
                source,
                honor_ignores,
                options,
            )?);
        }
    }
    Ok(found)
}

/// Checks the Dependabot config `source`, read from `path`.
pub fn cooldown_file(
    path: &Path,
    source: String,
    honor_ignores: bool,
    options: Options,
) -> Result<Vec<Located>, String> {
    let minimum = options
        .and_then(|options| options.get("days"))
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_COOLDOWN_DAYS);
    let mut found = Vec::new();
    let config =
        Workflow::parse_yaml(source).map_err(|error| format!("{}: {error}", path.display()))?;
    let Some(updates) = config.value.get("updates").and_then(Value::as_sequence) else {
        return Ok(found);
    };
    for (index, update) in updates.iter().enumerate() {
        let configured = update
            .get("cooldown")
            .and_then(|cooldown| cooldown.get("default-days"))
            .and_then(Value::as_u64);
        let days = configured.unwrap_or(DEPENDABOT_DEFAULT_DAYS);
        if days >= minimum {
            continue;
        }
        let source = if configured.is_some() {
            ""
        } else {
            " (Dependabot's default)"
        };
        let message =
            format!("cooldown of {days} day(s){source} is below the {minimum}-day minimum");
        let ecosystem = update
            .get("package-ecosystem")
            .and_then(Value::as_str)
            .unwrap_or("?");
        let finding = common::finding(
            &config,
            &COOLDOWN,
            Route::default().with_key("updates").with_key(index),
            format!("update `{ecosystem}`"),
            message,
        )?;
        if !honor_ignores || !super::ignored(&config, &finding) {
            found.push(Located {
                path: path.to_path_buf(),
                place: Place::File(config.document.source().to_owned()),
                finding,
            });
        }
    }
    Ok(found)
}

/// The Renovate names are the ones it reads on GitHub, without `package.json`, which says nothing
/// about Renovate by existing:
/// https://github.com/renovatebot/renovate/blob/05c5e01560437bc1e0e04ec30754ff75303459a0/lib/config/app-strings.ts#L6-L13
const UPDATE_CONFIGS: &[&str] = &[
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".github/renovate.json",
    ".github/renovate.jsonc",
    ".github/renovate.json5",
    "renovate.json",
    "renovate.jsonc",
    "renovate.json5",
    ".renovaterc",
    ".renovaterc.json",
    ".renovaterc.jsonc",
    ".renovaterc.json5",
];

// A `uses:` line matches a scanner's action without case and with the exact owner and name. A `docker://` image
// matches by its name, without tag or digest. A `run` step counts for a CLI it starts directly, through `uvx`,
// `pipx run`, or `uv run`, or through a program written as an expression that names the CLI.

/// A `uses:` action that runs a scanner. `switches` are Super-Linter's variables: the action does not run the scanner
/// when every one of them is set to `false` in the `env` of the step, its job, or the workflow.
struct Action {
    name: &'static str,
    switches: &'static [&'static str],
}

impl Action {
    const fn plain(name: &'static str) -> Self {
        Self {
            name,
            switches: &[],
        }
    }

    const fn switched(name: &'static str, switches: &'static [&'static str]) -> Self {
        Self { name, switches }
    }

    fn switched_off(&self, workflow: &Workflow, job: &Job, step: &Step) -> bool {
        let scopes = [step.value, job.value, &workflow.value];
        let off = |switch: &str| {
            scopes
                .iter()
                .find_map(|scope| scope.get("env")?.get(switch))
                .is_some_and(|value| {
                    matches!(value, Value::Bool(false))
                        || value
                            .as_str()
                            .is_some_and(|text| text.trim().eq_ignore_ascii_case("false"))
                })
        };
        !self.switches.is_empty() && self.switches.iter().all(|&switch| off(switch))
    }
}

/// A scanner that a workflow must run. `clis` are the programs a `run` step can start, each with the subcommands
/// that scan; an empty list accepts any invocation that does not ask for its version or help.
struct Scanner {
    what: &'static str,
    actions: &'static [Action],
    clis: &'static [(&'static str, &'static [&'static str])],
    /// GitHub's own secret scanning, when the API reports it enabled, also counts.
    github_secrets: bool,
    /// Reported only in a repository that has workflows, so a repository without any keeps its notes.
    needs_workflows: bool,
}

impl Scanner {
    fn runs(&self, workflow: &Workflow, job: &Job, step: &Step) -> bool {
        self.actions.iter().any(|action| {
            uses_matches(step, action.name) && !action.switched_off(workflow, job, step)
        }) || self
            .clis
            .iter()
            .any(|(program, subcommands)| cli_runs(step, program, subcommands))
    }
}

// CodeQL is its `analyze` action, as in OpenSSF Scorecard's SAST check; `upload-sarif` also uploads the results of other
// tools https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/checks/raw/sast.go#L58
//
// Secret scanners. Actions: gitleaks/gitleaks-action https://github.com/gitleaks/gitleaks-action/blob/bcfb9cce635345aac9996cedc19b2de8e01b894f/README.md#L40,
// its old name zricethezav/gitleaks-action (README.md#L15 of the same commit, which links the new name);
// gacts/gitleaks https://github.com/gacts/gitleaks/blob/1a456184353648d3c8ccab6453fee4355b53759b/README.md#L70;
// trufflesecurity/trufflehog https://github.com/trufflesecurity/trufflehog/blob/385835b6f32f402592a6093a1bee8c8982784562/README.md#L755;
// GitGuardian/ggshield-action https://github.com/GitGuardian/ggshield-action/blob/60b8b0ad58c307757756e0aa127e23170ef73c2f/README.md#L41,
// whose tree has no sub-action, so no sub-path is accepted.
// CLIs: `gitleaks git` and `gitleaks dir`, with `detect` and `protect` that are deprecated since v8.19.0
// https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/README.md#L168 (`git` at #L179,
// `dir` at #L184); `trufflehog git`, `github`, and `filesystem` https://github.com/trufflesecurity/trufflehog/blob/385835b6f32f402592a6093a1bee8c8982784562/README.md#L188.
// Super-Linter runs GitLeaks unless `VALIDATE_GITLEAKS` is `false`; its README names the standard and slim images
// https://github.com/super-linter/super-linter/blob/1852d65d9b4e8a34bf7f290522253b84def5898e/README.md#L190, and the
// variable table at #L431 defaults the variable to `true`. Its old name github/super-linter is a fork that its
// README warns "might not be current" (https://github.com/github/super-linter/blob/ecccb5e80af583b5e3d19585e7aba30a221dfbeb/README.md),
// so older releases are accepted without being checked. MegaLinter is not listed, since which scanners it runs
// depends on its flavor and configuration.
//
// Workflow scanners. Actions: zizmorcore/zizmor-action https://github.com/zizmorcore/zizmor-action/blob/3fad594c7b9a736b2a222eb753c7167a64c6b04b/README.md#L98;
// raven-actions/actionlint https://github.com/raven-actions/actionlint/blob/b2c081142d48083ced1b35912160cab58b91b816/README.md#L36;
// reviewdog/action-actionlint https://github.com/reviewdog/action-actionlint/blob/20d7a256290ad9a886a9dee5bc8e5f2b0d094666/README.md#L40;
// devops-actions/actionlint https://github.com/devops-actions/actionlint/blob/5abb0edcebb980cbaeaa7f753d52e903f6ed1866/README.md#L42;
// the image `docker://rhysd/actionlint` https://github.com/rhysd/actionlint/blob/011a6d15e749bb3f2d771eed9c7aa0e7e3e10ee7/docs/usage.md#L251;
// synacktiv/action-octoscan https://github.com/synacktiv/action-octoscan/blob/8240435152eb820d7e730de80414b90bb9f20a5b/README.md#L66;
// boostsecurityio/poutine-action https://github.com/boostsecurityio/poutine-action/blob/badd750a259150be3b8b00823ad60849d539b96d/action.yml#L22;
// and this repository's own Action, `reset-ufc/crosgha`, https://github.com/reset-ufc/crosgha/blob/162d1023c7b0d60ce7258f78c38481e4dc7e2b2a/action.yml#L1.
// CLIs: `zizmor` https://github.com/zizmorcore/zizmor/blob/cb7d0e4035c43ead75fef24cd84e40cf7c92422f/docs/quickstart.md#L30;
// `actionlint`, which with no argument checks `.github/workflows` https://github.com/rhysd/actionlint/blob/011a6d15e749bb3f2d771eed9c7aa0e7e3e10ee7/docs/usage.md#L8;
// `crosgha` https://github.com/reset-ufc/crosgha/blob/162d1023c7b0d60ce7258f78c38481e4dc7e2b2a/README.md#L33;
// `ghalint run` and `ghalint run-action` https://github.com/suzuki-shunsuke/ghalint/blob/62adc8cd659b6976c31f813051f562109aaf220c/README.md#L9;
// `poutine analyze_local` https://github.com/boostsecurityio/poutine/blob/5816b278bdf32f83d6d0983c7758808d02c48ad0/README.md#L93;
// `octoscan scan` https://github.com/synacktiv/octoscan/blob/e14a93f2a9a9527c39cc903d4eff1bb8e0459eaa/README.md#L48.
// Super-Linter counts through its actionlint and zizmor variables, which default to `true` (the same table, #L429-#L430).
//
// Wrappers: `uvx zizmor` https://github.com/zizmorcore/zizmor/blob/cb7d0e4035c43ead75fef24cd84e40cf7c92422f/docs/installation.md#L45;
// `uvx` and `uv tool run` https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/docs/guides/tools.md#L15;
// `uv run` https://github.com/astral-sh/uv/blob/cf84444f465fa1ecef4506859e348a96eb4df7f7/docs/concepts/projects/run.md#L5;
// `pipx run` https://github.com/pypa/pipx/blob/0804e40807c333b5fac3a3432747054ae26eed91/docs/README.md#L91.
// Not recognized: `docker run` of a scanner image, which has no helper that reads its arguments.
const SCANNERS: &[Scanner] = &[
    Scanner {
        what: "CodeQL workflow",
        actions: &[Action::plain("github/codeql-action/analyze")],
        clis: &[],
        github_secrets: false,
        needs_workflows: false,
    },
    Scanner {
        what: "dependency review workflow",
        actions: &[Action::plain("actions/dependency-review-action")],
        clis: &[],
        github_secrets: false,
        needs_workflows: false,
    },
    Scanner {
        what: "OpenSSF Scorecard workflow",
        actions: &[Action::plain("ossf/scorecard-action")],
        clis: &[],
        github_secrets: false,
        needs_workflows: false,
    },
    Scanner {
        what: "secret scanner workflow",
        actions: &[
            Action::plain("gitleaks/gitleaks-action"),
            Action::plain("zricethezav/gitleaks-action"),
            Action::plain("gacts/gitleaks"),
            Action::plain("trufflesecurity/trufflehog"),
            Action::plain("gitguardian/ggshield-action"),
            Action::switched("super-linter/super-linter", &["VALIDATE_GITLEAKS"]),
            Action::switched("super-linter/super-linter/slim", &["VALIDATE_GITLEAKS"]),
            Action::switched("github/super-linter", &["VALIDATE_GITLEAKS"]),
            Action::switched("github/super-linter/slim", &["VALIDATE_GITLEAKS"]),
        ],
        clis: &[
            ("gitleaks", &["git", "dir", "detect", "protect"]),
            ("trufflehog", &["git", "github", "filesystem"]),
        ],
        github_secrets: true,
        needs_workflows: true,
    },
    Scanner {
        what: "GitHub Actions scanner workflow",
        actions: &[
            Action::plain("zizmorcore/zizmor-action"),
            Action::plain("raven-actions/actionlint"),
            Action::plain("reviewdog/action-actionlint"),
            Action::plain("devops-actions/actionlint"),
            Action::plain("docker://rhysd/actionlint"),
            Action::plain("reset-ufc/crosgha"),
            Action::plain("synacktiv/action-octoscan"),
            Action::plain("boostsecurityio/poutine-action"),
            Action::switched(
                "super-linter/super-linter",
                &["VALIDATE_GITHUB_ACTIONS", "VALIDATE_GITHUB_ACTIONS_ZIZMOR"],
            ),
            Action::switched(
                "super-linter/super-linter/slim",
                &["VALIDATE_GITHUB_ACTIONS", "VALIDATE_GITHUB_ACTIONS_ZIZMOR"],
            ),
            Action::switched(
                "github/super-linter",
                &["VALIDATE_GITHUB_ACTIONS", "VALIDATE_GITHUB_ACTIONS_ZIZMOR"],
            ),
            Action::switched(
                "github/super-linter/slim",
                &["VALIDATE_GITHUB_ACTIONS", "VALIDATE_GITHUB_ACTIONS_ZIZMOR"],
            ),
        ],
        clis: &[
            ("zizmor", &[]),
            ("actionlint", &[]),
            ("crosgha", &[]),
            ("ghalint", &["run", "run-action"]),
            ("poutine", &["analyze_local"]),
            ("octoscan", &["scan"]),
        ],
        github_secrets: false,
        needs_workflows: true,
    },
];

// `uv run`'s options that choose what to install and where, and take a value: https://docs.astral.sh/uv/reference/cli/#uv-run
const UV_RUN: shell::Spec = shell::Spec {
    short: &['p', 'w', 'i'],
    long: &[
        "config-file",
        "default-index",
        "directory",
        "env-file",
        "extra",
        "group",
        "index",
        "index-url",
        "no-extra",
        "no-group",
        "only-group",
        "package",
        "project",
        "python",
        "with",
        "with-editable",
        "with-requirements",
    ],
};

/// The indexes of the CodeQL and dependency review entries of `SCANNERS`.
const CODEQL: usize = 0;
const REVIEW: usize = 1;

// dependency-review-action's inputs that set its license policy; `config-file` holds the same lists, which this rule
// does not read, so it counts too (https://github.com/actions/dependency-review-action/blob/d97f3e68362906bfaac5f3aae155655d0ee17f4b/README.md#L119).
const LICENSE_INPUTS: &[&str] = &["allow-licenses", "deny-licenses", "config-file"];

/// Whether `text`, a lowercase workflow, names a scanner or CodeQL's `init` action, so that the file is parsed.
fn mentions(text: &str) -> bool {
    SCANNERS
        .iter()
        .flat_map(|scanner| {
            scanner
                .actions
                .iter()
                .map(|action| action.name)
                .chain(scanner.clis.iter().map(|(program, _)| *program))
        })
        .chain(["github/codeql-action/init"])
        .any(|needle| text.contains(needle))
}

/// Whether `step` uses `action`: an `owner/repo[/path]` name, or a `docker://` image name without tag or digest.
fn uses_matches(step: &Step, action: &str) -> bool {
    match (
        action.strip_prefix("docker://"),
        step.uses().and_then(|uses| uses.strip_prefix("docker://")),
    ) {
        (Some(expected), Some(image)) => image_name(image).eq_ignore_ascii_case(expected),
        (Some(_), None) => false,
        (None, _) => step.uses_action(action),
    }
}

fn image_name(image: &str) -> &str {
    let name = image.split_once('@').map_or(image, |(name, _)| name);
    name.rsplit_once(':')
        .filter(|(_, tag)| !tag.contains('/'))
        .map_or(name, |(image, _)| image)
}

/// Whether a `run` step of `step` starts `program` with one of `subcommands`.
fn cli_runs(step: &Step, program: &str, subcommands: &[&str]) -> bool {
    let Some(script) = step.run() else {
        return false;
    };
    shell::commands(script).iter().any(|command| {
        shell::program(&command.words).is_some_and(|invoked| {
            let (tool, args) = runner_tool(&invoked);
            let named = if invoked.path.contains("${{") {
                invoked.path.to_ascii_lowercase().contains(program)
            } else {
                tool == program
            };
            named && scans(args, subcommands)
        })
    })
}

/// The tool that `uvx`, `pipx run`, `uv tool run`, or `uv run` starts, without its version, with the words after it.
fn runner_tool<'a, 'w>(invoked: &shell::Program<'a, 'w>) -> (&'a str, &'w [&'a str]) {
    let (args, spec) = match (invoked.name, invoked.args) {
        ("pipx", ["run", args @ ..]) => (args, &supply_chain::PIPX_RUN),
        ("uvx", args) | ("uv", ["tool", "run", args @ ..]) => (args, &supply_chain::UV_TOOL),
        ("uv", ["run", args @ ..]) => (args, &UV_RUN),
        _ => return (invoked.name, invoked.args),
    };
    match shell::leading_options(args, spec).1 {
        [tool, rest @ ..] => (tool.split(['@', '=']).next().unwrap_or(tool), rest),
        [] => (invoked.name, invoked.args),
    }
}

/// Whether the operands of a scanner call scan. Without a subcommand list, a call that asks for its version or help
/// does not count.
fn scans(args: &[&str], subcommands: &[&str]) -> bool {
    if subcommands.is_empty() {
        return !args
            .iter()
            .any(|arg| matches!(*arg, "--version" | "-version" | "-V" | "--help" | "-h"));
    }
    args.iter().any(|arg| subcommands.contains(arg))
}

/// Whether `step` sets the `with` input `key` to a value; an expression counts, since the file does not resolve it.
fn has_value(step: &Step, key: &str) -> bool {
    step.input(key).is_some_and(|value| match value.as_str() {
        Some(text) => !text.trim().is_empty(),
        None => !value.is_null(),
    })
}

/// Whether a CodeQL `init` step covers workflows. It does when its `languages` names `actions`, and also when the file
/// does not show the languages: without the input CodeQL detects them, and it can detect Actions
/// (https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/code-security/reference/code-scanning/workflow-configuration-options.md#L207).
/// The `actions` identifier: https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/data/reusables/code-scanning/codeql-language-identifiers-table.md#L6.
fn codeql_covers(job: &Job, step: &Step) -> bool {
    let Some(input) = step.input_str("languages") else {
        return true;
    };
    codeql_languages(job, input).is_none_or(|names| {
        names
            .iter()
            .any(|name| name.eq_ignore_ascii_case("actions"))
    })
}

/// The languages that a `languages` input names, or `None` when the file does not resolve them. A `${{ matrix.<key> }}`
/// names the values of the job's matrix.
fn codeql_languages(job: &Job, input: &str) -> Option<Vec<String>> {
    let text = input.trim();
    if let Some(key) = text
        .strip_prefix("${{")
        .and_then(|rest| rest.strip_suffix("}}"))
        .and_then(|expression| expression.trim().strip_prefix("matrix."))
    {
        return matrix_values(job, key.trim());
    }
    if text.contains("${{") {
        return None;
    }
    Some(
        text.split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// The values of `matrix.<key>` in the job's `strategy.matrix` and its `include` entries. `None` when the file lists
/// none, or one of them is an expression.
fn matrix_values(job: &Job, key: &str) -> Option<Vec<String>> {
    let matrix = job.value.get("strategy")?.get("matrix")?;
    let mut values: Vec<&str> = Vec::new();
    if let Some(listed) = matrix.get(key) {
        values.extend(
            listed
                .as_sequence()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<&str>>>()?,
        );
    }
    for entry in matrix
        .get("include")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
    {
        if let Some(value) = entry.get(key) {
            values.push(value.as_str()?);
        }
    }
    (!values.is_empty() && values.iter().all(|value| !value.contains("${{")))
        .then(|| values.into_iter().map(str::to_owned).collect())
}

pub fn tooling(tree: &dyn Tree, secret_scanning: bool) -> Result<Vec<Located>, String> {
    let names = tree.files(".github/workflows")?;
    let yaml: Vec<&String> = names
        .iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
        .collect();
    let mut found = vec![false; SCANNERS.len()];
    // One entry per CodeQL `init` step: whether it covers workflows, or the file does not show that.
    let mut codeql = Vec::new();
    let mut licensed = false;
    for name in &yaml {
        // A workflow that cannot be read is already an error of the scan, which exits 2.
        let source = tree
            .read(&format!(".github/workflows/{name}"))
            .ok()
            .flatten()
            .unwrap_or_default();
        // Parsing is the slow part, so only a file that names a scanner is parsed.
        if !mentions(&source.to_ascii_lowercase()) {
            continue;
        }
        let Ok(workflow) = Workflow::parse_yaml(source) else {
            continue;
        };
        for job in common::jobs(&workflow) {
            for step in common::steps(&job) {
                for (scanner, hit) in SCANNERS.iter().zip(&mut found) {
                    *hit |= scanner.runs(&workflow, &job, &step);
                }
                if step.uses_action("github/codeql-action/init") {
                    codeql.push(codeql_covers(&job, &step));
                }
                licensed |= step.uses_action("actions/dependency-review-action")
                    && LICENSE_INPUTS.iter().any(|key| has_value(&step, key));
            }
        }
    }
    let mut missing = Vec::new();
    let mut updated = false;
    for config in UPDATE_CONFIGS {
        if tree.is_file(config)? {
            updated = true;
            break;
        }
    }
    if !updated {
        missing.push(
            "repository has no automated dependency updates (Dependabot or Renovate)".to_owned(),
        );
    }
    for (scanner, hit) in SCANNERS.iter().zip(&found) {
        let accepted = *hit
            || (scanner.github_secrets && secret_scanning)
            || (scanner.needs_workflows && yaml.is_empty());
        if !accepted {
            missing.push(format!("repository has no {}", scanner.what));
        }
    }
    // A missing dependency review or CodeQL step is reported above, so these only name a step that is there.
    if found[REVIEW] && !licensed {
        missing.push(
            "repository's dependency review has no license check (allow-licenses, deny-licenses, or config-file)"
                .to_owned(),
        );
    }
    if found[CODEQL] && !codeql.is_empty() && !codeql.iter().any(|&covers| covers) {
        missing
            .push("repository's CodeQL does not analyze workflows (`actions` language)".to_owned());
    }
    Ok(missing
        .into_iter()
        .map(|message| finding(tree, message))
        .collect())
}

/// The gaps of `tree` in its policy files: no SECURITY.md, and no code owners for its workflows. `github` and
/// `repository` (`owner/name`) let the owner's `.github` repository supply a SECURITY.md.
pub fn policy(
    tree: &dyn Tree,
    github: Option<&GitHub>,
    repository: Option<&str>,
) -> Result<Vec<Located>, String> {
    let mut missing = Vec::new();
    missing.extend(security_policy(tree, github, repository)?);
    missing.extend(code_owners(tree)?);
    Ok(missing.into_iter().map(|what| gap(tree, &what)).collect())
}

/// One finding for the repository as a whole, `what` being the missing part.
fn gap(tree: &dyn Tree, what: &str) -> Located {
    finding(tree, format!("repository has no {what}"))
}

/// One finding for the repository as a whole, with its `message`.
fn finding(tree: &dyn Tree, message: String) -> Located {
    Located {
        path: tree.path(".github"),
        place: Place::Repository { anchor: None },
        finding: Finding {
            rule: &TOOLING,
            severity: TOOLING.severity,
            message,
            location: "repository".to_owned(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
            route: Route::default(),
            fix: None,
            concepts: &[],
        },
    }
}

/// The folders GitHub reads a repository's community health files from, in its order of precedence. A
/// CODEOWNERS file in an earlier folder hides the later ones:
/// https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md#L34-L36
/// SECURITY.md is read from the same folders: the table of defaults lists it, and the `.github` folder
/// is its first place, https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file.md#L27-L31
const HEALTH_DIRS: [&str; 3] = [".github", "", "docs"];

/// The places of `HEALTH_DIRS`, for the messages.
const LOOKED: &str = "looked in .github, the root, and docs";

/// Reads a repository's SECURITY.md from `HEALTH_DIRS`. Its owner's `.github` repository supplies one when
/// the repository has none, https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file.md#L21
///
/// Returns the gap, or `None` when the repository has a policy, or when the API could not tell whether the
/// owner has one, which says nothing rather than guess. Offline, or without a repository name, the owner's
/// default is not read, and the message says so.
fn security_policy(
    tree: &dyn Tree,
    github: Option<&GitHub>,
    repository: Option<&str>,
) -> Result<Option<String>, String> {
    if health_file(tree, "SECURITY.md")?.is_some() {
        return Ok(None);
    }
    let owner = repository
        .and_then(|slug| slug.split_once('/'))
        .map(|(owner, _)| owner);
    let (Some(github), Some(owner)) = (github, owner) else {
        return Ok(Some(format!(
            "SECURITY.md ({LOOKED}; the owner's .github repository was not read)"
        )));
    };
    match default_policy(github, owner) {
        Ok(true) => Ok(None),
        Ok(false) => Ok(Some(format!(
            "SECURITY.md ({LOOKED}, and the owner's .github repository)"
        ))),
        Err(_) => Ok(None),
    }
}

/// Whether the owner's `.github` repository has a SECURITY.md in `HEALTH_DIRS`. GitHub uses its defaults only
/// when the repository is public (internal for an Enterprise Managed Users organization), so a private one
/// counts for nothing: https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file.md#L21
/// The visibility is the one `GET /repos/{owner}/{repo}` answers: https://docs.github.com/en/rest/repos/repos#get-a-repository
fn default_policy(github: &GitHub, owner: &str) -> Result<bool, ApiError> {
    let Some(repo) = github.get(&format!("/repos/{owner}/.github"))? else {
        return Ok(false);
    };
    if repo["visibility"].as_str() == Some("private") {
        return Ok(false);
    }
    for directory in HEALTH_DIRS {
        // https://docs.github.com/en/rest/repos/contents#get-repository-content
        let Some(listing) = github.get(&format!("/repos/{owner}/.github/contents/{directory}"))?
        else {
            continue;
        };
        let found = listing.as_array().into_iter().flatten().any(|item| {
            item["name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("SECURITY.md"))
        });
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The path of the first file named `name` in `HEALTH_DIRS`, matched without regard to case: the docs
/// spell the names in capitals, and Scorecard matches `security.md` in any case
/// (https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/checks/raw/security_policy.go#L139-L143).
fn health_file(tree: &dyn Tree, name: &str) -> Result<Option<String>, String> {
    for directory in HEALTH_DIRS {
        let found = tree
            .files(directory)?
            .into_iter()
            .find(|file| file.eq_ignore_ascii_case(name));
        if let Some(file) = found {
            return Ok(Some(crate::tree::join(directory, &file)));
        }
    }
    Ok(None)
}

/// GitHub does not load a CODEOWNERS file over 3 MB, so such a file gives no owners. The docs leave MB
/// undefined, so the limit is 3 MiB: a file between the two sizes stays unreported.
/// https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md#L50-L52
const CODEOWNERS_LIMIT: usize = 3 * 1024 * 1024;

/// The gap of a repository whose workflows no CODEOWNERS line gives an owner, as GitHub recommends for
/// `.github/workflows`: https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/actions/reference/security/secure-use.md#L163-L165
/// Only the workflows of the scan count, and a repository without any gets no finding. A file with a line
/// this matcher does not model gets none either.
fn code_owners(tree: &dyn Tree) -> Result<Option<String>, String> {
    let workflows: Vec<String> = tree
        .files(".github/workflows")?
        .into_iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
        .collect();
    if workflows.is_empty() {
        return Ok(None);
    }
    let gap = format!("code owners for .github/workflows ({LOOKED})");
    let Some(path) = health_file(tree, "CODEOWNERS")? else {
        return Ok(Some(gap));
    };
    let Some(text) = tree.read(&path)? else {
        return Ok(Some(gap));
    };
    if text.len() > CODEOWNERS_LIMIT {
        return Ok(Some(gap));
    }
    let Some(lines) = parse_code_owners(&text) else {
        return Ok(None);
    };
    let owned = workflows.iter().any(|name| {
        let file = [".github", "workflows", name.as_str()];
        owns(&lines, &file, Scope::Named) || owns(&lines, &file, Scope::Ancestors)
    });
    Ok((!owned).then_some(gap))
}

/// One CODEOWNERS line: its pattern, and whether it names an owner.
struct Line {
    pattern: String,
    owned: bool,
}

/// Which paths a pattern covers, besides the file it names. The docs say a pattern with a trailing slash
/// covers the files below its directory (`/build/logs/`), and say nothing about a pattern that names a
/// directory without one, while gitignore covers the files below any directory it matches
/// (https://github.com/git/git/blob/dec13ab65fd1479d0d70a320aeac692fd289dcf2/Documentation/gitignore.adoc#L176-L178).
/// A gap is reported only when neither reading gives an owner.
#[derive(Clone, Copy)]
enum Scope {
    /// The file, and the directories that a pattern with a trailing slash names.
    Named,
    /// Also every directory above the file.
    Ancestors,
}

/// The lines of a CODEOWNERS file: `None` when a line has syntax this matcher does not model. Those are a
/// leading `!`, `[ ]`, or a backslash (the docs say GitHub does not read them as gitignore does), an empty
/// pattern, and a word that is neither an owner nor a comment, which GitHub skips.
/// https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md#L58-L64
/// https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md#L79
fn parse_code_owners(text: &str) -> Option<Vec<Line>> {
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let Some(pattern) = words.next() else {
            continue;
        };
        if pattern.starts_with('#') {
            continue;
        }
        if pattern.trim_end_matches('/').is_empty()
            || pattern.starts_with('!')
            || pattern.contains(['\\', '[', ']'])
        {
            return None;
        }
        let mut owned = false;
        for word in words {
            if word.starts_with('#') {
                break;
            }
            if !word.contains('@') {
                return None;
            }
            owned = true;
        }
        lines.push(Line {
            pattern: pattern.to_owned(),
            owned,
        });
    }
    Some(lines)
}

/// Whether the last line that covers `path` names an owner. A line without owners covers its files without
/// giving them one, which is how the docs remove the owners of `/apps/github`
/// (https://github.com/github/docs/blob/c31498743de93403add24bf4f5ffcfe7812433c4/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md#L95-L98).
fn owns(lines: &[Line], path: &[&str], scope: Scope) -> bool {
    lines
        .iter()
        .rev()
        .find(|line| line.covers(path, scope))
        .is_some_and(|line| line.owned)
}

impl Line {
    /// Whether the pattern covers `path`, a file given by its segments from the root. The pattern is
    /// relative to the root when it has a slash (not counting a trailing one), and matches the last segment
    /// of each path otherwise (https://github.com/git/git/blob/dec13ab65fd1479d0d70a320aeac692fd289dcf2/Documentation/gitignore.adoc#L91-L111).
    fn covers(&self, path: &[&str], scope: Scope) -> bool {
        let (body, directories_only) = match self.pattern.strip_suffix('/') {
            Some(body) => (body, true),
            None => (self.pattern.as_str(), false),
        };
        let anchored = body.contains('/');
        let segments: Vec<&str> = body.trim_start_matches('/').split('/').collect();
        let file = path.len();
        let lengths = match (directories_only, scope) {
            (true, _) => 1..file,
            (false, Scope::Ancestors) => 1..file + 1,
            (false, Scope::Named) => file..file + 1,
        };
        lengths.into_iter().any(|length| {
            let prefix = &path[..length];
            if anchored {
                match_segments(&segments, prefix)
            } else {
                match_segment(segments[0], prefix[length - 1])
            }
        })
    }
}

/// Matches the segments of a pattern against the segments of a path. `**` matches any number of whole
/// segments, the other pattern segments exactly one (https://github.com/git/git/blob/dec13ab65fd1479d0d70a320aeac692fd289dcf2/Documentation/gitignore.adoc#L124-L138).
fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| match_segments(rest, &path[skip..])),
        Some((first, rest)) => path
            .split_first()
            .is_some_and(|(name, tail)| match_segment(first, name) && match_segments(rest, tail)),
    }
}

/// Matches one name against a glob of `*` (any run of characters) and `?` (one character). The rest of
/// gitignore's syntax is out of scope: a pattern that needs it is rejected by `parse_code_owners`. It goes
/// back only to the last `*`, so a hostile pattern with many of them stays cheap.
fn match_segment(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut at, mut read) = (0, 0);
    let mut star = None;
    while read < name.len() {
        match pattern.get(at) {
            Some('*') => {
                star = Some((at + 1, read));
                at += 1;
            }
            Some(&expected) if expected == '?' || expected == name[read] => {
                at += 1;
                read += 1;
            }
            _ => {
                let Some((after, taken)) = star else {
                    return false;
                };
                star = Some((after, taken + 1));
                (at, read) = (after, taken + 1);
            }
        }
    }
    pattern[at..].iter().all(|&rest| rest == '*')
}

/// The pins each onboarded workflow lists in the lockfile, keyed by its repo-relative path. A workflow
/// missing from `workflows` is not onboarded, so no pin is required for it.
fn listed_pins(lock: &Workflow) -> Result<HashMap<String, HashSet<String>>, String> {
    let malformed = || "`workflows` must map each workflow path to a list of pins".to_owned();
    let Some(top) = lock.value.as_mapping() else {
        return Err("the top level must be a mapping".to_owned());
    };
    if top.get("version").is_none() {
        return Err("`version` is missing".to_owned());
    }
    let Some(workflows) = top.get("workflows").filter(|value| !value.is_null()) else {
        return Ok(HashMap::new());
    };
    let mut listed = HashMap::new();
    for (path, pins) in workflows.as_mapping().ok_or_else(malformed)? {
        let path = path.as_str().ok_or_else(malformed)?;
        let mut set = HashSet::new();
        for pin in pins.as_sequence().ok_or_else(malformed)? {
            set.insert(canonical_pin(pin.as_str().ok_or_else(malformed)?));
        }
        listed.insert(path.to_owned(), set);
    }
    Ok(listed)
}

/// A pin in the lockfile's own form: owner and repo lowercase, the ref as written.
fn canonical_pin(pin: &str) -> String {
    match pin.split_once('@') {
        Some((name, git_ref)) => format!("{}@{git_ref}", name.to_ascii_lowercase()),
        None => pin.to_owned(),
    }
}

/// Reports each action step of an onboarded workflow whose `owner/repo@ref` the lockfile does not list for
/// that workflow. A `./` action, a `$/` action, a container image, a reusable workflow call, and an expression
/// are not reported, because the lockfile does not list them. The `./` case follows GitHub's guide:
/// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/how-tos/secure-your-work/lock-workflow-dependencies.md
/// A lockfile that cannot be read is one finding, and the other rules still run.
pub fn unlocked(
    tree: &dyn Tree,
    honor_ignores: bool,
    _options: Options,
) -> Result<Vec<Located>, String> {
    let Some(source) = tree.read(LOCKFILE)? else {
        return Ok(Vec::new());
    };
    let listed = match Workflow::parse_yaml(source.clone()).and_then(|lock| listed_pins(&lock)) {
        Ok(listed) => listed,
        Err(error) => {
            let finding = Finding {
                rule: &UNLOCKED,
                severity: UNLOCKED.severity,
                message: format!(
                    "`{LOCKFILE}` cannot be read, so its entries are not checked: {error}"
                ),
                location: "lockfile".to_owned(),
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 1,
                route: Route::default(),
                fix: None,
                concepts: &[],
            };
            return Ok(vec![Located {
                path: tree.path(LOCKFILE),
                place: Place::File(source),
                finding,
            }]);
        }
    };
    let mut found = Vec::new();
    let names = tree.files(".github/workflows")?;
    for name in names
        .iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
    {
        let rel = format!(".github/workflows/{name}");
        let Some(pins) = listed.get(&rel) else {
            continue;
        };
        let Some(source) = tree.read(&rel)? else {
            continue;
        };
        // A workflow that cannot be parsed is already an error of the scan, which exits 2.
        let Ok(workflow) = Workflow::parse_yaml(source) else {
            continue;
        };
        for job in common::jobs(&workflow) {
            for step in common::steps(&job) {
                let Some(reference) = step.uses().and_then(common::parse_uses) else {
                    continue;
                };
                let key = format!(
                    "{}/{}@{}",
                    reference.owner, reference.repo, reference.git_ref
                );
                if pins.contains(&canonical_pin(&key)) {
                    continue;
                }
                let finding = common::finding(
                    &workflow,
                    &UNLOCKED,
                    step.key("uses"),
                    step.location.clone(),
                    format!("`{key}` is not in the list of this workflow in `{LOCKFILE}`"),
                )?;
                if !honor_ignores || !super::ignored(&workflow, &finding) {
                    found.push(Located {
                        path: tree.path(&rel),
                        place: Place::File(workflow.document.source().to_owned()),
                        finding,
                    });
                }
            }
        }
    }
    Ok(found)
}

/// Reports the first workflow of each `workflow_run` chain that GitHub never runs: the one at level four. A
/// workflow listed by several others runs when any of them completes, so it is reported only when every chain
/// to it is too long, and a workflow that a shorter chain reaches is not reported. `name`s match exactly, and
/// every workflow with the name is a parent. A cycle cannot make a workflow deeper, since each one is reached
/// once, by its shortest chain. A workflow the scan did not read is parsed here, so both inputs give one answer.
pub fn workflow_run_chains(
    tree: &dyn Tree,
    runs: &RunNodes,
    honor_ignores: bool,
) -> Result<Vec<Located>, String> {
    let mut rels = Vec::new();
    let mut nodes = Vec::new();
    let names = tree.files(".github/workflows")?;
    for name in names
        .iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
    {
        let rel = format!(".github/workflows/{name}");
        let known = tree.identity(&rel).and_then(|key| runs.get(&key)).cloned();
        let node = match known {
            Some(node) => node,
            None => {
                // A file that cannot be read or parsed may be a parent of others, so the rule stops.
                let Some(source) = tree.read(&rel)? else {
                    return Ok(Vec::new());
                };
                let Ok(workflow) = Workflow::parse_yaml(source) else {
                    return Ok(Vec::new());
                };
                run_node(&workflow)
            }
        };
        rels.push(rel);
        nodes.push(node);
    }
    if nodes.iter().any(|node| {
        node.name
            .as_deref()
            .is_some_and(|name| name.contains("${{"))
    }) {
        return Ok(Vec::new());
    }
    let labels: Vec<String> = nodes
        .iter()
        .zip(&rels)
        .map(|(node, rel)| node.name.clone().unwrap_or_else(|| rel.clone()))
        .collect();
    let mut by_label: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, label) in labels.iter().enumerate() {
        by_label.entry(label.as_str()).or_default().push(index);
    }
    // `children[parent]` lists the workflows that name `parent` in `workflow_run.workflows`.
    let mut children = vec![Vec::new(); nodes.len()];
    for (index, node) in nodes.iter().enumerate() {
        for parent in &node.parents {
            for &other in by_label.get(parent.as_str()).into_iter().flatten() {
                children[other].push(index);
            }
        }
    }
    // Breadth-first from the roots gives each workflow its shortest chain, and each is visited once.
    let mut level: Vec<Option<usize>> = vec![None; nodes.len()];
    let mut via: Vec<Option<usize>> = vec![None; nodes.len()];
    let mut queue = VecDeque::new();
    for (index, node) in nodes.iter().enumerate() {
        if node.root {
            level[index] = Some(0);
            queue.push_back(index);
        }
    }
    while let Some(parent) = queue.pop_front() {
        let Some(depth) = level[parent] else {
            continue;
        };
        for &child in &children[parent] {
            if level[child].is_none() {
                level[child] = Some(depth + 1);
                via[child] = Some(parent);
                queue.push_back(child);
            }
        }
    }
    let mut found = Vec::new();
    for index in (0..nodes.len()).filter(|&index| level[index] == Some(LAST_LEVEL + 1)) {
        let mut chain = vec![index];
        let mut at = index;
        while let Some(parent) = via[at] {
            chain.push(parent);
            at = parent;
        }
        let chain: Vec<&str> = chain
            .iter()
            .rev()
            .map(|&position| labels[position].as_str())
            .collect();
        let rel = &rels[index];
        let path = tree.path(rel);
        let Some(source) = tree.read(rel)? else {
            continue;
        };
        let workflow =
            Workflow::parse_yaml(source).map_err(|error| format!("{}: {error}", path.display()))?;
        let route = Route::default().with_key("on").with_key("workflow_run");
        let finding = common::finding(
            &workflow,
            &WORKFLOW_RUN_CHAIN,
            route,
            format!("workflow `{}`", labels[index]),
            format!(
                "never runs: workflow_run chain {} is deeper than the {LAST_LEVEL} levels GitHub runs",
                chain.join(" -> ")
            ),
        )?;
        if !honor_ignores || !super::ignored(&workflow, &finding) {
            found.push(Located {
                path,
                place: Place::File(workflow.document.source().to_owned()),
                finding,
            });
        }
    }
    Ok(found)
}
