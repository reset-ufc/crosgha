//! Rules that read repository files next to the workflows, not a single workflow.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use yaml_serde::Value;
use yamlpath::Route;

use super::{Finding, Options, Rule, common};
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
pub const TOOLING: Rule = Rule {
    id: "missing-security-tooling",
    summary: "Repositories should run dependency updates, CodeQL, dependency review, and OpenSSF Scorecard.",
    tag: "missing-security-tooling",
    severity: Severity::Note,
    persona: Persona::Auditor,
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

/// CodeQL is its `analyze` action, as in OpenSSF Scorecard's SAST check; `upload-sarif` also
/// uploads the results of other tools:
/// https://github.com/ossf/scorecard/blob/4c48271472229429091d1e65621856a377c13982/checks/raw/sast.go#L58
const SCANNERS: &[(&str, &str)] = &[
    ("CodeQL", "github/codeql-action/analyze"),
    ("dependency review", "actions/dependency-review-action"),
    ("OpenSSF Scorecard", "ossf/scorecard-action"),
];

pub fn tooling(
    tree: &dyn Tree,
    _honor_ignores: bool,
    _options: Options,
) -> Result<Vec<Located>, String> {
    let mut unused = SCANNERS.to_vec();
    let names = tree.files(".github/workflows")?;
    let yaml = names
        .iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"));
    for name in yaml {
        // A workflow that cannot be read is already an error of the scan, which exits 2.
        let source = tree
            .read(&format!(".github/workflows/{name}"))
            .ok()
            .flatten()
            .unwrap_or_default();
        // Parsing is the slow part, so only a file that names a scanner is parsed.
        let text = source.to_ascii_lowercase();
        if !unused.iter().any(|(_, action)| text.contains(action)) {
            continue;
        }
        let Ok(workflow) = Workflow::parse_yaml(source) else {
            continue;
        };
        let jobs = common::jobs(&workflow);
        let steps: Vec<_> = jobs.iter().flat_map(common::steps).collect();
        unused.retain(|(_, action)| !steps.iter().any(|step| step.uses_action(action)));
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
        missing.push("automated dependency updates (Dependabot or Renovate)".to_owned());
    }
    missing.extend(unused.iter().map(|(name, _)| format!("{name} workflow")));
    Ok(missing
        .into_iter()
        .map(|what| Located {
            path: tree.path(".github"),
            place: Place::Repository { anchor: None },
            finding: Finding {
                rule: &TOOLING,
                severity: TOOLING.severity,
                message: format!("repository has no {what}"),
                location: "repository".to_owned(),
                line: 1,
                column: 1,
                end_line: 1,
                end_column: 1,
                route: Route::default(),
                fix: None,
                concepts: &[],
            },
        })
        .collect())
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
