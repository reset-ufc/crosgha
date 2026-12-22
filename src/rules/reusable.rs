//! Job-level calls to reusable workflows, checked by `schema-validity`: each call against the file it
//! names (`workflow_call`, inputs, secrets, permissions, and `cache-mode`), and the call graph of the
//! scan (levels, loops, and unique workflows). Only the whole scan has the called files, so
//! `rules::reusable_calls` and `rules::reusable_chains` run after it.

use std::collections::{BTreeSet, HashSet, VecDeque};

use yaml_serde::Value;
use yamlpath::Route;

use super::common::{self, Job};
use crate::workflow::Workflow;

/// The route, location, and message of each problem.
type Problem = (Route<'static>, String, String);

/// A call's `uses` text and the message for the call that the scan's graph flags.
pub type Flag = (String, String);

/// A job-level call of a scanned workflow: its `uses` text, and the scanned workflow it names. The
/// callee is `None` for a remote call and for a local one that the scan does not have.
pub struct Edge {
    pub uses: String,
    pub callee: Option<usize>,
}

/// "A maximum of ten levels of workflows": the top-level caller and up to nine levels of reusable
/// workflows (https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#nesting-reusable-workflows).
const LEVELS: u32 = 10;

/// "You can call a maximum of 50 unique reusable workflows from a single workflow file", and the
/// limit includes nested calls (https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#limitations-of-reusable-workflows).
const UNIQUE: usize = 50;

/// The scopes `read-all` and `write-all` cover in this check: the scopes of the available
/// permissions list, minus `id-token`, `copilot-requests`, `vulnerability-alerts`, and the scopes
/// that only some plans offer (https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/data/reusables/actions/github-token-available-permissions.md).
const SHORTHAND_SCOPES: &[&str] = &[
    "actions",
    "checks",
    "contents",
    "deployments",
    "discussions",
    "issues",
    "packages",
    "pages",
    "pull-requests",
    "security-events",
    "statuses",
];

/// The problems of each job-level call in `caller`. `callee` gives the parsed workflow at a path of
/// the same repository, such as `.github/workflows/x.yml`, or `None` when the scan does not have it
/// or it does not parse. Then only the subdirectory check and the flags of `chains` apply.
pub fn problems<'a>(
    caller: &Workflow,
    callee: impl Fn(&str) -> Option<&'a Workflow>,
    flags: &[Flag],
) -> Vec<Problem> {
    let mut found = Vec::new();
    for job in common::jobs(caller) {
        if let Some(uses) = job.get("uses").and_then(Value::as_str) {
            for (_, message) in flags.iter().filter(|(flagged, _)| flagged.as_str() == uses) {
                found.push(problem(&job, job.route.with_key("uses"), message.clone()));
            }
        }
        let Some(path) = local_path(&job) else {
            continue;
        };
        // GitHub: "Subdirectories of the `workflows` directory are not supported"
        // (https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows).
        if let Some(name) = path.strip_prefix(".github/workflows/")
            && name.contains('/')
        {
            found.push(problem(
                &job,
                job.route.with_key("uses"),
                format!("`{path}` is in a subdirectory of `.github/workflows`, which GitHub does not support"),
            ));
            continue;
        }
        let Some(callee) = callee(path) else {
            continue;
        };
        let call = common::triggers(callee)
            .into_iter()
            .find(|trigger| trigger.name == "workflow_call");
        // GitHub: "the values for `on` must include `workflow_call`"
        // (https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows).
        let Some(call) = call else {
            found.push(problem(
                &job,
                job.route.with_key("uses"),
                format!("`{path}` does not declare `workflow_call` in `on`"),
            ));
            continue;
        };
        if let Some(inputs) = declared(call.config, "inputs")
            && let Some(with) = passed(&job, "with")
        {
            found.extend(input_problems(&job, path, &inputs, &with));
        }
        if let Some(secrets) = declared(call.config, "secrets")
            && let Some(passed) = passed(&job, "secrets")
        {
            found.extend(secret_problems(&job, path, &secrets, &passed));
        }
        found.extend(permission_problems(&job, path, caller, callee));
        found.extend(cache_problems(&job, path, caller, callee));
    }
    found
}

/// The `uses` of each job that calls a reusable workflow, except one built with `${{ }}`.
pub fn uses_of(workflow: &Workflow) -> Vec<String> {
    common::jobs(workflow)
        .iter()
        .filter_map(|job| {
            let uses = job.get("uses")?.as_str()?;
            (!uses.contains("${{")).then(|| uses.to_owned())
        })
        .collect()
}

/// The call-graph findings of the scan, per file: a call that closes a loop, a call that starts
/// level eleven, and a call that takes a top-level caller past 50 unique workflows. `edges[file]`
/// holds the calls of each workflow, empty for another file. A loop is walked once: its closing
/// call ends the walk through it, so every call is visited at most once in each pass.
pub fn chains(edges: &[Vec<Edge>]) -> Vec<Vec<Flag>> {
    let count = edges.len();
    let mut found: Vec<Vec<Flag>> = vec![Vec::new(); count];
    let mut state = vec![Visit::New; count];
    let mut closing: Vec<Vec<bool>> = edges.iter().map(|list| vec![false; list.len()]).collect();
    let mut order = Vec::with_capacity(count);
    for start in 0..count {
        if state[start] != Visit::New {
            continue;
        }
        state[start] = Visit::Open;
        let mut stack = vec![(start, 0_usize)];
        while let Some(&(node, next)) = stack.last() {
            let Some(edge) = edges[node].get(next) else {
                state[node] = Visit::Done;
                order.push(node);
                stack.pop();
                continue;
            };
            let last = stack.len() - 1;
            stack[last].1 += 1;
            let Some(callee) = edge.callee else {
                continue;
            };
            match state[callee] {
                Visit::New => {
                    state[callee] = Visit::Open;
                    stack.push((callee, 0));
                }
                Visit::Open => closing[node][next] = true,
                Visit::Done => {}
            }
        }
    }
    // Bit `level` is set when some chain reaches the workflow at that level. Every workflow may
    // start a chain, so each begins at level one. Callers come before their callees in reverse
    // post-order, once the closing calls are left out.
    let mut levels = vec![1_u32 << 1; count];
    for &node in order.iter().rev() {
        for (index, edge) in edges[node].iter().enumerate() {
            let Some(callee) = edge.callee else {
                continue;
            };
            if closing[node][index] {
                found[node].push((edge.uses.clone(), LOOP.to_owned()));
            } else if levels[node] & (1 << LEVELS) != 0 {
                found[node].push((edge.uses.clone(), LEVEL.to_owned()));
            } else {
                for level in 1..LEVELS {
                    if levels[node] & (1 << level) != 0 {
                        levels[callee] |= 1 << (level + 1);
                    }
                }
            }
        }
    }
    // A workflow with no caller in the scan starts a chain. Its walk stops once it has counted
    // more than `UNIQUE` workflows, whether local (by position) or not (by `uses` text).
    let mut has_caller = vec![false; count];
    for (node, list) in edges.iter().enumerate() {
        for callee in list.iter().filter_map(|edge| edge.callee) {
            if callee != node {
                has_caller[callee] = true;
            }
        }
    }
    for root in (0..count).filter(|&root| !has_caller[root] && !edges[root].is_empty()) {
        let mut seen = HashSet::from([root]);
        let mut texts: HashSet<&str> = HashSet::new();
        let mut unique = 0_usize;
        let mut queue = VecDeque::from([root]);
        'walk: while let Some(node) = queue.pop_front() {
            for edge in &edges[node] {
                let new = match edge.callee {
                    Some(callee) if seen.insert(callee) => {
                        queue.push_back(callee);
                        true
                    }
                    Some(_) => false,
                    None => texts.insert(edge.uses.as_str()),
                };
                if new {
                    unique += 1;
                    if unique > UNIQUE {
                        found[node].push((edge.uses.clone(), UNIQUE_CALLS.to_owned()));
                        break 'walk;
                    }
                }
            }
        }
    }
    for list in &mut found {
        list.sort();
        list.dedup();
    }
    found
}

const LOOP: &str = "this call closes a loop of reusable workflows, which GitHub does not allow";
const LEVEL: &str = "this call starts level 11 of reusable workflows; a chain allows ten levels";
const UNIQUE_CALLS: &str =
    "this call takes a top-level caller past 50 unique reusable workflows, nested calls included";

/// Where a workflow stands in the depth-first walk of the call graph.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    New,
    Open,
    Done,
}

/// The path after `./` of a job's `uses`. A path built at run time cannot be resolved, so it is
/// `None`.
fn local_path<'a>(job: &Job<'a>) -> Option<&'a str> {
    let path = job
        .get("uses")
        .and_then(Value::as_str)
        .and_then(|uses| uses.strip_prefix("./"))?;
    (!path.contains("${{")).then_some(path)
}

/// The problems with the inputs one call passes (`with`) against the inputs the called file declares.
fn input_problems(
    job: &Job<'_>,
    path: &str,
    declared: &[(&str, &Value)],
    passed: &[&str],
) -> Vec<Problem> {
    let mut found = Vec::new();
    for key in passed {
        if !declared.iter().any(|(name, _)| same_name(name, key)) {
            found.push(problem(
                job,
                job.route.with_key("with").with_key(key.to_string()),
                format!("`with.{key}` is not an input that `{path}` declares"),
            ));
        }
    }
    // A default, when present, is the value the input has when the caller omits it
    // (https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onworkflow_callinputs).
    for (name, definition) in declared {
        if required(definition)
            && definition.get("default").is_none()
            && !passed.iter().any(|key| same_name(key, name))
        {
            found.push(problem(
                job,
                job.route.with_key("uses"),
                format!("input `{name}` of `{path}` is required and not passed"),
            ));
        }
    }
    found
}

/// The problems with the secrets one call passes (`secrets`) against the ones the called file
/// declares. `secrets: inherit` is not checked: GitHub passes every secret the caller has.
fn secret_problems(
    job: &Job<'_>,
    path: &str,
    declared: &[(&str, &Value)],
    passed: &[&str],
) -> Vec<Problem> {
    let mut found = Vec::new();
    for key in passed {
        if !declared.iter().any(|(name, _)| same_name(name, key)) {
            found.push(problem(
                job,
                job.route.with_key("secrets").with_key(key.to_string()),
                format!("`secrets.{key}` is not a secret that `{path}` declares"),
            ));
        }
    }
    for (name, definition) in declared {
        if required(definition) && !passed.iter().any(|key| same_name(key, name)) {
            found.push(problem(
                job,
                job.route.with_key("uses"),
                format!("secret `{name}` of `{path}` is required and not passed"),
            ));
        }
    }
    found
}

/// The `GITHUB_TOKEN` permissions the caller grants a call and the called file asks for, compared
/// per scope. The job's explicit `permissions` count, else the workflow's; with neither, the
/// repository setting applies and nothing is compared.
/// "`GITHUB_TOKEN` permissions can only be the same or more restrictive in nested workflows"
/// (https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#access-and-permissions-for-nested-workflows).
fn permission_problems(
    job: &Job<'_>,
    path: &str,
    caller: &Workflow,
    callee: &Workflow,
) -> Vec<Problem> {
    let Some(caller_grant) = granted(job, caller) else {
        return Vec::new();
    };
    for callee_job in common::jobs(callee) {
        let Some(asked) = granted(&callee_job, callee) else {
            continue;
        };
        if let Some((scope, level, allowed)) = exceeding(&asked, &caller_grant) {
            return vec![problem(
                job,
                job.route.with_key("uses"),
                format!(
                    "`{path}` asks for `{scope}: {}`, more than this job grants (`{scope}: {}`)",
                    level.name(),
                    allowed.name()
                ),
            )];
        }
    }
    Vec::new()
}

/// The `cache-mode` the calling job or the caller workflow sets, which the called workflow's own
/// `cache-mode` must not exceed. Nothing is compared when the caller sets none.
/// "If a called workflow declares a `cache-mode` that requests access beyond this explicit limit,
/// the run does not start" (https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#controlling-cache-access-in-reusable-workflows).
fn cache_problems(job: &Job<'_>, path: &str, caller: &Workflow, callee: &Workflow) -> Vec<Problem> {
    let limit = job
        .get("cache-mode")
        .or_else(|| caller.value.get("cache-mode"))
        .and_then(Value::as_str);
    let Some(limit) = limit else {
        return Vec::new();
    };
    let Some(request) = callee.value.get("cache-mode").and_then(Value::as_str) else {
        return Vec::new();
    };
    let (Some(allowed), Some(asked)) = (cache_modes(limit), cache_modes(request)) else {
        return Vec::new();
    };
    if (asked.0 && !allowed.0) || (asked.1 && !allowed.1) {
        return vec![problem(
            job,
            job.route.with_key("uses"),
            format!(
                "`{path}` declares `cache-mode: {request}`, more than this call allows (`{limit}`)"
            ),
        )];
    }
    Vec::new()
}

/// The cache access a mode grants as (restore, save): `read` restores, `write-only` saves, `write`
/// does both, and `none` does neither.
fn cache_modes(mode: &str) -> Option<(bool, bool)> {
    match mode {
        "read" => Some((true, false)),
        "write-only" => Some((false, true)),
        "write" => Some((true, true)),
        "none" => Some((false, false)),
        _ => None,
    }
}

/// A `GITHUB_TOKEN` access level, in the order GitHub grants them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    None,
    Read,
    Write,
}

impl Level {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// A `permissions` value: a shorthand for every scope, or an explicit level per scope. A scope
/// that a map leaves out is `none`.
enum Grant {
    All(Level),
    Scopes(Vec<(String, Level)>),
}

fn parse_grant(value: &Value) -> Option<Grant> {
    match value {
        Value::String(text) => match text.as_str() {
            "read-all" => Some(Grant::All(Level::Read)),
            "write-all" => Some(Grant::All(Level::Write)),
            _ => None,
        },
        Value::Mapping(scopes) => scopes
            .iter()
            .map(|(name, level)| Some((name.as_str()?.to_owned(), Level::parse(level.as_str()?)?)))
            .collect::<Option<Vec<_>>>()
            .map(Grant::Scopes),
        _ => None,
    }
}

/// The grant the job itself writes, else the workflow's.
fn granted(job: &Job<'_>, workflow: &Workflow) -> Option<Grant> {
    job.get("permissions")
        .or_else(|| workflow.value.get("permissions"))
        .and_then(parse_grant)
}

fn level_of(grant: &Grant, scope: &str) -> Level {
    match grant {
        Grant::All(level) => *level,
        Grant::Scopes(scopes) => scopes
            .iter()
            .find(|(name, _)| name == scope)
            .map_or(Level::None, |(_, level)| *level),
    }
}

/// The first scope, in name order, that `asked` raises above `granted`, with both levels. A
/// shorthand on either side compares only the scopes of `SHORTHAND_SCOPES`.
fn exceeding(asked: &Grant, granted: &Grant) -> Option<(String, Level, Level)> {
    let shorthand = matches!(asked, Grant::All(_)) || matches!(granted, Grant::All(_));
    let mut scopes: BTreeSet<&str> = BTreeSet::new();
    for grant in [asked, granted] {
        if let Grant::Scopes(map) = grant {
            scopes.extend(map.iter().map(|(name, _)| name.as_str()));
        }
    }
    if shorthand {
        scopes.extend(SHORTHAND_SCOPES.iter().copied());
    }
    scopes.into_iter().find_map(|scope| {
        if shorthand && !SHORTHAND_SCOPES.contains(&scope) {
            return None;
        }
        let (level, allowed) = (level_of(asked, scope), level_of(granted, scope));
        (level > allowed).then(|| (scope.to_owned(), level, allowed))
    })
}

fn problem(job: &Job<'_>, route: Route<'static>, message: String) -> Problem {
    (route, job.location(), message)
}

/// The names of `key` in a `workflow_call` config with their definitions. `None` when the value
/// is not a mapping of names, so nothing can be said about it.
fn declared<'a>(config: Option<&'a Value>, key: &str) -> Option<Vec<(&'a str, &'a Value)>> {
    match config.and_then(|config| config.get(key)) {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Mapping(names)) => names
            .iter()
            .map(|(name, definition)| Some((name.as_str()?, definition)))
            .collect(),
        Some(_) => None,
    }
}

/// The keys of the job's `key` mapping (`with` or `secrets`); an absent key passes none. `None` when
/// the value is not a mapping, such as an expression or `secrets: inherit`, or when a key is an
/// expression that names a input at run time.
fn passed<'a>(job: &Job<'a>, key: &str) -> Option<Vec<&'a str>> {
    match job.get(key) {
        None => Some(Vec::new()),
        Some(Value::Mapping(entries)) => entries
            .keys()
            .map(|name| {
                let name = name.as_str()?;
                (!name.contains("${{")).then_some(name)
            })
            .collect(),
        Some(_) => None,
    }
}

/// `required: true` on an input or secret definition; the schema reads it as a boolean
/// (https://github.com/actions/languageservices/blob/8e5973b4c9a14ebd526a44799823ac168dbcd291/workflow-parser/src/workflow-v1.0.json).
fn required(definition: &Value) -> bool {
    definition.get("required") == Some(&Value::Bool(true))
}

/// Input and secret names are compared ignoring case, as the workflow parser compares mapping keys
/// (`template-reader.ts` in actions/languageservices at 8e5973b4c9a14ebd526a44799823ac168dbcd291).
fn same_name(a: &str, b: &str) -> bool {
    a.to_uppercase() == b.to_uppercase()
}
