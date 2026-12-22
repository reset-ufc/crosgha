//! Limits and filter combinations that GitHub's workflow syntax sets, reported by `schema-validity`.

use yaml_serde::{Mapping, Value};
use yamlpath::Route;

use super::{common, expression};
use crate::workflow::Workflow;

type Problem = (Route<'static>, String, String);

/// The limits page says "500 KB" without defining KB, so the larger reading is used: no file the
/// docs accept is reported.
const MAX_FILE_BYTES: usize = 500 * 1024;
const MAX_STEP_MINUTES: f64 = 360.0;
const MAX_MATRIX_JOBS: u64 = 256;
const MAX_CACHE_KEY: usize = 512;
/// A matrix up to this many combinations is enumerated; a larger one is decided from its bounds.
const MAX_ENUMERATED: u64 = 65_536;

/// Filter keys that a `!` pattern negates earlier positive patterns of.
const POSITIVE_FILTERS: [&str; 3] = ["branches", "tags", "paths"];
const FILTER_KEYS: [&str; 6] = [
    "branches",
    "branches-ignore",
    "tags",
    "tags-ignore",
    "paths",
    "paths-ignore",
];
/// Each pair may not filter the same event.
const EXCLUSIVE_FILTERS: [(&str, &str); 3] = [
    ("branches", "branches-ignore"),
    ("tags", "tags-ignore"),
    ("paths", "paths-ignore"),
];

/// Docker options that `container.options` refuses, and that `services.<id>.options` refuses.
const CONTAINER_REFUSED: [&str; 2] = ["--network", "--entrypoint"];
const SERVICE_REFUSED: [&str; 1] = ["--network"];

/// Actions whose `key` input GitHub caches under.
const CACHE_ACTIONS: [&str; 3] = [
    "actions/cache",
    "actions/cache/save",
    "actions/cache/restore",
];

/// The route, location, and message of each problem.
///
/// The limits are read from GitHub's workflow syntax page
/// (https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax), its limits
/// page (https://docs.github.com/en/actions/reference/limits), and the dependency caching page
/// (https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching). Only
/// literal values are judged: a value that holds `${{` is skipped.
pub fn problems(workflow: &Workflow) -> Vec<Problem> {
    let mut found = dollar_references(workflow);
    found.extend(file_size(workflow));
    found.extend(filters(workflow));
    found.extend(env_siblings(workflow));
    for job in common::jobs(workflow) {
        found.extend(matrix_problem(&job));
        found.extend(option_problems(&job));
        for step in common::steps(&job) {
            found.extend(timeout_problem(&step));
            found.extend(cache_key_problem(&step));
        }
    }
    found
}

/// A `$/` reference is the running commit of its own repository, so GitHub refuses an `@ref`, in
/// workflows and in composite actions.
pub fn dollar_references(workflow: &Workflow) -> Vec<Problem> {
    let refused =
        |uses: &str| uses.starts_with("$/") && uses.contains('@') && !uses.contains("${{");
    let message = "`$/` reference in `uses` cannot have an `@ref` suffix".to_owned();
    let mut found = Vec::new();
    for job in common::jobs(workflow) {
        if job.get("uses").and_then(Value::as_str).is_some_and(refused) {
            found.push((job.route.with_key("uses"), job.location(), message.clone()));
        }
        for step in common::steps(&job) {
            if step.uses().is_some_and(refused) {
                found.push((step.key("uses"), step.location.clone(), message.clone()));
            }
        }
    }
    found
}

fn file_size(workflow: &Workflow) -> Option<Problem> {
    let bytes = workflow.document.source().len();
    (bytes > MAX_FILE_BYTES).then(|| {
        (
            Route::default().with_key("on"),
            "workflow".to_owned(),
            format!("workflow file is {bytes} bytes; the maximum is {MAX_FILE_BYTES} (500 KB)"),
        )
    })
}

/// Filter pairs that GitHub refuses on one event, and filter lists that need a positive pattern
/// or a plain (unquoted) pattern. The rules are on the `on.<event>` sections of the syntax page.
fn filters(workflow: &Workflow) -> Vec<Problem> {
    let mut found = Vec::new();
    for trigger in common::triggers(workflow) {
        let Some(config) = trigger.config else {
            continue;
        };
        for (positive, ignore) in EXCLUSIVE_FILTERS {
            if config.get(positive).is_some() && config.get(ignore).is_some() {
                found.push((
                    trigger.route.with_key(ignore),
                    "workflow".to_owned(),
                    format!("`{ignore}` cannot be used with `{positive}` to filter the same event"),
                ));
            }
        }
        for key in FILTER_KEYS {
            if let Some(filter) = config.get(key) {
                found.extend(filter_problems(key, filter, &trigger.route.with_key(key)));
            }
        }
    }
    found
}

fn filter_problems(key: &str, filter: &Value, route: &Route<'static>) -> Vec<Problem> {
    let mut found = Vec::new();
    if let Value::Sequence(items) = filter {
        for (index, item) in items.iter().enumerate() {
            let read_as = match item {
                Value::Sequence(_) => "a YAML sequence",
                Value::Tagged(_) => "a YAML tag",
                _ => continue,
            };
            found.push((
                route.with_key(index),
                "workflow".to_owned(),
                format!("unquoted `{key}` pattern is read as {read_as}; quote it"),
            ));
        }
    }
    let patterns: Option<Vec<&str>> = match filter {
        Value::String(text) => Some(vec![text.as_str()]),
        Value::Sequence(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    };
    if POSITIVE_FILTERS.contains(&key)
        && let Some(patterns) = patterns
        && !patterns.is_empty()
        && patterns
            .iter()
            .all(|pattern| pattern.starts_with('!') && !pattern.contains("${{"))
    {
        found.push((
            route.clone(),
            "workflow".to_owned(),
            format!("`{key}` has only `!` patterns; add one without `!`"),
        ));
    }
    found
}

/// `env` values that read a sibling of their own map (`${{ env.A }}` in `B`, with `A` in the same
/// map). A job or step may read the variable of an outer map with that name, so an outer map that
/// also defines `A` clears the finding, and so does a script that may have written it to
/// `GITHUB_ENV`.
fn env_siblings(workflow: &Workflow) -> Vec<Problem> {
    let workflow_env = workflow.value.get("env");
    let mut found = sibling_reads(
        workflow_env,
        &[],
        &Route::default().with_key("env"),
        "workflow",
    );
    for job in common::jobs(workflow) {
        let job_env = job.get("env");
        let route = job.route.with_key("env");
        found.extend(sibling_reads(
            job_env,
            &[workflow_env],
            &route,
            &job.location(),
        ));
        let steps = common::steps(&job);
        if steps
            .iter()
            .any(|step| step.run().is_some_and(|run| run.contains("GITHUB_ENV")))
        {
            continue;
        }
        for step in steps {
            let outer = [job_env, workflow_env];
            found.extend(sibling_reads(
                step.value.get("env"),
                &outer,
                &step.key("env"),
                &step.location,
            ));
        }
    }
    found
}

fn sibling_reads(
    env: Option<&Value>,
    outer: &[Option<&Value>],
    route: &Route<'static>,
    location: &str,
) -> Vec<Problem> {
    let Some(map) = env.and_then(Value::as_mapping) else {
        return Vec::new();
    };
    let names: Vec<&str> = map.keys().filter_map(Value::as_str).collect();
    let mut found = Vec::new();
    for (key, value) in map {
        let (Some(name), Some(text)) = (key.as_str(), value.as_str()) else {
            continue;
        };
        // The reference must name another variable: GitHub's wording is "other variables".
        for other in names
            .iter()
            .filter(|other| !other.eq_ignore_ascii_case(name))
        {
            if reads_env(text, other) && !outer.iter().any(|env| defines(*env, other)) {
                found.push((
                    route.with_key(name.to_owned()),
                    location.to_owned(),
                    format!(
                        "`{name}` reads `env.{other}` of its own map; `env` values cannot use other variables of that map"
                    ),
                ));
            }
        }
    }
    found
}

/// Whether an expression in `text` reads `env.<name>`, as the runner does, in any casing.
fn reads_env(text: &str, name: &str) -> bool {
    let needle = format!("env.{}", name.to_ascii_lowercase());
    expression::expressions(text).into_iter().any(|body| {
        let body = expression::dotted(&body.to_ascii_lowercase());
        let bytes = body.as_bytes();
        body.match_indices(&needle).any(|(at, _)| {
            let before =
                at == 0 || !(expression::is_context_char(bytes[at - 1]) || bytes[at - 1] == b'.');
            let after = bytes
                .get(at + needle.len())
                .is_none_or(|byte| !expression::is_context_char(*byte));
            before && after
        })
    })
}

fn defines(env: Option<&Value>, name: &str) -> bool {
    env.and_then(Value::as_mapping).is_some_and(|map| {
        map.keys().any(|key| {
            key.as_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(name))
        })
    })
}

/// The number of jobs a matrix generates, or a lower bound once that bound passes the maximum.
/// Literal axes multiply; each `exclude` entry removes the combinations it covers; an `include`
/// entry adds a combination only when no remaining combination takes it, as the matrix page says.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
fn matrix_problem(job: &common::Job<'_>) -> Option<Problem> {
    let matrix = job.get("strategy")?.get("matrix")?;
    let jobs = matrix_jobs(matrix)?;
    (jobs > MAX_MATRIX_JOBS).then(|| {
        (
            job.route.with_key("strategy").with_key("matrix"),
            job.location(),
            format!(
                "`matrix` generates at least {jobs} jobs; a workflow run allows {MAX_MATRIX_JOBS}"
            ),
        )
    })
}

fn matrix_jobs(matrix: &Value) -> Option<u64> {
    let mut axes: Vec<(&str, &[Value])> = Vec::new();
    let mut include: Vec<&Mapping> = Vec::new();
    let mut exclude: Vec<&Mapping> = Vec::new();
    for (key, value) in matrix.as_mapping()? {
        match key.as_str()? {
            "include" => include = mappings(value)?,
            "exclude" => exclude = mappings(value)?,
            axis => axes.push((axis, value.as_sequence()?.as_slice())),
        }
    }
    let mut literal = true;
    common::strings(matrix, &Route::default(), &mut |_, text| {
        literal &= !text.contains("${{");
    });
    // An entry that names no axis, or is empty, matches in a way this count does not model.
    let unknown_exclude = exclude.iter().any(|entry| {
        entry.is_empty()
            || entry
                .keys()
                .any(|key| !axes.iter().any(|(axis, _)| key.as_str() == Some(*axis)))
    });
    if !literal || unknown_exclude {
        return None;
    }

    let raw = if axes.is_empty() {
        0
    } else {
        axes.iter().fold(1_u64, |product, (_, values)| {
            product.saturating_mul(u64::try_from(values.len()).unwrap_or(u64::MAX))
        })
    };
    let excluded = exclude
        .iter()
        .map(|entry| excluded_by(&axes, entry))
        .fold(0, u64::saturating_add);
    let lower = raw.saturating_sub(excluded);
    if lower > MAX_MATRIX_JOBS {
        return Some(lower);
    }
    if raw > MAX_ENUMERATED {
        return None;
    }

    let mut combos: Vec<Vec<&Value>> = if axes.is_empty() {
        Vec::new()
    } else {
        vec![Vec::new()]
    };
    for (_, values) in &axes {
        combos = combos
            .iter()
            .flat_map(|prefix| {
                values.iter().map(move |value| {
                    prefix
                        .iter()
                        .copied()
                        .chain(std::iter::once(value))
                        .collect()
                })
            })
            .collect();
    }
    combos.retain(|combo| !exclude.iter().any(|entry| covers(combo, &axes, entry)));
    let added = include
        .iter()
        .filter(|entry| !combos.iter().any(|combo| covers(combo, &axes, entry)))
        .count();
    Some(u64::try_from(combos.len() + added).unwrap_or(u64::MAX))
}

fn mappings(value: &Value) -> Option<Vec<&Mapping>> {
    value.as_sequence()?.iter().map(Value::as_mapping).collect()
}

/// Whether every axis that `entry` names holds the combination's value there.
fn covers(combo: &[&Value], axes: &[(&str, &[Value])], entry: &Mapping) -> bool {
    entry.iter().all(|(key, value)| {
        match axes
            .iter()
            .position(|(axis, _)| key.as_str() == Some(*axis))
        {
            Some(position) => combo[position] == value,
            None => true,
        }
    })
}

/// How many combinations of the axes `entry` covers, computed from the axis lengths alone.
fn excluded_by(axes: &[(&str, &[Value])], entry: &Mapping) -> u64 {
    axes.iter()
        .fold(1_u64, |count, (axis, values)| match entry.get(*axis) {
            Some(value) if !values.contains(value) => 0,
            Some(_) => count,
            None => count.saturating_mul(u64::try_from(values.len()).unwrap_or(u64::MAX)),
        })
}

/// `jobs.<id>.container.options` refuses `--network` and `--entrypoint`, per the section that the
/// container page includes: https://github.com/github/docs/blob/3307f9dad9f9392d39c84fdb612f0c4046bbcc41/data/reusables/actions/jobs/section-running-jobs-in-a-container-options.md?plain=1#L4
/// `jobs.<id>.services.<id>.options` refuses only `--network`:
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
fn option_problems(job: &common::Job<'_>) -> Vec<Problem> {
    let mut found = Vec::new();
    for (route, options, refused) in option_strings(job) {
        if let Some(flag) = refused_flag(options, refused) {
            found.push((route, job.location(), refused_message(flag)));
        }
    }
    found
}

/// The `options` of a job's container and of each service, with the route of the key and the flags
/// GitHub refuses there. The `privileged-container` rule reads the same values.
pub(super) fn option_strings<'a>(
    job: &common::Job<'a>,
) -> Vec<(Route<'static>, &'a str, &'static [&'static str])> {
    let mut found = Vec::new();
    if let Some(options) = job
        .get("container")
        .and_then(|container| container.get("options"))
        .and_then(Value::as_str)
    {
        found.push((
            job.route.with_key("container").with_key("options"),
            options,
            &CONTAINER_REFUSED[..],
        ));
    }
    for (name, service) in job
        .get("services")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(options)) = (
            name.as_str(),
            service.get("options").and_then(Value::as_str),
        ) else {
            continue;
        };
        found.push((
            job.route
                .with_key("services")
                .with_key(name.to_owned())
                .with_key("options"),
            options,
            &SERVICE_REFUSED[..],
        ));
    }
    found
}

/// The first of `flags` that `options` sets, as `--flag` or `--flag=value`. A value that holds
/// `${{` is not read.
fn refused_flag<'a>(options: &str, flags: &[&'a str]) -> Option<&'a str> {
    if options.contains("${{") {
        return None;
    }
    option_words(options)?.iter().find_map(|word| {
        let name = word.split('=').next()?;
        flags.iter().find(|flag| **flag == name).copied()
    })
}

/// The words of `options` as Docker receives them. The runner joins the options into one argument
/// string and starts `docker` with it, and .NET splits that string on spaces and tabs, where
/// double quotes group text and are removed:
/// https://github.com/actions/runner/blob/55f52e57985ab40b2bce0e5747564787525abaae/src/Runner.Worker/Container/DockerCommandManager.cs#L393-L408
/// https://github.com/actions/runner/blob/55f52e57985ab40b2bce0e5747564787525abaae/src/Runner.Sdk/ProcessInvoker.cs#L228
/// https://github.com/dotnet/runtime/blob/9672aebc2112003a927af88b3090b1c9ad58c91b/src/libraries/System.Diagnostics.Process/src/System/Diagnostics/ProcessUtils.Unix.cs#L407-L499
/// Only the text before the first `${{` is split, and a word that runs into it is dropped, since
/// the expression can change where that word ends. The result is `None` when a backslash or `""`
/// needs .NET's escape rules.
/// ponytail: such a value is skipped rather than split; upgrade by porting the escape rules.
pub(super) fn option_words(options: &str) -> Option<Vec<String>> {
    let (literal, cut) = match options.find("${{") {
        Some(at) => (&options[..at], true),
        None => (options, false),
    };
    if literal.contains('\\') || literal.contains("\"\"") {
        return None;
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quoted = false;
    for c in literal.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            ' ' | '\t' if !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            _ => {
                word.push(c);
                started = true;
            }
        }
    }
    if started && !cut {
        words.push(word);
    }
    Some(words)
}

fn refused_message(flag: &str) -> String {
    format!("`options` cannot set `{flag}`")
}

/// `timeout-minutes` of a step is a positive integer, at most 360. The job section of the syntax
/// page states neither rule, so jobs are not checked.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
fn timeout_problem(step: &common::Step<'_>) -> Option<Problem> {
    let Value::Number(minutes) = step.value.get("timeout-minutes")? else {
        return None;
    };
    let positive_integer = minutes.as_u64().is_some_and(|n| n > 0)
        || minutes
            .as_f64()
            .is_some_and(|n| n > 0.0 && n.fract() == 0.0);
    let message = if !positive_integer {
        "`timeout-minutes` must be a positive integer".to_owned()
    } else if minutes.as_f64().is_some_and(|n| n > MAX_STEP_MINUTES) {
        format!("`timeout-minutes` of a step cannot exceed {MAX_STEP_MINUTES}")
    } else {
        return None;
    };
    Some((step.key("timeout-minutes"), step.location.clone(), message))
}

/// The literal `key` input of the cache actions has at most 512 characters.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching
fn cache_key_problem(step: &common::Step<'_>) -> Option<Problem> {
    if !CACHE_ACTIONS.iter().any(|action| step.uses_action(action)) {
        return None;
    }
    let key = step.input_str("key")?;
    let length = key.chars().count();
    (!key.contains("${{") && length > MAX_CACHE_KEY).then(|| {
        (
            step.route.with_key("with").with_key("key"),
            step.location.clone(),
            format!("cache `key` has {length} characters; the maximum is {MAX_CACHE_KEY}"),
        )
    })
}
