//! Job-level calls to a reusable workflow of the same repository (`uses: ./.github/workflows/x.yml`),
//! checked against the called file by `schema-validity`. Only the whole scan has the called file, so
//! `rules::reusable_calls` runs after it.

use yaml_serde::Value;
use yamlpath::Route;

use super::common::{self, Job};
use crate::workflow::Workflow;

/// The route, location, and message of each problem.
type Problem = (Route<'static>, String, String);

/// The problems of each job-level call in `caller`. `callee` gives the parsed workflow at a path of
/// the same repository, such as `.github/workflows/x.yml`, or `None` when the scan does not have it
/// or it does not parse. Then only the subdirectory check applies.
pub fn problems<'a>(
    caller: &Workflow,
    callee: impl Fn(&str) -> Option<&'a Workflow>,
) -> Vec<Problem> {
    let mut found = Vec::new();
    for job in common::jobs(caller) {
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
    }
    found
}

/// The path of each job-level call to a reusable workflow of the repository, as `local_path` reads
/// it, so the scan knows which files to parse and resolve.
pub fn local_calls(workflow: &Workflow) -> Vec<String> {
    common::jobs(workflow)
        .iter()
        .filter_map(local_path)
        .map(str::to_owned)
        .collect()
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
