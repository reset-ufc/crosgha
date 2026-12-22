//! Input IDs, `$/` references, `runs.image`, and `runs.pre` of a called action, reported by
//! `schema-validity`.

use yaml_serde::Value;
use yamlpath::Route;

use super::syntax_limits;
use crate::workflow::Workflow;

/// The route, location, and message of each problem.
pub fn problems(action: &Workflow) -> Vec<(Route<'static>, String, String)> {
    let mut problems = syntax_limits::dollar_references(action);
    if let Some(inputs) = action.value.get("inputs").and_then(Value::as_mapping) {
        for id in inputs.keys().filter_map(Value::as_str) {
            if !valid_input_id(id) {
                problems.push((
                    Route::default().with_key("inputs").with_key(id.to_owned()),
                    format!("input `{id}`"),
                    format!(
                        "input ID `{id}` must start with a letter or `_` and contain only alphanumeric characters, `-`, or `_`"
                    ),
                ));
            }
        }
    }
    if action.using().as_deref() == Some("docker")
        && let Some(image) = action
            .value
            .get("runs")
            .and_then(|runs| runs.get("image"))
            .and_then(Value::as_str)
        && let Some(message) = image_problem(image)
    {
        problems.push((
            Route::default().with_key("runs").with_key("image"),
            "action".to_owned(),
            message,
        ));
    }
    problems
}

/// The `runs.pre` of an action that a scanned file calls with `uses: ./path`. The metadata syntax
/// page says "`runs.pre` is not supported for local actions" under its JavaScript runtime section
/// (https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#runspre).
/// Its Docker `pre-entrypoint` has no such note, so it is not reported. An action that no scanned
/// file calls may still publish `pre` for other repositories, so only the caller decides.
pub fn called_problems(action: &Workflow) -> Vec<(Route<'static>, String, String)> {
    if action
        .value
        .get("runs")
        .and_then(|runs| runs.get("pre"))
        .is_none()
    {
        return Vec::new();
    }
    vec![(
        Route::default().with_key("runs").with_key("pre"),
        "action".to_owned(),
        "`runs.pre` is not supported for local actions".to_owned(),
    )]
}

/// An input ID starts with a letter or `_` and holds only alphanumeric characters, `-`, or `_`
/// (https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax).
fn valid_input_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The runner runs a `docker://` image or builds a Dockerfile, and refuses any other `runs.image`:
/// `IsDockerfile` in
/// https://github.com/actions/runner/blob/8cfa1049f86781d141056082d73802d56cd2b433/src/Runner.Worker/Container/DockerUtil.cs#L69
/// and its caller in `ActionManager.cs`. It accepts `Dockerfile.ci`, which the metadata syntax page
/// does not, so that name is not reported.
fn image_problem(image: &str) -> Option<String> {
    let lower = image.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    // An empty value is already reported as a missing `runs.image`.
    let accepted = image.is_empty()
        || image.contains("${{")
        || lower.starts_with("docker://")
        || name.starts_with("dockerfile.")
        || name.ends_with("dockerfile");
    (!accepted)
        .then(|| format!("`runs.image: {image}` is neither a Dockerfile nor `docker://image`"))
}
