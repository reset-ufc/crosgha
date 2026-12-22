use yaml_serde::Value;

use super::{Finding, Options, Rule, common};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

// GitHub: self-hosted runners should not serve public pull requests.
// https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners
// Poutine `pr_runs_on_self_hosted`.
pub const SELF_HOSTED: Rule = Rule {
    id: "self-hosted-runner",
    summary: "Self-hosted runners must not run jobs from pull requests or issues.",
    tag: "self-hosted-runner",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "self-hosted-runner")],
    configurable: true,
    relational: false,
};

const HARDEN_RUNNER: &str = "step-security/harden-runner";

// StepSecurity secure-repo `harden-runner-integration`: a runtime monitor as each job's first step.
pub const MONITORING: Rule = Rule {
    id: "runtime-monitoring",
    summary: "Jobs should start with a runtime monitor such as harden-runner.",
    tag: "runtime-monitoring",
    severity: Severity::Note,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// Khatami et al. (SCAM 2024), KZ-15 "Use fixed version for runs-on argument".
pub const VERSIONING: Rule = Rule {
    id: "runner-versioning",
    summary: "`runs-on` should name a fixed image version, not `-latest`.",
    tag: "runner-versioning",
    severity: Severity::Note,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

const UNTRUSTED_RUNNER_TRIGGERS: &[&str] = &[
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
];

/// Literal runner labels of a job from the string, list, and `labels` mapping forms of
/// `runs-on`, without the expressions that `job_labels` drops.
pub(super) fn job_labels<'a>(job: &common::Job<'a>) -> Vec<&'a str> {
    runner_values(job)
        .into_iter()
        .filter(|label| !label.contains("${{"))
        .collect()
}

/// Labels of a job, expanded from `runs-on` as `job_labels` does, but keeping the expressions that
/// remain. A label that is exactly `${{ matrix.<key> }}`, or a dotted path into a matrix value
/// such as `${{ matrix.config.os }}`, expands to the literal values under `strategy.matrix` and
/// `strategy.matrix.include[*]`.
fn runner_values<'a>(job: &common::Job<'a>) -> Vec<&'a str> {
    let Some(runs_on) = job.get("runs-on") else {
        return Vec::new();
    };
    let labels = match runs_on {
        Value::Mapping(_) => runs_on.get("labels").unwrap_or(&Value::Null),
        other => other,
    };
    let labels = match labels {
        Value::String(label) => vec![label.as_str()],
        Value::Sequence(items) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let matrix = job
        .get("strategy")
        .and_then(|strategy| strategy.get("matrix"));
    labels
        .into_iter()
        .flat_map(|label| match matrix_key(label) {
            Some(key) => matrix_values(matrix, key),
            None => vec![label],
        })
        .collect()
}

/// The dotted path when `label` is exactly `${{ matrix.<key>[.<key>...] }}`.
fn matrix_key(label: &str) -> Option<&str> {
    let inner = label.trim().strip_prefix("${{")?.strip_suffix("}}")?.trim();
    inner.strip_prefix("matrix.").filter(|path| {
        path.split('.').all(|key| {
            !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
    })
}

/// Literal values at `path` (`key` or `key.nested...`) under `matrix.<key>` and
/// `matrix.include[*].<key>`.
fn matrix_values<'a>(matrix: Option<&'a Value>, path: &str) -> Vec<&'a str> {
    let Some(matrix) = matrix else {
        return Vec::new();
    };
    let mut keys = path.split('.');
    let first = keys.next().unwrap_or("");
    let direct = matrix
        .get(first)
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten();
    let include = matrix
        .get("include")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get(first));
    let mut values: Vec<&Value> = direct.chain(include).collect();
    for key in keys {
        values = values
            .into_iter()
            .filter_map(|value| value.get(key))
            .collect();
    }
    // A matrix value may itself be a list of labels, as in `runner: [[self-hosted, linux]]`.
    values
        .into_iter()
        .flat_map(|value| match value {
            Value::Sequence(labels) => labels.iter().filter_map(Value::as_str).collect(),
            other => other.as_str().into_iter().collect::<Vec<_>>(),
        })
        .collect()
}

/// `rules.self-hosted-runner.config.labels`: custom labels of self-hosted runners, with `*`
/// wildcards, the list actionlint keeps in `self-hosted-runner.labels`.
fn self_hosted_labels(options: Options<'_>) -> Vec<&str> {
    options
        .and_then(|options| options.get("labels"))
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Labels every self-hosted runner gets unless created with `--no-default-labels`; no GitHub-hosted
/// runner uses them. Matched without case, as `[Linux, X64]` appears in workflows.
/// https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/use-in-a-workflow
const DEFAULT_SELF_HOSTED_LABELS: &[&str] = &[
    "self-hosted",
    "linux",
    "windows",
    "macos",
    "x64",
    "arm",
    "arm64",
];

/// Labels of GitHub-hosted runners. A job whose `runs-on` names only these gets a runner that GitHub
/// runs, so the files show where its steps run. Sources at 44f009da482ef1470b37ffea456821014d892a1f:
/// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/data/reusables/actions/supported-github-runners.md
/// and `ubuntu-slim` at https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/runners/github-hosted-runners.md#L55
pub(super) const HOSTED_LABELS: &[&str] = &[
    "ubuntu-latest",
    "ubuntu-24.04",
    "ubuntu-22.04",
    "ubuntu-26.04",
    "ubuntu-22.04-arm",
    "ubuntu-24.04-arm",
    "ubuntu-26.04-arm",
    "ubuntu-slim",
    "windows-latest",
    "windows-2025",
    "windows-2025-vs2026",
    "windows-2022",
    "windows-11-arm",
    "windows-11-vs2026-arm",
    "macos-latest",
    "macos-15",
    "macos-15-intel",
    "macos-26",
    "macos-26-intel",
    "xcode-27",
];

/// Default labels of a Linux self-hosted runner, with its architecture labels.
/// https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/use-in-a-workflow
const LINUX_SELF_HOSTED_LABELS: &[&str] = &["self-hosted", "linux", "x64", "arm", "arm64"];

/// Whether the labels of a job prove a Linux runner: a GitHub-hosted `ubuntu-*` label, or `linux` with
/// `self-hosted`. Every label must be one of those or a Linux self-hosted default, so an expression, a
/// custom label, or a label of another system leaves the job out.
pub(super) fn linux_job(job: &common::Job<'_>) -> bool {
    let labels = runner_values(job);
    let hosted_linux = |label: &str| {
        HOSTED_LABELS
            .iter()
            .any(|hosted| hosted.starts_with("ubuntu-") && hosted.eq_ignore_ascii_case(label))
    };
    let named = |name: &str| labels.iter().any(|label| label.eq_ignore_ascii_case(name));
    labels.iter().all(|label| {
        hosted_linux(label)
            || LINUX_SELF_HOSTED_LABELS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(label))
    }) && (labels.iter().any(|label| hosted_linux(label))
        || (named("self-hosted") && named("linux")))
}

/// Whether the step sets `egress-policy` to the literal `audit`. `core.getInput` trims the value, and the
/// action then compares it with `audit` without case folding, so `Audit` fails the job instead of running
/// it. https://github.com/step-security/harden-runner/blob/a0aec960f8e7f7f2a0335a089fb53d28a4bedeab/src/setup.ts#L323
/// and https://github.com/actions/toolkit/blob/01538f29fbbf970ef8b044790b8c4f5139406db2/packages/core/src/core.ts#L151-L163
fn audit_only(step: &common::Step<'_>) -> bool {
    step.uses_action(HARDEN_RUNNER)
        && step
            .input_str("egress-policy")
            .is_some_and(|policy| policy.trim() == "audit")
        && !fetches_policy(step)
}

/// Whether the step fetches a policy at run time, which can set `egress-policy` itself: a `policy`
/// name, or `use-policy-store` set to anything but `false`. An expression counts as set.
/// https://github.com/step-security/harden-runner/blob/a0aec960f8e7f7f2a0335a089fb53d28a4bedeab/src/setup.ts#L220-L223
fn fetches_policy(step: &common::Step<'_>) -> bool {
    let policy = match step.input("policy") {
        None | Some(Value::Null) => false,
        Some(Value::String(name)) => !name.trim().is_empty(),
        Some(_) => true,
    };
    let store = match step.input("use-policy-store") {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::String(flag)) => !matches!(flag.trim(), "false" | "False" | "FALSE"),
        Some(_) => true,
    };
    policy || store
}

/// `*` matches any run of characters; everything else matches literally.
fn glob(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => {
            text.starts_with(head)
                && (0..=text.len() - head.len()).any(|skip| glob(tail, &text[head.len() + skip..]))
        }
    }
}

pub fn self_hosted(workflow: &Workflow, options: Options) -> Result<Vec<Finding>, String> {
    if !common::has_trigger(workflow, UNTRUSTED_RUNNER_TRIGGERS) {
        return Ok(Vec::new());
    }
    let known = self_hosted_labels(options);
    common::jobs(workflow)
        .iter()
        .filter(|job| {
            job_labels(job).iter().any(|label| {
                DEFAULT_SELF_HOSTED_LABELS.contains(&label.to_ascii_lowercase().as_str())
                    || known.iter().any(|pattern| glob(pattern, label))
            })
        })
        .map(|job| {
            common::finding(
                workflow,
                &SELF_HOSTED,
                job.route.with_key("runs-on"),
                job.location(),
                "self-hosted runner accepts jobs from pull requests or issues",
            )
        })
        .collect()
}

/// Jobs harden-runner cannot monitor: a whole job in a container on a GitHub-hosted runner, and
/// `ubuntu-slim`.
/// https://github.com/step-security/harden-runner/blob/main/docs/limitations.md
fn unmonitorable(job: &common::Job<'_>) -> bool {
    let labels = job_labels(job);
    labels.contains(&"ubuntu-slim")
        || job.get("container").is_some() && !labels.contains(&"self-hosted")
}

pub fn monitoring(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        if unmonitorable(&job) {
            continue;
        }
        let steps = common::steps(&job);
        let first = steps
            .iter()
            .find(|step| step.value.get("parallel").is_none());
        if first.is_some_and(|first| !first.uses_action(HARDEN_RUNNER)) {
            findings.push(common::finding(
                workflow,
                &MONITORING,
                job.route.clone(),
                job.location(),
                "job has no runtime monitor as its first step",
            )?);
        }
        // Linux runners can use `block`, so `audit` is reported only there. Windows and macOS support
        // only `audit`, so it is not reported there.
        // https://github.com/step-security/harden-runner/blob/a0aec960f8e7f7f2a0335a089fb53d28a4bedeab/README.md?plain=1#L263
        if !linux_job(&job) {
            continue;
        }
        let audits = steps.iter().filter(|step| audit_only(step));
        for step in audits {
            findings.push(common::finding(
                workflow,
                &MONITORING,
                step.key("with").with_key("egress-policy"),
                step.location.clone(),
                "`egress-policy: audit` records outbound connections and blocks none",
            )?);
        }
    }
    Ok(findings)
}

pub fn versioning(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    common::jobs(workflow)
        .iter()
        .filter(|job| {
            job_labels(job)
                .iter()
                .any(|label| label.ends_with("-latest"))
        })
        .map(|job| {
            common::finding(
                workflow,
                &VERSIONING,
                job.route.with_key("runs-on"),
                job.location(),
                "`-latest` runner label changes image without notice",
            )
        })
        .collect()
}
