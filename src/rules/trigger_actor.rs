use yaml_serde::Value;
use yamlpath::Route;

use super::common::{self, Job};
use super::{Finding, Rule, expression};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

// OWASP asks to check the actor of an `issue_comment` (line 136) and of the user who applies a label
// that starts a workflow (line 141). Anyone may comment on a public repository, and applying a label
// needs triage access, so the label rule is weaker:
// https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows
pub const COMMENT_ACTOR: Rule = Rule {
    id: "unchecked-comment-actor",
    summary: "Jobs an issue comment starts must check who commented before they use secrets or write access.",
    tag: "pwn-request",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

pub const LABEL_ACTOR: Rule = Rule {
    id: "unchecked-label-actor",
    summary: "Jobs a label starts must check who applied the label before they use secrets or write access.",
    tag: "pwn-request",
    severity: Severity::Note,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// Contexts that name who started the event. A comment's `author_association` names the commenter's
/// role, so it needs no literal name to count.
const ACTOR_CONTEXTS: &[&str] = &[
    "github.actor",
    "github.triggering_actor",
    "github.event.comment.author_association",
    "github.event.comment.user.login",
    "github.event.sender.login",
];

/// Whether a condition compares the actor with a quoted name or list, such as
/// `github.actor == 'alice'` or `contains(fromJSON('["alice"]'), github.actor)`.
fn checks_actor(condition: &str) -> bool {
    let condition = expression::dotted(&condition.to_ascii_lowercase());
    ACTOR_CONTEXTS
        .iter()
        .any(|context| condition.contains(*context))
        && (condition.contains('\'') || condition.contains("author_association"))
}

/// Whether a `uses` names an action that checks permissions, which the rule cannot read.
fn checks_permission_action(uses: &str) -> bool {
    let uses = uses.to_ascii_lowercase();
    uses.contains("permission") || uses.contains("collaborator")
}

/// Whether a script looks up the permission of a user, as `getCollaboratorPermissionLevel` or the
/// REST endpoint `GET /repos/{owner}/{repo}/collaborators/{username}/permission` does.
/// https://docs.github.com/en/rest/collaborators/collaborators
fn looks_up_permission(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("getcollaboratorpermissionlevel")
        || (text.contains("/collaborators/") && text.contains("/permission"))
}

/// Whether the job checks who started it: its own condition, a step's, an `environment` (which may
/// require reviewers), or a permission lookup.
fn checks_job(job: &Job) -> bool {
    let condition_checks = |condition: &Value| {
        condition
            .as_str()
            .is_some_and(|text| checks_actor(&expression::strip_delimiters(text)))
    };
    let mut looked_up = false;
    common::strings(job.value, &Route::default(), &mut |_, text| {
        looked_up |= looks_up_permission(text);
    });
    job.get("environment").is_some()
        || job.get("if").is_some_and(condition_checks)
        || looked_up
        || common::steps(job).iter().any(|step| {
            step.value.get("if").is_some_and(condition_checks)
                || step.uses().is_some_and(checks_permission_action)
        })
}

/// Whether the job or a job it `needs` checks the starter: a skipped gate skips the job that needs it.
fn starter_checked(jobs: &[Job<'_>], job: &Job<'_>) -> bool {
    let needed = match job.get("needs") {
        Some(Value::String(name)) => vec![name.as_str()],
        Some(Value::Sequence(names)) => names.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    checks_job(job)
        || jobs
            .iter()
            .any(|other| needed.contains(&other.name) && checks_job(other))
}

/// Whether the text reads a named secret other than the automatic token.
fn names_other_secret(text: &str) -> bool {
    expression::expressions(text).iter().any(|body| {
        let without_token =
            expression::dotted(&body.to_ascii_lowercase()).replace("secrets.github_token", "");
        expression::reads_named_secret(&without_token)
    })
}

/// Whether the job reads a named secret other than the automatic token, or inherits every secret.
/// A workflow-level `env` reaches every job, so its secrets count too.
fn reads_secret(workflow: &Workflow, job: &Job) -> bool {
    if job.get("secrets").and_then(Value::as_str) == Some("inherit") {
        return true;
    }
    let mut reads = false;
    let mut visit = |_: &Route<'static>, text: &str| reads |= names_other_secret(text);
    common::strings(job.value, &Route::default(), &mut visit);
    if let Some(env) = workflow.value.get("env") {
        common::strings(env, &Route::default(), &mut visit);
    }
    reads
}

/// Whether the job's `permissions`, or the workflow's when the job has none, grant a write scope.
fn writes(workflow: &Workflow, job: &Job) -> bool {
    match job
        .get("permissions")
        .or_else(|| workflow.value.get("permissions"))
    {
        Some(Value::String(scope)) => scope.as_str() == "write-all",
        Some(Value::Mapping(scopes)) => scopes
            .values()
            .any(|access| access.as_str() == Some("write")),
        _ => false,
    }
}

/// Whether a job's `if` names `github.event_name` without naming `event`, so it may not run for that
/// event. A condition that names the event, such as `github.event_name != 'issue_comment' || ...`,
/// still runs for it.
fn excludes_event(job: &Job, event: &str) -> bool {
    job.get("if")
        .and_then(Value::as_str)
        .is_some_and(|condition| {
            let condition = expression::dotted(&condition.to_ascii_lowercase());
            condition.contains("github.event_name") && !condition.contains(event)
        })
}

/// Whether the workflow runs on a comment.
fn comment_started(workflow: &Workflow) -> bool {
    common::has_trigger(workflow, &["issue_comment"])
}

/// Whether a `pull_request_target` runs only for labels: its `types` list `labeled`, and no other
/// activity type, since `opened` or `synchronize` can be started by an outsider.
fn label_started(workflow: &Workflow) -> bool {
    common::triggers(workflow).iter().any(|trigger| {
        trigger.name == "pull_request_target"
            && trigger
                .config
                .and_then(|config| config.get("types"))
                .and_then(Value::as_sequence)
                .is_some_and(|types| {
                    let types: Vec<&str> = types.iter().filter_map(Value::as_str).collect();
                    types.contains(&"labeled")
                        && types
                            .iter()
                            .all(|kind| matches!(*kind, "labeled" | "unlabeled"))
                })
    })
}

fn report(
    workflow: &Workflow,
    rule: &'static Rule,
    event: &str,
    message: &str,
) -> Result<Vec<Finding>, String> {
    let jobs = common::jobs(workflow);
    jobs.iter()
        .filter(|job| {
            !excludes_event(job, event)
                && (reads_secret(workflow, job) || writes(workflow, job))
                && !starter_checked(&jobs, job)
        })
        .map(|job| common::finding(workflow, rule, job.route.clone(), job.location(), message))
        .collect()
}

pub fn comment_actor(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    if !comment_started(workflow) {
        return Ok(Vec::new());
    }
    report(
        workflow,
        &COMMENT_ACTOR,
        "issue_comment",
        "issue comment starts a job with secrets or write access and no actor check",
    )
}

pub fn label_actor(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    if !label_started(workflow) {
        return Ok(Vec::new());
    }
    report(
        workflow,
        &LABEL_ACTOR,
        "pull_request_target",
        "label starts a job with secrets or write access and no actor check",
    )
}
