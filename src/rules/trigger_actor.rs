use std::collections::BTreeSet;

use yaml_serde::Value;
use yamlpath::Route;

use super::common::{self, Job, Step};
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

/// The commenter's role. `pull_request.author_association` and `issue.author_association` name the
/// author of another object, so they do not match.
const COMMENTER_ROLE: &str = "comment.author_association";

/// Contexts that name the person who started the event, and the commenter's role.
const ACTOR_CONTEXTS: &[&str] = &[
    "github.actor",
    "github.triggering_actor",
    "github.event.comment.user.login",
    "github.event.sender.login",
    COMMENTER_ROLE,
];

/// The author of the pull request and the author's role. A label or a comment is applied by someone
/// else, so these contexts do not count for the label or comment rules, which use `ACTOR_CONTEXTS`.
const PULL_REQUEST_AUTHOR: &[&str] = &[
    "github.event.pull_request.user.login",
    "github.event.pull_request.author_association",
];

/// Write scopes that comment bots need to answer any commenter, so they do not count as write access.
const COMMENT_SCOPES: &[&str] = &["issues", "pull-requests", "discussions"];

/// Lowercase text with its dots normalized and its whitespace removed, so one comparison has one form.
fn compact(text: &str) -> String {
    expression::dotted(&text.to_ascii_lowercase())
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

/// Whether one `&&` operand affirmatively names the actor or the commenter's role: `== 'name'`, or
/// `contains(<list>, <context>)`. A `!=` excludes one actor and checks nothing, so it does not count.
fn names_actor(operand: &str, contexts: &[&str]) -> bool {
    let operand = compact(operand);
    contexts.iter().any(|context| operand.contains(*context))
        && !operand.starts_with('!')
        && !operand.contains("!contains(")
        && (operand.contains("=='")
            || operand.contains("==\"")
            || (operand.contains("contains(") && operand.contains(['\'', '"'])))
}

/// Whether a condition holds only for a person the author named: every `||` alternative that can hold
/// for `event` needs an operand that compares one of `contexts` with a name.
fn checks_named(condition: &str, event: &str, contexts: &[&str]) -> bool {
    expression::fallbacks(condition)
        .iter()
        .filter(|alternative| !never_runs_for(alternative, event))
        .all(|alternative| {
            expression::split_outside_groups(alternative, "&&")
                .iter()
                .any(|operand| names_actor(operand, contexts))
        })
}

/// Whether a condition holds only for the author of the pull request, which the auto-merge rule reads.
pub(super) fn checks_author(condition: &str, event: &str) -> bool {
    checks_named(condition, event, PULL_REQUEST_AUTHOR)
}

/// Whether a `uses` names an action that checks permissions, which the rule cannot read.
fn checks_permission_action(uses: &str) -> bool {
    let uses = uses.to_ascii_lowercase();
    uses.contains("permission") || uses.contains("collaborator")
}

/// Whether a step runs `anthropics/claude-code-action` without letting non-write users or bots through.
/// The action refuses users without write access, and the inputs that bypass that check are
/// `allowed_non_write_users` and `allowed_bots`.
/// https://github.com/anthropics/claude-code-action/blob/92108e372b32161ccd627db3f850fe4b36e58a10/docs/security.md#L6
fn checks_actor_action(step: &Step) -> bool {
    let runs_action = step.uses().is_some_and(|uses| {
        uses.to_ascii_lowercase()
            .starts_with("anthropics/claude-code-action@")
    });
    let bypasses = |key: &str| {
        step.value
            .get("with")
            .and_then(|with| with.get(key))
            .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
    };
    runs_action && !bypasses("allowed_non_write_users") && !bypasses("allowed_bots")
}

/// Whether a script looks up the permission of a user, as `getCollaboratorPermissionLevel` or the
/// REST endpoint `GET /repos/{owner}/{repo}/collaborators/{username}/permission` does.
/// https://docs.github.com/en/rest/collaborators/collaborators
fn looks_up_permission(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("getcollaboratorpermissionlevel")
        || (text.contains("/collaborators/") && text.contains("/permission"))
}

/// Whether a string reads the commenter's role, through `env` or a script. The role of the pull
/// request or issue author is another person's, so `pull_request.author_association` does not count.
fn reads_commenter_role(text: &str) -> bool {
    text.to_ascii_lowercase().contains(COMMENTER_ROLE)
}

/// Whether the job checks who started it: its own condition, a step's, an `environment` (which may
/// require reviewers), a permission lookup, or the commenter's role read by a script.
pub(super) fn checks_job(job: &Job, event: &str) -> bool {
    let condition_checks = |condition: &Value| {
        condition.as_str().is_some_and(|text| {
            checks_named(&expression::strip_delimiters(text), event, ACTOR_CONTEXTS)
        })
    };
    let mut scripted = false;
    common::strings(job.value, &Route::default(), &mut |_, text| {
        scripted |= looks_up_permission(text) || reads_commenter_role(text);
    });
    job.get("environment").is_some()
        || job.get("if").is_some_and(condition_checks)
        || scripted
        || common::steps(job).iter().any(|step| {
            step.value.get("if").is_some_and(condition_checks)
                || step.uses().is_some_and(checks_permission_action)
                || checks_actor_action(step)
        })
}

/// The jobs a job waits for, named by `needs`.
fn needed<'a>(job: &Job<'a>) -> Vec<&'a str> {
    match job.get("needs") {
        Some(Value::String(name)) => vec![name.as_str()],
        Some(Value::Sequence(names)) => names.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Whether the job or a job it waits for, at any depth, checks the starter: a skipped gate skips
/// every job after it. A visited set stops a `needs` cycle.
pub(super) fn starter_checked<'a>(jobs: &[Job<'a>], job: &Job<'a>, event: &str) -> bool {
    if checks_job(job, event) {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut pending = needed(job);
    while let Some(name) = pending.pop() {
        if !visited.insert(name) {
            continue;
        }
        let Some(gate) = jobs.iter().find(|other| other.name == name) else {
            continue;
        };
        if checks_job(gate, event) {
            return true;
        }
        pending.extend(needed(gate));
    }
    false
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

/// Whether the job's `permissions`, or the workflow's when the job has none, grant a write scope
/// other than the comment scopes, or `write-all`.
fn writes(workflow: &Workflow, job: &Job) -> bool {
    match job
        .get("permissions")
        .or_else(|| workflow.value.get("permissions"))
    {
        Some(Value::String(scope)) => scope.as_str() == "write-all",
        Some(Value::Mapping(scopes)) => scopes.iter().any(|(scope, access)| {
            access.as_str() == Some("write")
                && !scope
                    .as_str()
                    .is_some_and(|name| COMMENT_SCOPES.contains(&name))
        }),
        _ => false,
    }
}

/// Whether one `&&` operand compares `github.event_name` with a value that excludes `event`: `!=`
/// that event, or `==` another one.
fn excludes_operand(operand: &str, event: &str) -> bool {
    let operand = compact(operand);
    let Some(rest) = operand.strip_prefix("github.event_name") else {
        return false;
    };
    let (equal, quoted) = match (rest.strip_prefix("=="), rest.strip_prefix("!=")) {
        (Some(quoted), _) => (true, quoted),
        (_, Some(quoted)) => (false, quoted),
        _ => return false,
    };
    let Some(name) = quoted
        .strip_prefix('\'')
        .and_then(|name| name.strip_suffix('\''))
    else {
        return false;
    };
    if equal { name != event } else { name == event }
}

/// Whether a job's `if` cannot hold for `event`, so the job never runs for it. Only a condition with
/// no `||` qualifies: one alternative that runs for the event keeps the job.
pub(super) fn excludes_event(job: &Job, event: &str) -> bool {
    let Some(condition) = job.get("if").and_then(Value::as_str) else {
        return false;
    };
    let condition = expression::strip_delimiters(condition);
    expression::fallbacks(&condition).len() == 1 && never_runs_for(&condition, event)
}

/// Whether one `||` alternative cannot hold for `event`, because one of its `&&` operands excludes it.
fn never_runs_for(alternative: &str, event: &str) -> bool {
    expression::split_outside_groups(alternative, "&&")
        .iter()
        .any(|operand| excludes_operand(operand, event))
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
                && !starter_checked(&jobs, job, event)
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
