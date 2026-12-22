//! Jobs that merge pull requests with `gh pr merge --auto` or `--admin`, or with an action that enables
//! auto-merge, when no condition names who opened the pull request. OWASP asks to apply auto-merge
//! rules to the minimal set of contexts (OWASP CICD-SEC-01 at 74b2c790d5512998f232480dde61d4d42fa692ae,
//! line 41). `gh pr merge --auto` waits for the branch's required reviews, and `--admin` skips them
//! (cli/cli `pkg/cmd/pr/merge/merge.go` at 3d5a9e355a837f2f5ee78d7484c118cc1342ad1a, lines 174 and 182).

use yaml_serde::Value;

use super::{Finding, Rule, common, expression, shell, trigger_actor};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

pub const RULE: Rule = Rule {
    id: "unchecked-auto-merge",
    summary: "Jobs that merge pull requests must check who opened them before they merge.",
    tag: "pwn-request",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// Actions whose documentation says that they enable auto-merge or merge pull requests.
const MERGE_ACTIONS: &[&str] = &[
    "peter-evans/enable-pull-request-automerge",
    "pascalgn/automerge-action",
];

/// Actions whose documentation says that they open a pull request, so the job merges its own.
const OPENING_ACTIONS: &[&str] = &["peter-evans/create-pull-request"];

/// Events that a maintainer or a schedule starts, which this rule does not report.
const MAINTAINER_EVENTS: &[&str] = &["workflow_dispatch", "schedule"];

/// The merge a step runs, named for the message, or `None`.
fn merge_of(step: &common::Step) -> Option<String> {
    if let Some(action) = MERGE_ACTIONS
        .iter()
        .copied()
        .find(|action| step.uses_action(action))
    {
        return Some(format!("`{action}`"));
    }
    let script = step.run()?;
    shell::commands(script)
        .iter()
        .filter_map(|command| shell::program(&command.words))
        .find_map(|program| {
            if program.name != "gh" || !matches!(program.args, ["pr", "merge", ..]) {
                return None;
            }
            let flag = program
                .args
                .iter()
                .find(|arg| matches!(**arg, "--auto" | "-a" | "--admin"))?;
            Some(format!("`gh pr merge {flag}`"))
        })
}

/// Whether a step opens a pull request: `gh pr create` or one of `OPENING_ACTIONS`.
fn opens_pull_request(step: &common::Step) -> bool {
    OPENING_ACTIONS
        .iter()
        .any(|action| step.uses_action(action))
        || step.run().is_some_and(|script| {
            shell::commands(script)
                .iter()
                .filter_map(|command| shell::program(&command.words))
                .any(|program| program.name == "gh" && matches!(program.args, ["pr", "create", ..]))
        })
}

/// Whether the job or one of its steps has an `if` that names the pull request's author.
fn checks_author(job: &common::Job, event: &str) -> bool {
    let holds = |condition: &Value| {
        condition.as_str().is_some_and(|text| {
            trigger_actor::checks_author(&expression::strip_delimiters(text), event)
        })
    };
    job.get("if").is_some_and(holds)
        || common::steps(job)
            .iter()
            .any(|step| step.value.get("if").is_some_and(holds))
}

/// Whether a condition of the job or of a step reads an output of a `dependabot/fetch-metadata` step.
/// That action sets its outputs only for a pull request that Dependabot opened, so a condition on
/// them holds only for Dependabot's pull requests.
/// https://github.com/dependabot/fetch-metadata/blob/c26ac18a957ab6ad103be488bafcca0f9c222a18/README.md#L96
fn reads_dependabot_outputs(job: &common::Job) -> bool {
    let steps = common::steps(job);
    let ids: Vec<&str> = steps
        .iter()
        .filter(|step| step.uses_action("dependabot/fetch-metadata"))
        .filter_map(|step| step.value.get("id")?.as_str())
        .collect();
    steps
        .iter()
        .filter_map(|step| step.value.get("if"))
        .chain(job.get("if"))
        .filter_map(Value::as_str)
        .any(|text| {
            let text = expression::strip_delimiters(text);
            ids.iter()
                .any(|id| text.contains(&format!("steps.{id}.outputs")))
        })
}

pub fn detect(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let jobs = common::jobs(workflow);
    let mut findings = Vec::new();
    for job in &jobs {
        let steps = common::steps(job);
        let Some(merge) = steps.iter().find_map(merge_of) else {
            continue;
        };
        if steps.iter().any(opens_pull_request) {
            continue;
        }
        let events: Vec<&str> = common::triggers(workflow)
            .iter()
            .map(|trigger| trigger.name)
            .filter(|event| !MAINTAINER_EVENTS.contains(event))
            .filter(|event| !trigger_actor::excludes_event(job, event))
            .collect();
        let guarded = reads_dependabot_outputs(job)
            || events.iter().all(|event| {
                trigger_actor::starter_checked(&jobs, job, event) || checks_author(job, event)
            });
        if !guarded {
            findings.push(common::finding(
                workflow,
                &RULE,
                job.route.clone(),
                job.location(),
                format!("job merges pull requests with {merge} and no check of who opened them"),
            )?);
        }
    }
    Ok(findings)
}
