//! Jobs that merge pull requests with `gh pr merge --auto` or `--admin`, or with an action that merges them,
//! when nothing shows who opened the pull request. OWASP asks to apply auto-merge rules to the minimal set of
//! contexts (OWASP CICD-SEC-01 at 74b2c790d5512998f232480dde61d4d42fa692ae, line 41). `--auto` merges after the
//! requirements are met, and `--admin` merges without them (cli/cli `pkg/cmd/pr/merge/merge.go` at
//! 3d5a9e355a837f2f5ee78d7484c118cc1342ad1a, lines 174 and 182).

use yaml_serde::Value;
use yamlpath::Route;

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

/// The action whose documentation says that it enables auto-merge on a pull request
/// (peter-evans/enable-pull-request-automerge at dc1e82b3aec8baef67bbcaee0ede17f4009a8185, README line 5).
const ENABLE_ACTION: &str = "peter-evans/enable-pull-request-automerge";
/// The action that merges pull requests, and reads `MERGE_LABELS` for the labels they need
/// (pascalgn/automerge-action at 7961b8b5eec56cc088c140b56d864285eabd3f67, README lines 81 and 94).
const MERGE_ACTION: &str = "pascalgn/automerge-action";

/// Actions whose documentation says that they open a pull request, so the job merges its own.
const OPENING_ACTIONS: &[&str] = &["peter-evans/create-pull-request"];

/// Events that someone with write access or a workflow starts, which this rule does not report: a
/// maintainer runs `workflow_dispatch` by hand, a `schedule` merges what the repository chose, `push` needs
/// write access, and a `workflow_call` is guarded in its caller, which the file does not show.
const TRUSTED_EVENTS: &[&str] = &["workflow_dispatch", "schedule", "push", "workflow_call"];

/// The author of the pull request, the person whose push or review started the event, and their roles.
const AUTHOR_CONTEXTS: &[&str] = &[
    "github.event.pull_request.user.login",
    "github.event.pull_request.author_association",
    "github.event.issue.user.login",
    "github.event.issue.author_association",
    "github.event.review.user.login",
    "github.event.review.author_association",
    "github.event.workflow_run.actor.login",
    "github.event.workflow_run.triggering_actor.login",
];

/// Text that a script, an action, or an `outputs` value has when it reads who opened the pull request or
/// its labels.
const PERSON_TEXTS: &[&str] = &[
    "github.actor",
    "github.triggering_actor",
    "user.login",
    "author.login",
    "author_association",
    "/labels",
    "dependabot",
];

/// Labels that the event or the pull request names. Only someone with triage access can apply a label
/// (GitHub's repository roles, repository-roles.yml at 3307f9dad9f9392d39c84fdb612f0c4046bbcc41, lines 62-63).
const LABEL: &[&str] = &[
    "github.event.label.name",
    "github.event.pull_request.labels",
];

/// Whether an operand compares one person with a value: a name, or a value that the file does not show, such
/// as `vars.BOT` or `github.repository_owner`. An operand that compares two people with each other, as in
/// `github.actor == github.event.pull_request.user.login`, names nobody.
fn names_person(operand: &str) -> bool {
    let operand = trigger_actor::compact(operand);
    let people = trigger_actor::ACTOR_CONTEXTS
        .iter()
        .chain(AUTHOR_CONTEXTS)
        .filter(|context| operand.contains(**context))
        .count();
    people == 1
        && !operand.contains('!')
        && (operand.contains("==") || operand.contains("contains("))
}

/// Whether an operand names a person, a label, or a head repository that is this one. An outsider cannot
/// satisfy any of them, so a job that checks one of them is not reported. A test of `github.head_ref`
/// proves nothing about who opened the pull request, so it does not count.
fn outsider_excluded(operand: &str) -> bool {
    names_person(operand)
        || trigger_actor::names_actor(operand, LABEL)
        || matches!(
            trigger_actor::compact(operand).as_str(),
            "github.event.pull_request.head.repo.full_name==github.repository"
                | "github.repository==github.event.pull_request.head.repo.full_name"
                | "github.event.pull_request.head.repo.fork==false"
                | "!github.event.pull_request.head.repo.fork"
        )
}

/// Whether a condition of the merge reads a result of an earlier step or job, and the job or one of its
/// gates reads who opened the pull request. The rule does not follow the value through a script, so it
/// takes this as a check.
fn decided_by_result(job: &common::Job, merge: &common::Step, gates: &[&common::Job]) -> bool {
    let conditional = [job.get("if"), merge.value.get("if")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|text| text.contains(".outputs.") || text.contains("env."));
    conditional
        && std::iter::once(job)
            .chain(gates.iter().copied())
            .any(|job| {
                let mut reads = false;
                common::strings(job.value, &Route::default(), &mut |_, text| {
                    let text = text.to_ascii_lowercase();
                    reads |= PERSON_TEXTS.iter().any(|person| text.contains(person));
                });
                reads
            })
}

/// Whether a value of `env` is a literal `true`, which turns a guard off.
fn literal_true(value: Option<&Value>) -> bool {
    value.is_some_and(|value| {
        value.as_bool() == Some(true)
            || value
                .as_str()
                .is_some_and(|text| text.eq_ignore_ascii_case("true"))
    })
}

/// Whether a step of `dependabot/fetch-metadata` makes the job stop for a pull request that Dependabot did
/// not open. The action fails with "PR is not from Dependabot, nothing to do."
/// (dependabot/fetch-metadata `src/main.ts` at c26ac18a957ab6ad103be488bafcca0f9c222a18, line 47), unless
/// `skip-verification` turns the check off (`src/dependabot/verified_commits.ts`, the `getMessage` function).
/// A step with an `if` or `continue-on-error` may be skipped or may not stop the job, so it does not count.
fn fetch_guards(step: &common::Step) -> bool {
    step.uses_action("dependabot/fetch-metadata")
        && step.value.get("if").is_none()
        && !literal_true(step.value.get("continue-on-error"))
        && !literal_true(step.input("skip-verification"))
}

/// The environment value that the job's scopes set for `name`: the step's, then the job's, then the workflow's.
fn env_value<'a>(
    workflow: &'a Workflow,
    job: &common::Job<'a>,
    step: &common::Step<'a>,
    name: &str,
) -> Option<&'a Value> {
    [step.value, job.value, &workflow.value]
        .into_iter()
        .find_map(|scope| scope.get("env")?.get(name))
}

/// Whether a `MERGE_LABELS` value needs no label: an empty string, or only blocking labels
/// (`!wip`). The action's `parseMergeLabels` reads the default `automerge` only when the variable is unset
/// (lib/common.js at 7961b8b5eec56cc088c140b56d864285eabd3f67, line 157). An expression is unknown, so it is not
/// reported.
fn merges_without_labels(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| {
        !text.contains("${{")
            && text
                .split(',')
                .map(str::trim)
                .all(|item| item.is_empty() || item.starts_with('!'))
    })
}

/// The merge a step runs, named for the message, or `None`.
fn merge_of(workflow: &Workflow, job: &common::Job, step: &common::Step) -> Option<String> {
    if step.uses_action(ENABLE_ACTION) {
        return Some(format!("`{ENABLE_ACTION}`"));
    }
    if step.uses_action(MERGE_ACTION) {
        let labels = env_value(workflow, job, step, "MERGE_LABELS");
        return merges_without_labels(labels)
            .then(|| format!("`{MERGE_ACTION}` with no labels required"));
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
                .find(|arg| matches!(**arg, "--auto" | "--admin"))?;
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

/// Whether a condition can run after a failure, so a failed fetch step does not stop the merge.
fn runs_after_failure(condition: Option<&Value>) -> bool {
    condition
        .and_then(Value::as_str)
        .is_some_and(|text| text.contains("always()") || text.contains("failure()"))
}

/// Whether the job itself guards the merge for `event`: a condition that names the author, a label, or
/// the head repository, an actor check, an environment, a permission lookup, or a fetch step before
/// the merge (the steps at indexes below `before`).
fn own_guard(job: &common::Job, event: &str, before: usize, may_fetch: bool) -> bool {
    let steps = common::steps(job);
    let conditions = job
        .get("if")
        .into_iter()
        .chain(steps.iter().filter_map(|step| step.value.get("if")))
        .filter_map(Value::as_str);
    let named = conditions.into_iter().any(|text| {
        trigger_actor::checks_with(
            &expression::strip_delimiters(text),
            event,
            &outsider_excluded,
        )
    });
    let fetched = may_fetch
        && steps
            .iter()
            .enumerate()
            .any(|(index, step)| index < before && fetch_guards(step));
    named || fetched || trigger_actor::checks_job(job, event)
}

pub fn detect(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let jobs = common::jobs(workflow);
    let mut findings = Vec::new();
    for job in &jobs {
        let steps = common::steps(job);
        let Some((index, merge)) = steps
            .iter()
            .enumerate()
            .find_map(|(index, step)| merge_of(workflow, job, step).map(|merge| (index, merge)))
        else {
            continue;
        };
        if steps.iter().any(opens_pull_request) {
            continue;
        }
        let events: Vec<&str> = common::triggers(workflow)
            .iter()
            .map(|trigger| trigger.name)
            .filter(|event| !TRUSTED_EVENTS.contains(event))
            .filter(|event| !trigger_actor::excludes_event(job, event))
            .collect();
        // A fetch step does not stop the merge when a condition runs it after a failure.
        let may_fetch =
            !runs_after_failure(job.get("if")) && !runs_after_failure(steps[index].value.get("if"));
        let gates = trigger_actor::gates(&jobs, job);
        if decided_by_result(job, &steps[index], &gates) {
            continue;
        }
        let guarded = events.iter().all(|event| {
            own_guard(job, event, index, may_fetch)
                || gates
                    .iter()
                    .any(|gate| own_guard(gate, event, usize::MAX, may_fetch))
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
