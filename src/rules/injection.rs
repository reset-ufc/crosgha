use std::collections::{BTreeMap, BTreeSet};

use yaml_serde::Value;
use yamlpath::Route;

use super::common::{self, EXTERNAL_TRIGGERS, PRIVILEGED_TRIGGERS};
use super::expression::{self, Operator};
use super::{ChangeKind, Edit, Finding, ProposedFix, Rule, shell};
use crate::policy::{Persona, Severity};
use crate::workflow::{Kind, Workflow};

// GitHub: untrusted context values expanded into scripts are a script injection risk.
// https://docs.github.com/en/actions/concepts/security/script-injections
pub const SCRIPT_INJECTION: Rule = Rule {
    id: "script-injection",
    summary: "Untrusted event data and composite action inputs must not be expanded into scripts with `${{ }}`.",
    tag: "script-injection",
    severity: Severity::Error,
    persona: Persona::Regular,
    equivalents: &[
        ("zizmor", "template-injection"),
        ("actionlint", "expression"),
        ("ghlint", "ShellScriptInjection"),
        ("ghlint", "JSScriptInjection"),
    ],
    configurable: false,
    relational: false,
};

// TaintAWI (arXiv 2605.07135) Prompt-to-Agent: untrusted event data reaches an agent prompt.
pub const PROMPT_INJECTION: Rule = Rule {
    id: "llm-prompt-injection",
    summary: "AI agent actions must not receive untrusted event data or run on events outsiders trigger.",
    tag: "llm-prompt-injection",
    severity: Severity::Error,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// GitHub Security Lab "pwn request": privileged triggers that check out untrusted code.
// https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/
pub const PWN_REQUEST: Rule = Rule {
    id: "pwn-request",
    summary: "Privileged triggers must not check out or run pull request code.",
    tag: "pwn-request",
    severity: Severity::Error,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// zizmor `dangerous-triggers`: triggers that run with base-repository privileges.
pub const DANGEROUS_TRIGGER: Rule = Rule {
    id: "dangerous-trigger",
    summary: "pull_request_target and workflow_run run with base repository privileges.",
    tag: "dangerous-trigger",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[("zizmor", "dangerous-triggers")],
    configurable: false,
    relational: false,
};

// actionlint `if-cond` constant conditions, zizmor `unsound-condition` and `bot-conditions`.
// GitHub evaluates `if` as an expression only when `${{ }}` wraps the whole value:
// https://docs.github.com/en/actions/reference/workflows-and-actions/expressions
pub const UNSAFE_IF: Rule = Rule {
    id: "unsafe-if-condition",
    summary: "Conditions must not be constant, always true, or based on spoofable bot names.",
    tag: "unsafe-if-condition",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[
        ("zizmor", "bot-conditions"),
        ("zizmor", "unsound-condition"),
        ("actionlint", "if-cond"),
        ("ghlint", "DoubleCurlyIf"),
    ],
    configurable: false,
    relational: false,
};

// CodeQL `actions/artifact-poisoning`: artifacts from another run extracted into the workspace.
pub const ARTIFACT_POISONING: Rule = Rule {
    id: "artifact-poisoning",
    summary: "Artifacts from other runs must not be extracted into the workspace.",
    tag: "artifact-poisoning",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// GitHub dependency caching docs (write-capable `cache-mode` on low-trust triggers) and
// zizmor `cache-poisoning` (caches restored into release builds).
// https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#bypassing-the-default-untrusted-trigger-cache-restriction
pub const CACHE_POISONING: Rule = Rule {
    id: "cache-poisoning",
    summary: "Caches must not be writable from low-trust triggers or restored into release builds.",
    tag: "cache-poisoning",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "cache-poisoning")],
    configurable: false,
    relational: false,
};

// zizmor `obfuscation`: paths and expressions written to hide what they do.
pub const OBFUSCATION: Rule = Rule {
    id: "obfuscation",
    summary: "`uses` paths and expressions must not hide what they reference.",
    tag: "obfuscation",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[("zizmor", "obfuscation")],
    configurable: false,
    relational: false,
};

/// The scripts of `step` that GitHub runs as code: its `run`, and the `script` of github-script.
fn script_sinks<'a>(
    step: &common::Step<'a>,
) -> Vec<(Route<'static>, &'a str, &'static [&'static str])> {
    let mut sinks: Vec<(Route<'static>, &'a str, &'static [&'static str])> = Vec::new();
    if let Some(script) = step.run() {
        sinks.push((step.key("run"), script, &["ShellScriptInjection"]));
    }
    if step.uses_action("actions/github-script")
        && let Some(script) = step.input_str("script")
    {
        sinks.push((
            step.key("with").with_key("script"),
            script,
            &["JSScriptInjection"],
        ));
    }
    sinks
}

pub fn script_injection(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            for (route, script, concepts) in script_sinks(&step) {
                let mut untrusted = expression::untrusted_in_text(script);
                if workflow.kind == Kind::Action {
                    untrusted.extend(expression::input_reads(script));
                }
                if let Some(context) = untrusted.first() {
                    let mut finding = common::finding(
                        workflow,
                        &SCRIPT_INJECTION,
                        route,
                        step.location.clone(),
                        format!("untrusted `{context}` expands into a script"),
                    )?;
                    finding.concepts = concepts;
                    findings.push(finding);
                }
            }
        }
    }
    Ok(findings)
}

// OWASP asks to sanitize contexts in `run` even when they look safe, and OpenSSF asks to sanitize
// the manual inputs of trusted collaborators. zizmor's pedantic and auditor personas flag all
// expansions in code contexts: https://github.com/zizmorcore/zizmor/blob/cb7d0e4035c43ead75fef24cd84e40cf7c92422f/docs/audits.md#template-injection
// https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L187
// https://github.com/ossf/security-baseline/blob/67734b36f91086e3ef187e4e08ee926b5d1c3ac8/baseline/OSPS-BR.yaml#L59
pub const WORKFLOW_INPUT_INJECTION: Rule = Rule {
    id: "workflow-input-injection",
    summary: "String inputs of workflow_dispatch and workflow_call must not be expanded into scripts with `${{ }}`.",
    tag: "script-injection",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// Input names of `on.workflow_dispatch.inputs` and `on.workflow_call.inputs`, lowercased, each with
/// whether every declaration of it is `type: string`. A `workflow_dispatch` input with no `type` is a
/// string, as GitHub's parser defaults it
/// (https://github.com/actions/languageservices/blob/4043eda158e16579cc5fb1b0b07a4bce2a76f0b5/workflow-parser/src/model/converter/workflow-dispatch.ts#L46).
/// A `workflow_call` input needs a `type`, so one without it is left to schema checks.
fn string_inputs(workflow: &Workflow) -> BTreeMap<String, bool> {
    let mut inputs: BTreeMap<String, bool> = BTreeMap::new();
    for trigger in common::triggers(workflow) {
        if !matches!(trigger.name, "workflow_dispatch" | "workflow_call") {
            continue;
        }
        let declared = trigger
            .config
            .and_then(|config| config.get("inputs"))
            .and_then(Value::as_mapping);
        for (name, declaration) in declared.into_iter().flatten() {
            let Some(name) = name.as_str() else {
                continue;
            };
            let string = match declaration.get("type").and_then(Value::as_str) {
                Some(kind) => kind == "string",
                None => trigger.name == "workflow_dispatch",
            };
            inputs
                .entry(name.to_ascii_lowercase())
                .and_modify(|all| *all &= string)
                .or_insert(string);
        }
    }
    inputs
}

/// The string input that `expression` yields, if any. Only an `||` operand that is exactly one read
/// counts: a comparison, `!`, or `&&` returns a boolean or another value. The read may also name the
/// input through `github.event.inputs`.
// ponytail: `format('{0}', inputs.v)` passes the text through too and is missed; follow the
// functions that return their argument once a real workflow shows one.
fn string_input(expression: &str, inputs: &BTreeMap<String, bool>) -> Option<String> {
    if !expression::untrusted_contexts(expression).is_empty() {
        return None;
    }
    expression::fallbacks(expression)
        .into_iter()
        .find_map(|operand| {
            let name = expression::bare_read(operand, "inputs")
                .or_else(|| expression::bare_read(operand, "github.event.inputs"))?;
            (inputs.get(&name) == Some(&true)).then_some(name)
        })
}

/// Reports a `${{ }}` that expands a string input into a `run` or github-script step. Untrusted
/// contexts are left to `script-injection`, so one expression is never reported twice.
pub fn workflow_input_injection(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let inputs = string_inputs(workflow);
    let mut findings = Vec::new();
    if !inputs.values().any(|string| *string) {
        return Ok(findings);
    }
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            for (route, script, concepts) in script_sinks(&step) {
                let found = expression::expressions(script)
                    .into_iter()
                    .find_map(|expression| string_input(expression, &inputs));
                if let Some(name) = found {
                    let mut finding = common::finding(
                        workflow,
                        &WORKFLOW_INPUT_INJECTION,
                        route,
                        step.location.clone(),
                        format!("workflow input `{name}` expands into a script"),
                    )?;
                    finding.concepts = concepts;
                    findings.push(finding);
                }
            }
        }
    }
    Ok(findings)
}

// ponytail: Known agent actions only; add a marketplace-category lookup when
// new agent actions appear faster than this list is maintained.
const AGENT_ACTIONS: &[&str] = &[
    "anthropics/claude-code-action",
    "anthropics/claude-code-base-action",
    "openai/codex-action",
    "google-github-actions/run-gemini-cli",
    "actions/ai-inference",
];

pub fn prompt_injection(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let external = common::has_trigger(workflow, EXTERNAL_TRIGGERS);
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            if !AGENT_ACTIONS.iter().any(|action| step.uses_action(action)) {
                continue;
            }
            let mut tainted = false;
            if let Some(inputs) = step.value.get("with") {
                common::strings(inputs, &Route::default(), &mut |_, text| {
                    tainted |= !expression::untrusted_in_text(text).is_empty();
                });
            }
            if external || tainted {
                findings.push(common::finding(
                    workflow,
                    &PROMPT_INJECTION,
                    step.key("uses"),
                    step.location.clone(),
                    if tainted {
                        "untrusted event data reaches an agent prompt"
                    } else {
                        "agent runs on an event that outsiders can trigger"
                    },
                )?);
            }
        }
    }
    Ok(findings)
}

/// References to the pull request's code: its head (in the fork), the merge commit GitHub
/// builds from it, or the run's head for `workflow_run`.
const HEAD_REFS: &[&str] = &[
    "github.event.pull_request.head.",
    "github.event.pull_request.merge_commit_sha",
    "github.head_ref",
    "refs/pull/",
    "github.event.workflow_run.head_",
];

/// The same for `issue_comment`. The other `HEAD_REFS` are empty there, so a checkout of them takes
/// the default branch: `head_ref` "is only available when the event that triggers a workflow run is
/// either `pull_request` or `pull_request_target`", and the payload has no pull request object.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#github-context
const COMMENT_HEAD_REFS: &[&str] = &["refs/pull/"];

/// Whether a step checks out or fetches the pull request's code, which the author controls.
/// Any ref of the fork repository counts, so `repository` alone is enough. `heads` are compared as
/// `untrusted_contexts` reads context paths: lowercased, with index syntax made dotted.
fn checks_out_head(step: &common::Step, heads: &[&str]) -> bool {
    let mentions_head = |text: &str| {
        let text = expression::dotted(&text.to_ascii_lowercase());
        heads.iter().any(|head| text.contains(head))
    };
    let checkout = step
        .uses()
        .is_some_and(|uses| uses.to_ascii_lowercase().starts_with("actions/checkout@"))
        && ["ref", "repository"]
            .iter()
            .any(|input| step.input_str(input).is_some_and(mentions_head));
    let fetch = step.run().is_some_and(|script| {
        shell::commands(script)
            .iter()
            .filter_map(|command| shell::program(&command.words))
            .any(|program| {
                let gh_checkout =
                    program.name == "gh" && program.args.starts_with(&["pr", "checkout"]);
                let git_fetch =
                    shell::git_subcommand(&program).is_some_and(|(subcommand, args)| {
                        let args = args.join(" ");
                        ["fetch", "pull", "clone", "checkout", "switch"].contains(&subcommand)
                            && (args.contains("pull/") || mentions_head(&args))
                    });
                gh_checkout || git_fetch
            })
    });
    checkout || fetch
}

// `issue_comment` is as exposed when it runs pull request code, whoever commented: "vulnerable in
// the same way", and the pull request can change after the comment.
// https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
pub fn pwn_request(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let heads = if common::has_trigger(workflow, PRIVILEGED_TRIGGERS) {
        HEAD_REFS
    } else if common::has_trigger(workflow, &["issue_comment"]) {
        COMMENT_HEAD_REFS
    } else {
        return Ok(Vec::new());
    };
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            if checks_out_head(&step, heads) {
                findings.push(common::finding(
                    workflow,
                    &PWN_REQUEST,
                    step.anchor(),
                    step.location.clone(),
                    "privileged trigger checks out untrusted pull request code",
                )?);
            }
        }
    }
    Ok(findings)
}

pub fn dangerous_trigger(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    common::triggers(workflow)
        .into_iter()
        .filter(|trigger| PRIVILEGED_TRIGGERS.contains(&trigger.name))
        .map(|trigger| {
            common::finding(
                workflow,
                &DANGEROUS_TRIGGER,
                trigger.route,
                "workflow",
                format!("`{}` runs with base repository privileges", trigger.name),
            )
        })
        .collect()
}

pub fn unsafe_if(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for condition in common::conditions(workflow) {
        let mut fix = None;
        let problem: Option<(String, &[&str])> = match condition.value {
            Value::Bool(value) => Some((format!("condition is always {value}"), &["if-cond"])),
            Value::String(text) if text.contains("${{") && !expression::single(text) => {
                fix = merge_fix(workflow, &condition.route, text);
                Some((
                    "text around `${{ }}` makes the condition always true".to_owned(),
                    &["unsound-condition", "DoubleCurlyIf"],
                ))
            }
            Value::String(text) if trusts_bot_actor(text) => Some((
                "actor name checks can be spoofed by a bot-triggered event".to_owned(),
                &["bot-conditions"],
            )),
            _ => None,
        };
        if let Some((message, concepts)) = problem {
            let mut finding = common::finding(
                workflow,
                &UNSAFE_IF,
                condition.route,
                condition.location,
                message,
            )?;
            finding.concepts = concepts;
            finding.fix = fix;
            findings.push(finding);
        }
    }
    Ok(findings)
}

/// Rewrites the mixed condition `value` at `route` into one `${{ }}`
/// (`expression::merge_segments`), keeping the scalar's style and its header comment. A block scalar gets the strip indicator
/// (`|-`, `>-`), since the line break that YAML keeps at its end is text after `}}`. A quoted
/// scalar is written again from its value, so only one that fits on one line is fixed.
fn merge_fix(workflow: &Workflow, route: &Route<'static>, value: &str) -> Option<ProposedFix> {
    let source = common::own_scalar(workflow, route)?;
    // A plain or block scalar holds `value` as written, up to indentation and line folding.
    let same_words = |text: &str| text.split_whitespace().eq(value.split_whitespace());
    let text = match source.chars().next()? {
        style @ ('|' | '>') => {
            let (header, content) = source.split_once('\n')?;
            let comment = header[1..].trim_start_matches(['+', '-']);
            // An indentation indicator would also set the indentation of the rewritten lines.
            if (!comment.trim().is_empty() && !comment.starts_with([' ', '\t']))
                || !same_words(content)
            {
                return None;
            }
            format!(
                "{style}-{comment}\n{}",
                expression::merge_segments(content)?
            )
        }
        quote @ ('\'' | '"') if !source.contains('\n') => {
            let unwrapped = expression::merge_segments(value)?;
            let unwrapped = unwrapped.trim();
            if unwrapped.contains(char::is_control) {
                return None;
            }
            match quote {
                '\'' => format!("'{}'", unwrapped.replace('\'', "''")),
                _ => format!(
                    "\"{}\"",
                    unwrapped.replace('\\', "\\\\").replace('"', "\\\"")
                ),
            }
        }
        '\'' | '"' => return None,
        _ if same_words(source) => expression::merge_segments(source)?,
        _ => return None,
    };
    Some(ProposedFix {
        edit: Edit::Scalar(text),
        changed_route: route.clone(),
        change: ChangeKind::Replace,
    })
}

/// Whether `condition` runs something because the actor is a bot: `==`, `contains`,
/// `startsWith`, or `endsWith` matching `github.actor` or `github.triggering_actor` with a
/// `[bot]` name. A spoofed actor fails a `!=` or negated check, which only skips the work.
fn trusts_bot_actor(condition: &str) -> bool {
    let text = expression::dotted(&condition.to_ascii_lowercase());
    expression::context_paths(&text)
        .into_iter()
        .filter(|&(start, end)| {
            matches!(
                &text[start..end],
                "github.actor" | "github.triggering_actor"
            )
        })
        .any(|(start, end)| {
            let test = expression::test(&text, start, end);
            !test.negated
                && match test.operator {
                    Operator::Equals(operand) => operand.contains("[bot]"),
                    Operator::Differs(_) => false,
                    Operator::Truthy => {
                        expression::enclosing_call(&text, start).is_some_and(|(name, call)| {
                            ["contains", "startswith", "endswith"].contains(&name)
                                && call.contains("[bot]")
                        })
                    }
                }
        })
}

pub fn artifact_poisoning(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    if !common::has_trigger(workflow, &["workflow_run"]) {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            let cross_run = (step.uses_action("actions/download-artifact")
                && step.input("run-id").is_some())
                || step.uses_action("dawidd6/action-download-artifact");
            let outside_workspace = step.input_str("path").is_some_and(|path| {
                let path = path.replace(' ', "");
                path.starts_with("${{runner.temp}}") || path.starts_with("/tmp")
            });
            if cross_run && !outside_workspace {
                findings.push(common::finding(
                    workflow,
                    &ARTIFACT_POISONING,
                    step.key("uses"),
                    step.location.clone(),
                    "artifact from another run is extracted into the workspace",
                )?);
            }
        }
    }
    Ok(findings)
}

/// Triggers that may write caches in the default branch scope; `pull_request` caches are
/// scoped to the merge ref. `workflow_call` inherits its caller's trust.
const CACHE_TRUSTED_TRIGGERS: &[&str] = &[
    "push",
    "workflow_dispatch",
    "repository_dispatch",
    "delete",
    "registry_package",
    "page_build",
    "schedule",
    "pull_request",
    "workflow_call",
];

pub fn cache_poisoning(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let triggers = common::triggers(workflow);
    let mut findings = Vec::new();

    let low_trust = triggers
        .iter()
        .any(|trigger| !CACHE_TRUSTED_TRIGGERS.contains(&trigger.name));
    if low_trust {
        let mut scopes = vec![(Route::default(), "workflow".to_owned(), &workflow.value)];
        for job in common::jobs(workflow) {
            scopes.push((job.route.clone(), job.location(), job.value));
        }
        for (route, location, scope) in scopes {
            if let Some(mode @ ("write" | "write-only")) =
                scope.get("cache-mode").and_then(Value::as_str)
            {
                findings.push(common::finding(
                    workflow,
                    &CACHE_POISONING,
                    route.with_key("cache-mode"),
                    location,
                    format!("`cache-mode: {mode}` lets a low-trust trigger write caches"),
                )?);
            }
        }
        // Without an explicit cap on the caller, a called workflow may request `write`:
        // https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#cache-access-in-reusable-workflows
        // Only outsider triggers count; maintainer-only ones such as `release` would be noise.
        if common::has_trigger(workflow, EXTERNAL_TRIGGERS)
            && workflow.value.get("cache-mode").is_none()
        {
            for job in common::jobs(workflow) {
                if job.get("uses").is_some() && job.get("cache-mode").is_none() {
                    findings.push(common::finding(
                        workflow,
                        &CACHE_POISONING,
                        job.route.with_key("uses"),
                        job.location(),
                        "called workflow can request cache writes on a low-trust trigger; set `cache-mode: read`",
                    )?);
                }
            }
        }
    }

    // A privileged run shares the base branch's cache scope, so a cache saved after the pull
    // request's code ran is restored by later trusted runs:
    // https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#restrictions-for-accessing-a-cache
    if common::has_trigger(workflow, PRIVILEGED_TRIGGERS) {
        for job in common::jobs(workflow) {
            let steps = common::steps(&job);
            let Some(checkout) = steps
                .iter()
                .position(|step| checks_out_head(step, HEAD_REFS))
            else {
                continue;
            };
            let saves = steps
                .iter()
                .enumerate()
                .filter(|(index, step)| saves_cache(workflow, step, *index > checkout));
            for (_, step) in saves {
                findings.push(common::finding(
                    workflow,
                    &CACHE_POISONING,
                    step.key("uses"),
                    step.location.clone(),
                    "cache saved after pull request code ran on a privileged trigger reaches the base branch",
                )?);
            }
        }
    }

    // Caches hold what the job saved, and anyone with read access to the cache can read it, so
    // a tool's login file must stay out of the cache path (GitHub's dependency caching note).
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            if let Some(file) = credential_cached(&step) {
                findings.push(common::finding(
                    workflow,
                    &CACHE_POISONING,
                    step.key("uses"),
                    step.location.clone(),
                    format!("cache path covers the login file `{file}`, and anyone with read access can read the cache"),
                )?);
            }
        }
    }

    let release = triggers.iter().any(|trigger| {
        trigger.name == "release"
            || (trigger.name == "push"
                && trigger
                    .config
                    .is_some_and(|config| config.get("tags").is_some()))
    });
    if release {
        for job in common::jobs(workflow) {
            for step in common::steps(&job) {
                if uses_cache(workflow, &step) {
                    findings.push(common::finding(
                        workflow,
                        &CACHE_POISONING,
                        step.key("uses"),
                        step.location.clone(),
                        "release build restores a cache that other runs can write",
                    )?);
                }
            }
        }
    }
    Ok(findings)
}

/// Whether the step writes a cache once the job has run. `actions/cache` and the setup actions
/// save in their `post` step at the end of the job (action.yml of each); `actions/cache/save`
/// saves where it stands, and `actions/cache/restore` never saves.
fn saves_cache(workflow: &Workflow, step: &common::Step, after_checkout: bool) -> bool {
    let name = step
        .uses()
        .map(|uses| uses.split('@').next().unwrap_or("").to_ascii_lowercase());
    match name.as_deref() {
        Some("actions/cache/save") => after_checkout,
        Some("actions/cache/restore") => false,
        // From v5, setup-node also caches when package.json has a `packageManager` field unless
        // `package-manager-cache` is false (action.yml and README at v5.0.0, commit
        // a0853c24544627f65ddf259abe73b1d18a591444). The checked-out pull request controls that
        // file, so any setup-node from v5 may save.
        Some("actions/setup-node") => {
            let before_v5 = common::action_major(workflow, step).is_some_and(|major| major < 5);
            let automatic = !before_v5
                && step
                    .input("package-manager-cache")
                    .and_then(common::input_bool)
                    != Some(false);
            automatic || uses_cache(workflow, step)
        }
        _ => uses_cache(workflow, step),
    }
}

fn uses_cache(workflow: &Workflow, step: &common::Step) -> bool {
    let Some(uses) = step.uses() else {
        return false;
    };
    let name = uses.split('@').next().unwrap_or("").to_ascii_lowercase();
    let cache_input = step.input("cache");
    let disabled = |value: Option<&Value>| {
        value.is_some_and(|value| {
            common::input_bool(value) == Some(false) || value.as_str() == Some("")
        })
    };
    match name.as_str() {
        "actions/cache" | "actions/cache/restore" => true,
        // setup-go's `cache` defaults to true from v4 and to false before (action.yml of each tag).
        "actions/setup-go" => {
            let before_v4 = common::action_major(workflow, step).is_some_and(|major| major < 4);
            if before_v4 {
                cache_input.is_some() && !disabled(cache_input)
            } else {
                !disabled(cache_input)
            }
        }
        // setup-uv's `enable-cache` defaults to false before v5, then to `auto`, which from v10 skips
        // release, tag push, pull_request_target, and workflow_run runs (action.yml of each tag).
        "astral-sh/setup-uv" => match step.input("enable-cache") {
            Some(value @ (Value::Bool(_) | Value::String(_))) if value.as_str() != Some("auto") => {
                common::input_bool(value) == Some(true)
            }
            _ => common::action_major(workflow, step).is_some_and(|major| (5..10).contains(&major)),
        },
        "actions/setup-node"
        | "actions/setup-python"
        | "actions/setup-java"
        | "actions/setup-dotnet" => cache_input.is_some() && !disabled(cache_input),
        _ => false,
    }
}

/// Login files that tools write under the home directory, each from the page that documents it:
/// Docker `~/.docker/config.json`, where `docker login` stores credentials unless a credential
/// store is set (https://github.com/docker/cli/blob/f48774a628a65f8694836d17831a51b97b740f74/docs/reference/commandline/docker.md);
/// npm `~/.npmrc`, with `_authToken` (https://github.com/npm/cli/blob/7acc37758c66bd6c7fb04d80e21b61c2e886a71a/docs/lib/content/configuring-npm/npmrc.md);
/// PyPI `~/.pypirc` (https://github.com/pypa/packaging.python.org/blob/f4cfd2a4dabecadc445504a37c2a9c40b619be7a/source/specifications/pypirc.rst);
/// Cargo `~/.cargo/credentials.toml`, and the `credentials` file cargo still reads; `~/.cargo` is
/// `$CARGO_HOME` by default (https://github.com/rust-lang/cargo/blob/05ed604f24df8f0c1965e94fb53dc3522869612b/doc/book/src/reference/config.md#credentials
/// and https://github.com/rust-lang/cargo/blob/05ed604f24df8f0c1965e94fb53dc3522869612b/doc/book/src/guide/cargo-home.md);
/// git `~/.git-credentials`, and `~/.config/git/credentials` when `XDG_CONFIG_HOME` is unset
/// (https://github.com/git/git/blob/dec13ab65fd1479d0d70a320aeac692fd289dcf2/Documentation/git-credential-store.adoc).
const CREDENTIAL_FILES: &[&str] = &[
    "~/.docker/config.json",
    "~/.npmrc",
    "~/.pypirc",
    "~/.cargo/credentials.toml",
    "~/.cargo/credentials",
    "~/.git-credentials",
    "~/.config/git/credentials",
];

/// The first credential file that `step` saves to a cache. `actions/cache` and `actions/cache/save`
/// save their `path` input (https://github.com/actions/cache/blob/3edfce9056124e459a23f683a21433670d47daca/README.md).
fn credential_cached(step: &common::Step) -> Option<&'static str> {
    let uses = step.uses()?;
    let name = uses.split('@').next().unwrap_or("").to_ascii_lowercase();
    if !matches!(name.as_str(), "actions/cache" | "actions/cache/save") {
        return None;
    }
    cached_credential(step.input_str("path")?)
}

/// The credential file that the `path` input caches, if any. Only `~/` paths are checked. Glob
/// patterns are not expanded, and a `!` glob cannot be evaluated, so it suppresses the report. As in
/// `@actions/glob` (`match` in `internal-pattern-helper.ts`, at
/// https://github.com/actions/toolkit/blob/01538f29fbbf970ef8b044790b8c4f5139406db2/packages/glob/src/internal-pattern-helper.ts),
/// a `!` line clears what the lines above it matched, and a later line can match again.
fn cached_credential(path: &str) -> Option<&'static str> {
    CREDENTIAL_FILES.iter().copied().find(|&file| {
        let mut cached = false;
        for line in path.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let (negate, pattern) = match line.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            let pattern = pattern.trim_end_matches('/');
            if pattern != "~" && !pattern.starts_with("~/") {
                continue;
            }
            if pattern.contains(['*', '?', '[']) {
                if negate {
                    return false;
                }
                continue;
            }
            let covers = file == pattern
                || file
                    .strip_prefix(pattern)
                    .is_some_and(|rest| rest.starts_with('/'));
            if covers {
                cached = !negate;
            }
        }
        cached
    })
}

pub fn obfuscation(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for (route, location, uses) in common::all_uses(workflow) {
        let name = uses.rsplit_once('@').map_or(uses, |(name, _)| name);
        let odd_path = name.contains("//")
            || name
                .split('/')
                .any(|segment| segment == "." || segment == "..")
            || name.ends_with('/');
        let local_or_image = ["./", "$/", "docker://"]
            .iter()
            .any(|prefix| uses.starts_with(prefix));
        if odd_path && !local_or_image {
            findings.push(common::finding(
                workflow,
                &OBFUSCATION,
                route,
                location,
                "`uses` path contains redundant segments",
            )?);
        }
    }

    let mut routes = BTreeSet::new();
    let mut flagged = Vec::new();
    common::strings(&workflow.value, &Route::default(), &mut |route, text| {
        let obfuscated = expression::expressions(text)
            .into_iter()
            .any(|expression| is_string_literal(expression) || expression.contains("github["));
        if obfuscated && routes.insert(format!("{route:?}")) {
            flagged.push(route.clone());
        }
    });
    for route in flagged {
        findings.push(common::finding(
            workflow,
            &OBFUSCATION,
            route,
            workflow.kind.noun(),
            "expression hides a literal or a context path",
        )?);
    }
    Ok(findings)
}

fn is_string_literal(expression: &str) -> bool {
    expression.len() >= 2
        && expression.starts_with('\'')
        && expression.ends_with('\'')
        && !expression[1..expression.len() - 1].contains('\'')
}
