use std::collections::{BTreeMap, BTreeSet};

use yaml_serde::{Mapping, Value};
use yamlpath::Route;

use super::common::{self, EXTERNAL_TRIGGERS};
use super::{Finding, Rule, expression, runner, shell, syntax_limits};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

// GitHub recommends granting GITHUB_TOKEN the least access each job needs:
// https://docs.github.com/en/actions/reference/security/secure-use#using-secrets
// GHAST PERM-1 flags permissions declared only at the workflow level.
pub const EXCESSIVE: Rule = Rule {
    id: "excessive-permissions",
    summary: "GITHUB_TOKEN must not get read-all, write-all, or workflow-level write scopes that several jobs inherit.",
    tag: "excessive-permissions",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "excessive-permissions")],
    configurable: false,
    relational: false,
};

// ghlint `ExplicitJobPermissions` (`ExplicitJobPermissionsRule.kt` at
// 74115a437cfa161c2fd2d72fc2ebcd83ac514b80): declare `permissions` on each job only, so every job
// gets the least access it needs.
// https://github.com/TWiStErRob/net.twisterrob.ghlint/blob/74115a437cfa161c2fd2d72fc2ebcd83ac514b80/modules/ghlint-rules/src/main/kotlin/net/twisterrob/ghlint/rules/ExplicitJobPermissionsRule.kt
// GitHub documents workflow-level permissions as valid, so the rule stays at `auditor`.
pub const WORKFLOW_LEVEL: Rule = Rule {
    id: "workflow-level-permissions",
    summary: "Each job should declare its own `permissions` instead of sharing a workflow-level block.",
    tag: "excessive-permissions",
    severity: Severity::Note,
    persona: Persona::Auditor,
    equivalents: &[("ghlint", "ExplicitJobPermissions")],
    configurable: false,
    relational: false,
};

// Docker's `container create` reference lists `--privileged` as a `bool` that gives extended
// privileges, and its `run` reference says it gives access to all devices on the host:
// https://github.com/docker/cli/blob/f48774a628a65f8694836d17831a51b97b740f74/docs/reference/commandline/create.md#L87
// https://github.com/docker/cli/blob/f48774a628a65f8694836d17831a51b97b740f74/docs/reference/run.md#L746-L747
// OWASP asks not to run steps in a `--privileged` container (line 68):
// https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/CI_CD_Security_Cheat_Sheet.md?plain=1#L68
// Docker-in-Docker needs `--privileged`, so the rule stays in `auditor`:
// https://github.com/docker-library/docs/blob/10036889f039c7f58e510790e7ce614cc533f160/docker/README.md?plain=1#L114
// The tag is the closest in the taxonomy: no tag covers container privileges.
pub const PRIVILEGED: Rule = Rule {
    id: "privileged-container",
    summary: "Containers should not run with `--privileged` in `options`, which gives them every capability and host device.",
    tag: "excessive-permissions",
    severity: Severity::Warning,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// ghalint 005 (workflow-level secrets in env) and zizmor `overprovisioned-secrets`
// (`toJSON(secrets)`, dynamic `secrets[...]`).
pub const SECRETS_EXPOSURE: Rule = Rule {
    id: "secrets-exposure",
    summary: "Secrets must not be exposed to every step, printed by a step, or read in bulk.",
    tag: "secrets-exposure",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[("zizmor", "overprovisioned-secrets")],
    configurable: false,
    relational: false,
};

// OWASP asks for secrets at the step level, not the job level (line 203):
// https://github.com/OWASP/CheatSheetSeries/blob/a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.md?plain=1#L203
// It words this as a preference, so the rule sits in `auditor`, not in `regular` with secrets-exposure.
pub const JOB_LEVEL_SECRETS: Rule = Rule {
    id: "job-level-secrets",
    summary: "A secret in a job's `env` reaches every step; pass it to the step that reads it.",
    tag: "secrets-exposure",
    severity: Severity::Note,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// `secrets.GITHUB_TOKEN`, lowercase. `readability` reports it in step values, so printing skips it.
const TOKEN: &str = "github_token";

// actionlint `credentials` and zizmor `hardcoded-container-credentials`, plus token formats
// GitHub and AWS publish for secret scanning.
pub const HARDCODED: Rule = Rule {
    id: "hardcoded-credentials",
    summary: "Passwords and access tokens must not be written in workflows.",
    tag: "hardcoded-credentials",
    severity: Severity::Error,
    persona: Persona::Regular,
    equivalents: &[
        ("zizmor", "hardcoded-container-credentials"),
        ("actionlint", "credentials"),
    ],
    configurable: false,
    relational: false,
};

// Trajan `oidc-token-not-narrowed`: `id-token: write` granted beyond the job that deploys,
// or on a trigger outsiders control.
// https://docs.github.com/en/actions/concepts/security/openid-connect
pub const OIDC: Rule = Rule {
    id: "oidc-misconfig",
    summary: "`id-token: write` must be scoped to the job that needs it.",
    tag: "oidc-misconfig",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

fn permissions_route() -> Route<'static> {
    Route::default().with_key("permissions")
}

/// Jobs that get the workflow-level `permissions`: a job's own block replaces them. With one such
/// job, workflow-level scopes are as narrow as job-level ones, unless it calls a reusable workflow,
/// whose jobs all inherit them; that call counts as two.
fn inheriting_jobs(workflow: &Workflow) -> usize {
    common::jobs(workflow)
        .iter()
        .filter(|job| job.get("permissions").is_none())
        .map(|job| if job.get("uses").is_some() { 2 } else { 1 })
        .sum()
}

/// Why a `permissions` shorthand is excessive: it grants every scope instead of the ones a job uses.
fn blanket(scope: &str) -> Option<&'static str> {
    match scope {
        "write-all" => Some("`write-all` grants every GITHUB_TOKEN scope"),
        "read-all" => Some("`read-all` grants read access to every GITHUB_TOKEN scope"),
        _ => None,
    }
}

pub fn excessive(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let scopes = workflow.value.get("permissions");
    let wide_writes = scopes.and_then(Value::as_mapping).is_some_and(|scopes| {
        scopes
            .values()
            .any(|access| access.as_str() == Some("write"))
    }) && inheriting_jobs(workflow) > 1;
    let message = scopes
        .and_then(Value::as_str)
        .and_then(blanket)
        .or(wide_writes.then_some("write scopes at the workflow level reach every job"));
    if let Some(message) = message {
        findings.push(common::finding(
            workflow,
            &EXCESSIVE,
            permissions_route(),
            "workflow",
            message,
        )?);
    }
    for job in common::jobs(workflow) {
        if let Some(message) = job
            .get("permissions")
            .and_then(Value::as_str)
            .and_then(blanket)
        {
            findings.push(common::finding(
                workflow,
                &EXCESSIVE,
                job.route.with_key("permissions"),
                job.location(),
                message,
            )?);
        }
    }
    Ok(findings)
}

pub fn workflow_level(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let Some(scopes) = workflow
        .value
        .get("permissions")
        .filter(|scopes| scopes.is_mapping() || scopes.is_string())
    else {
        return Ok(findings);
    };
    let granted = scopes.as_mapping();
    // ghlint lets jobs inherit an empty block, and `contents: read` alone, which nearly every job
    // needs.
    let narrow = granted.is_some_and(|granted| {
        granted.is_empty()
            || (granted.len() == 1
                && granted.get("contents").and_then(Value::as_str) == Some("read"))
    });
    let jobs = common::jobs(workflow);
    for job in &jobs {
        if !narrow && job.get("permissions").is_none() {
            findings.push(common::finding(
                workflow,
                &WORKFLOW_LEVEL,
                job.route.clone(),
                job.location(),
                "job inherits the workflow-level `permissions`; declare its own",
            )?);
        }
    }
    // ghlint also reports an empty block next to job-level ones. It grants nothing, so it neither
    // reaches a job nor repeats what one declares; it only guards jobs added later.
    let empty = granted.is_some_and(Mapping::is_empty);
    if !empty && jobs.iter().any(|job| job.get("permissions").is_some()) {
        findings.push(common::finding(
            workflow,
            &WORKFLOW_LEVEL,
            permissions_route(),
            "workflow",
            "jobs declare their own `permissions`; declare them only per job",
        )?);
    }
    Ok(findings)
}

/// Whether `text` has a `${{ }}` that reads a named secret, including `secrets.GITHUB_TOKEN`.
fn reads_secret(text: &str) -> bool {
    expression::expressions(text)
        .iter()
        .any(|expression| expression::reads_named_secret(expression))
}

/// Whether the body of a `${{ }}` reads the automatic token rather than another secret.
fn reads_token(expression: &str) -> bool {
    !expression::secret_references(&format!("${{{{ {expression} }}}}"), TOKEN).is_empty()
}

pub fn job_level_secrets(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        // One step of a job is the step that reads the secret, so there is nothing to narrow.
        if common::steps(&job).len() < 2 {
            continue;
        }
        let Some(env) = job.get("env").and_then(Value::as_mapping) else {
            continue;
        };
        for (name, value) in env {
            let (Some(name), Some(text)) = (name.as_str(), value.as_str()) else {
                continue;
            };
            if expression::expressions(text)
                .iter()
                .any(|expression| is_secret_value(expression))
            {
                findings.push(common::finding(
                    workflow,
                    &JOB_LEVEL_SECRETS,
                    job.route.with_key("env").with_key(name.to_owned()),
                    job.location(),
                    "job-level env exposes a secret to every step of the job",
                )?);
            }
        }
    }
    Ok(findings)
}

pub fn secrets_exposure(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    // Workflow-level `env` values that read a secret are reported once, here, whatever the read.
    let mut env_routes = BTreeSet::new();
    if let Some(env) = workflow.value.get("env").and_then(Value::as_mapping) {
        for (name, value) in env {
            let (Some(name), Some(text)) = (name.as_str(), value.as_str()) else {
                continue;
            };
            let route = Route::default().with_key("env").with_key(name.to_owned());
            if reads_secret(text) {
                env_routes.insert(format!("{route:?}"));
                findings.push(common::finding(
                    workflow,
                    &SECRETS_EXPOSURE,
                    route,
                    "workflow",
                    "workflow-level env exposes a secret to every step",
                )?);
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut flagged: Vec<(Route<'static>, &str)> = Vec::new();
    common::strings(&workflow.value, &Route::default(), &mut |route, text| {
        if env_routes.contains(&format!("{route:?}")) {
            return;
        }
        let expressions = expression::expressions(text);
        let broad = expressions.iter().any(|expression| {
            let compact: String = expression
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            compact.contains("tojson(secrets)")
                || compact
                    .split("secrets[")
                    .skip(1)
                    .any(|index| !index.starts_with(['\'', '"']))
        });
        let parsed = expressions
            .iter()
            .any(|expression| expression::parses_named_secret(expression));
        let message = if broad {
            "expression reads every secret or a secret chosen at runtime"
        } else if parsed {
            "`fromJSON` parses a named secret, and the parsed parts are not masked in logs"
        } else {
            return;
        };
        if seen.insert(format!("{route:?}")) {
            flagged.push((route.clone(), message));
        }
    });
    for (route, message) in flagged {
        findings.push(common::finding(
            workflow,
            &SECRETS_EXPOSURE,
            route,
            "workflow",
            message,
        )?);
    }
    findings.extend(printed_secrets(workflow)?);
    Ok(findings)
}

/// The variables whose innermost `env` value is exactly one named secret for `step`: the step's
/// value replaces the job's, which replaces the workflow's.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsenv
fn secret_variables<'a>(
    workflow: &'a Workflow,
    job: &common::Job<'a>,
    step: &common::Step<'a>,
) -> BTreeSet<&'a str> {
    let mut values: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    for scope in [
        workflow.value.get("env"),
        job.get("env"),
        step.value.get("env"),
    ]
    .into_iter()
    .flatten()
    {
        let Some(env) = scope.as_mapping() else {
            continue;
        };
        for (name, value) in env {
            if let (Some(name), Some(text)) = (name.as_str(), value.as_str()) {
                values.insert(name, text);
            }
        }
    }
    values
        .into_iter()
        .filter(|(_, text)| is_named_secret(text))
        .map(|(name, _)| name)
        .collect()
}

/// Whether `text` is exactly one `${{ }}` that reads a named secret other than the token.
fn is_named_secret(text: &str) -> bool {
    expression::single(text)
        && expression::expressions(text)
            .first()
            .is_some_and(|expression| is_secret_value(expression) && !reads_token(expression))
}

/// Whether the value of a `${{ }}` body can be a secret: a bare `secrets.NAME` or `secrets['NAME']`,
/// with `||` fallbacks after it. A comparison or `&&` yields a boolean or another string instead.
pub(super) fn is_secret_value(expression: &str) -> bool {
    expression::fallbacks(expression)
        .first()
        .is_some_and(|first| expression::bare_read(first, "secrets").is_some())
}

/// The names in the `$NAME` and `${NAME}` references of `word`; `\$` is not one.
fn variable_references(word: &str) -> Vec<&str> {
    let bytes = word.as_bytes();
    word.match_indices('$')
        .filter(|(index, _)| *index == 0 || bytes[index - 1] != b'\\')
        .map(|(index, _)| {
            let after = &word[index + 1..];
            match after.strip_prefix('{') {
                Some(braced) => braced.split('}').next().unwrap_or_default(),
                None => {
                    let length = after
                        .bytes()
                        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                        .count();
                    &after[..length]
                }
            }
        })
        .collect()
}

/// Whether `word` is one single-quoted word of `script`, where the shell does not expand `$NAME`.
fn single_quoted(script: &str, word: &str) -> bool {
    let Some(start) = (word.as_ptr() as usize).checked_sub(script.as_ptr() as usize) else {
        return false;
    };
    script
        .get(..start)
        .is_some_and(|before| before.ends_with('\''))
        && script
            .get(start + word.len()..)
            .is_some_and(|after| after.starts_with('\''))
}

/// The operands of `echo` or `printf` (`args`) whose output reaches the log: `printf -v` assigns
/// a variable instead of printing, so it prints nothing.
fn logged_operands<'a>(args: &[&'a str], program: &str) -> Option<Vec<&'a str>> {
    if program == "printf"
        && shell::args(args, &shell::Spec::NONE).any(|arg| matches!(arg, shell::Arg::Short('v', _)))
    {
        return None;
    }
    shell::log_operands(args)
}

/// The message for one operand of a printing command when it prints a secret. A `${{ }}` is
/// expanded even in single quotes; a `$NAME` is not, so only an unquoted or double-quoted one counts.
fn printed_secret(
    script: &str,
    word: &str,
    secrets: &BTreeSet<&str>,
    assigned: &BTreeSet<&str>,
) -> Option<String> {
    // Workflow commands: `::add-mask::` hides the value, and `deprecated-command` reports the rest.
    if word.starts_with("::") {
        return None;
    }
    let direct = expression::expressions(word)
        .into_iter()
        .any(|expression| is_secret_value(expression) && !reads_token(expression));
    if direct {
        return Some(
            "run step prints a secret to the log; the runner masks only its exact value".to_owned(),
        );
    }
    // The apostrophe check also skips `it's $T`, which is a missed case, not a false positive.
    if word.contains('\'') || single_quoted(script, word) {
        return None;
    }
    variable_references(word)
        .into_iter()
        .find(|name| secrets.contains(name) && !assigned.contains(name))
        .map(|name| {
            format!(
                "run step prints `${name}`, which holds a secret, to the log; the runner masks only its exact value"
            )
        })
}

/// `echo` and `printf` that print a secret to the log, from a `run` script that uses POSIX
/// shell syntax. Only the first printing line of a `run` is reported. Masking replaces a secret's
/// exact value, and a transformed copy must be registered too, per GitHub's secure-use guide:
/// https://docs.github.com/en/actions/reference/security/secure-use (`Audit how secrets are used`).
/// Redirects and quotes follow Bash: https://www.gnu.org/software/bash/manual/html_node/Redirections.html
/// and https://www.gnu.org/software/bash/manual/html_node/Single-Quotes.html.
fn printed_secrets(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            let Some(script) = step.run() else {
                continue;
            };
            if !shell::runs_posix(workflow, &job, &step) {
                continue;
            }
            let commands = shell::commands(script);
            let assigned: BTreeSet<&str> = commands
                .iter()
                .flat_map(|command| command.words.iter().copied())
                .filter(|word| shell::is_assignment(word))
                .filter_map(|word| word.split_once('=').map(|(name, _)| name))
                .collect();
            let secrets = secret_variables(workflow, &job, &step);
            let message = commands.iter().enumerate().find_map(|(index, command)| {
                let piped_out = commands.get(index + 1).is_some_and(|next| next.piped);
                if command.substituted || command.grouped_output || piped_out {
                    return None;
                }
                let program = shell::program(&command.words)?;
                if !matches!(program.name, "echo" | "printf") {
                    return None;
                }
                logged_operands(program.args, program.name)?
                    .into_iter()
                    .find_map(|word| printed_secret(script, word, &secrets, &assigned))
            });
            let Some(message) = message else {
                continue;
            };
            let route = step.key("run");
            if seen.insert(format!("{route:?}")) {
                findings.push(common::finding(
                    workflow,
                    &SECRETS_EXPOSURE,
                    route,
                    step.location.clone(),
                    message,
                )?);
            }
        }
    }
    Ok(findings)
}

/// Reports `--privileged` set to true in a container's or service's `options`. A self-hosted job is a
/// warning, since a privileged container there can reach the machine that GitHub does not destroy
/// after the job; a hosted job is a note, since its VM is ephemeral.
pub fn privileged(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for (route, options, _) in syntax_limits::option_strings(&job) {
            let Some(words) = syntax_limits::option_words(options) else {
                continue;
            };
            if privileged_value(&words) != Some(true) {
                continue;
            }
            let severity = if runner::job_labels(&job).contains(&"self-hosted") {
                Severity::Warning
            } else {
                Severity::Note
            };
            let mut finding = common::finding(
                workflow,
                &PRIVILEGED,
                route,
                job.location(),
                "`options` sets `--privileged`, which gives the container every capability and host device",
            )?;
            finding.severity = severity;
            findings.push(finding);
        }
    }
    Ok(findings)
}

/// The value `--privileged` ends with, or `None` when the words do not settle it. pflag stores each
/// occurrence over the one before, and reads `--privileged=<value>` with `strconv.ParseBool`:
/// https://github.com/spf13/pflag/blob/a75183c4bdebb166416098454b53f6abe504960a/bool.go#L30-L37
/// https://pkg.go.dev/strconv#ParseBool
fn privileged_value(words: &[String]) -> Option<bool> {
    let mut value = None;
    for (index, word) in words.iter().enumerate() {
        // pflag gives a non-boolean flag without `=` the next word, so `--name --privileged` names
        // the container `--privileged`: https://github.com/spf13/pflag/blob/a75183c4bdebb166416098454b53f6abe504960a/flag.go#L1114
        // ponytail: any other flag without `=` may take the word, so one after it is skipped; upgrade with the docker create flag table.
        let takes_value = index > 0
            && words[index - 1].starts_with('-')
            && !words[index - 1].contains('=')
            && words[index - 1] != "--privileged";
        if takes_value {
            continue;
        }
        if word == "--privileged" {
            value = Some(true);
        } else if let Some(setting) = word.strip_prefix("--privileged=") {
            value = parse_bool(setting);
        }
    }
    value
}

/// The spellings `strconv.ParseBool` accepts, which pflag uses for boolean flags.
fn parse_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

pub fn hardcoded(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut flagged: Vec<(Route<'static>, &str)> = Vec::new();
    for job in common::jobs(workflow) {
        let mut containers = vec![(job.route.with_key("container"), job.get("container"))];
        if let Some(services) = job.get("services").and_then(Value::as_mapping) {
            for (name, service) in services {
                if let Some(name) = name.as_str() {
                    containers.push((
                        job.route.with_key("services").with_key(name.to_owned()),
                        Some(service),
                    ));
                }
            }
        }
        for (route, container) in containers {
            let password = container
                .and_then(|container| container.get("credentials"))
                .and_then(|credentials| credentials.get("password"))
                .and_then(Value::as_str);
            if password.is_some_and(|password| !password.contains("${{")) {
                flagged.push((
                    route.with_key("credentials").with_key("password"),
                    "container registry password is written in the workflow",
                ));
            }
        }
    }
    common::strings(&workflow.value, &Route::default(), &mut |route, text| {
        if contains_token(text) {
            flagged.push((route.clone(), "file contains a literal access token"));
        }
    });

    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    for (route, message) in flagged {
        if seen.insert(format!("{route:?}")) {
            findings.push(common::finding(
                workflow,
                &HARDCODED,
                route,
                workflow.kind.noun(),
                message,
            )?);
        }
    }
    Ok(findings)
}

/// Token prefixes documented by GitHub and AWS:
/// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids
fn contains_token(text: &str) -> bool {
    let run_after = |prefix: &str, minimum: usize, allowed: fn(u8) -> bool| {
        text.match_indices(prefix).any(|(index, _)| {
            let boundary = index == 0 || !text.as_bytes()[index - 1].is_ascii_alphanumeric();
            let length = text.as_bytes()[index + prefix.len()..]
                .iter()
                .take_while(|byte| allowed(**byte))
                .count();
            boundary && length >= minimum
        })
    };
    ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|prefix| run_after(prefix, 36, |byte| byte.is_ascii_alphanumeric()))
        || run_after("github_pat_", 22, |byte| {
            byte.is_ascii_alphanumeric() || byte == b'_'
        })
        || text.match_indices("AKIA").any(|(index, _)| {
            let boundary = index == 0 || !text.as_bytes()[index - 1].is_ascii_alphanumeric();
            let rest = &text.as_bytes()[index + 4..];
            boundary
                && rest.len() >= 16
                && rest[..16]
                    .iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                && rest
                    .get(16)
                    .is_none_or(|byte| !byte.is_ascii_alphanumeric())
        })
        || (text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----"))
}

pub fn oidc(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let grants = |scopes: Option<&Value>| {
        scopes
            .and_then(|scopes| scopes.get("id-token"))
            .and_then(Value::as_str)
            == Some("write")
    };
    let external = common::has_trigger(workflow, EXTERNAL_TRIGGERS);
    if grants(workflow.value.get("permissions")) {
        let message = if inheriting_jobs(workflow) > 1 {
            Some("every job can mint an OIDC token")
        } else {
            external.then_some("OIDC token is mintable on a trigger outsiders control")
        };
        if let Some(message) = message {
            findings.push(common::finding(
                workflow,
                &OIDC,
                permissions_route().with_key("id-token"),
                "workflow",
                message,
            )?);
        }
    }
    if external {
        for job in common::jobs(workflow) {
            if grants(job.get("permissions")) {
                findings.push(common::finding(
                    workflow,
                    &OIDC,
                    job.route.with_key("permissions").with_key("id-token"),
                    job.location(),
                    "OIDC token is mintable on a trigger outsiders control",
                )?);
            }
        }
    }
    Ok(findings)
}
