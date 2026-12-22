use yaml_serde::Value;

use super::common::{self, Job, Step};
use super::{Finding, Rule, expression, permissions};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

// GitHub documents workflow-level and job-level GITHUB_TOKEN permissions:
// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions
pub const RULE: Rule = Rule {
    id: "missing-permissions-block",
    summary: "Jobs must declare GITHUB_TOKEN permissions instead of relying on defaults.",
    tag: "missing-permissions-block",
    severity: Severity::Warning,
    persona: Persona::Pedantic,
    equivalents: &[("ghlint", "MissingJobPermissions")],
    configurable: false,
    relational: false,
};

// A job must grant `id-token: write` to request an OIDC token, and an attestation also needs
// `attestations: write`. GitHub's docs at 44f009da482ef1470b37ffea456821014d892a1f:
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/security/oidc.md#L556
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations.md#L26
// The rule sits in `regular`: the step fails at run time without the grant.
pub const OIDC_MISSING: Rule = Rule {
    id: "oidc-missing-permission",
    summary: "A step that needs an OIDC token or an attestation needs its scopes in the job's permissions.",
    tag: "oidc-misconfig",
    severity: Severity::Warning,
    persona: Persona::Regular,
    equivalents: &[],
    configurable: false,
    relational: false,
};

// GitHub recommends OpenID Connect over long-lived cloud secrets, at
// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/security/secure-use.md#L290.
// It words this as a preference, so the note sits in `pedantic`.
pub const CLOUD_KEYS: Rule = Rule {
    id: "long-lived-cloud-keys",
    summary: "A cloud login should use OIDC instead of a long-lived key stored in `secrets`.",
    tag: "oidc-misconfig",
    severity: Severity::Note,
    persona: Persona::Pedantic,
    equivalents: &[],
    configurable: false,
    relational: false,
};

const ID_TOKEN: &[&str] = &["id-token"];
const ATTESTATION: &[&str] = &["id-token", "attestations"];

/// The `permissions` that apply to a job: its own block, or else the workflow's. `None` is the default
/// token, whose scopes the organization or repository settings set; the files do not show them
/// (https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/workflows-and-actions/workflow-syntax.md#L366).
pub(super) fn effective<'a>(workflow: &'a Workflow, job: &Job<'a>) -> Option<&'a Value> {
    job.get("permissions")
        .or_else(|| workflow.value.get("permissions"))
}

pub fn detect(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    common::jobs(workflow)
        .iter()
        .filter(|job| effective(workflow, job).is_none())
        .map(|job| {
            common::finding(
                workflow,
                &RULE,
                job.route.clone(),
                job.location(),
                "job relies on default GITHUB_TOKEN permissions",
            )
        })
        .collect()
}

/// Whether a key holds a value: a non-empty string other than `false`. An expression holds one.
fn present(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(set)) => *set,
        Some(Value::String(text)) => !text.is_empty() && text != "false",
        Some(_) => true,
    }
}

fn expression_value(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| text.contains("${{"))
}

/// Whether a login takes the OIDC mode: every `selects` input is present and no `excludes` input holds
/// a literal value. An excluded input that is an expression may hold anything, so the mode is unknown.
fn oidc_login(step: &Step, selects: &[&str], excludes: &[&str]) -> Option<bool> {
    if excludes
        .iter()
        .any(|key| present(step.input(key)) && !expression_value(step.input(key)))
    {
        return Some(false);
    }
    if excludes.iter().any(|key| expression_value(step.input(key))) {
        return None;
    }
    Some(selects.iter().all(|key| present(step.input(key))))
}

/// Labels of GitHub-hosted runners. A job whose `runs-on` names only these gets a runner that GitHub
/// runs, so the files show where its steps run. Sources at 44f009da482ef1470b37ffea456821014d892a1f:
/// https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/data/reusables/actions/supported-github-runners.md
/// and `ubuntu-slim` at https://github.com/github/docs/blob/44f009da482ef1470b37ffea456821014d892a1f/content/actions/reference/runners/github-hosted-runners.md#L55
const HOSTED_LABELS: &[&str] = &[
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

/// Whether `runs-on` names only GitHub-hosted labels, written out. An expression, a runner group, or a
/// self-hosted or custom label leaves the job out.
fn hosted(job: &Job) -> bool {
    let labels: Option<Vec<&str>> = match job.get("runs-on") {
        Some(Value::String(label)) => Some(vec![label.as_str()]),
        Some(Value::Sequence(items)) => items.iter().map(Value::as_str).collect(),
        _ => None,
    };
    labels.is_some_and(|labels| {
        !labels.is_empty()
            && labels.iter().all(|label| {
                HOSTED_LABELS
                    .iter()
                    .any(|hosted| hosted.eq_ignore_ascii_case(label))
            })
    })
}

/// Environment variables that move the AWS action off OIDC: the SDK's static key and token file, and the
/// inputs that the action reads from variables of these names (`translateEnvVariables` in `src/helpers.ts`).
/// https://github.com/aws-actions/configure-aws-credentials/blob/7067e14cce816143cef8498d01876405ca59e3e9/README.md#L224-L232
const AWS_MODE_ENV: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "WEB_IDENTITY_TOKEN_FILE",
    "ROLE_CHAINING",
    "USE_EXISTING_CREDENTIALS",
];

/// Whether an `env` mapping sets one of `names`.
fn sets_any(env: Option<&Value>, names: &[&str]) -> bool {
    env.and_then(Value::as_mapping).is_some_and(|env| {
        env.keys()
            .any(|key| key.as_str().is_some_and(|key| names.contains(&key)))
    })
}

/// Whether an AWS login can only get its credentials from its OIDC token. Without a token the action
/// falls back to the credentials of the environment, and on a runner with an AWS role those are real:
/// https://github.com/aws-actions/configure-aws-credentials/blob/7067e14cce816143cef8498d01876405ca59e3e9/src/index.ts#L106-L131
/// https://github.com/aws-actions/configure-aws-credentials/blob/7067e14cce816143cef8498d01876405ca59e3e9/src/index.ts#L218-L223
/// So the step counts only on a hosted runner, with no variable or earlier step that sets credentials.
fn aws_only_oidc(workflow: &Workflow, job: &Job, earlier: &[Step], step: &Step) -> bool {
    hosted(job)
        && !sets_any(workflow.value.get("env"), AWS_MODE_ENV)
        && !sets_any(job.get("env"), AWS_MODE_ENV)
        && !sets_any(step.value.get("env"), AWS_MODE_ENV)
        && !earlier.iter().any(|earlier| {
            earlier.uses_action("aws-actions/configure-aws-credentials")
                || earlier
                    .run()
                    .is_some_and(|run| run.contains("AWS_ACCESS_KEY_ID"))
        })
}

/// The scopes a step needs when it asks GitHub for an OIDC token, or `None` when it does not. Only the
/// mode that uses OIDC counts; an expression that may pick another mode leaves the step out.
fn oidc_scopes(
    workflow: &Workflow,
    job: &Job,
    earlier: &[Step],
    step: &Step,
) -> Option<&'static [&'static str]> {
    if ATTESTING.iter().any(|action| step.uses_action(action)) {
        return Some(ATTESTATION);
    }
    let asks = if step.uses_action("actions/deploy-pages") {
        Some(true)
    } else if step.uses_action("aws-actions/configure-aws-credentials") {
        // Static keys, token files, role chaining, and the skip inputs take another path. The mode table:
        // https://github.com/aws-actions/configure-aws-credentials/blob/7067e14cce816143cef8498d01876405ca59e3e9/README.md#L138-L143
        oidc_login(
            step,
            &["role-to-assume"],
            &[
                "aws-access-key-id",
                "web-identity-token-file",
                "role-chaining",
                "use-existing-credentials",
                "force-skip-oidc",
            ],
        )
        .filter(|_| aws_only_oidc(workflow, job, earlier, step))
    } else if step.uses_action("google-github-actions/auth") {
        oidc_login(step, &["workload_identity_provider"], &["credentials_json"])
    } else if step.uses_action("azure/login") {
        oidc_login(step, &["client-id"], &["creds", "auth-type"])
    } else if step.uses_action("pypa/gh-action-pypi-publish") {
        oidc_login(step, &[], &["user", "password"])
    } else if step.uses_action("hashicorp/vault-action") {
        match step.input_str("method") {
            Some("jwt") => oidc_login(step, &[], &["jwtPrivateKey"]),
            _ => None,
        }
    } else {
        None
    };
    (asks == Some(true)).then_some(ID_TOKEN)
}

/// Actions that create an attestation through `actions/attest`. The two wrappers are that action's
/// earlier names and pass its inputs on.
const ATTESTING: &[&str] = &[
    "actions/attest",
    "actions/attest-build-provenance",
    "actions/attest-sbom",
];

/// Whether `permissions` grants `scope` with write access: `write-all` grants every scope.
fn grants(permissions: &Value, scope: &str) -> bool {
    match permissions.as_str() {
        Some(shorthand) => shorthand == "write-all",
        None => permissions.get(scope).and_then(Value::as_str) == Some("write"),
    }
}

fn write_scopes(scopes: &[&str]) -> String {
    scopes
        .iter()
        .map(|scope| format!("`{scope}: write`"))
        .collect::<Vec<_>>()
        .join(" and ")
}

pub fn oidc_missing(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        // Without any `permissions`, the default token applies, and its scopes are not in the files.
        let Some(permissions) = effective(workflow, &job) else {
            continue;
        };
        let steps = common::steps(&job);
        for (index, step) in steps.iter().enumerate() {
            let Some(needs) = oidc_scopes(workflow, &job, &steps[..index], step) else {
                continue;
            };
            let missing: Vec<&str> = needs
                .iter()
                .copied()
                .filter(|scope| !grants(permissions, scope))
                .collect();
            if missing.is_empty() {
                continue;
            }
            findings.push(common::finding(
                workflow,
                &OIDC_MISSING,
                step.key("uses"),
                step.location.clone(),
                format!(
                    "step needs {}, but the job's permissions do not grant {}",
                    write_scopes(needs),
                    write_scopes(&missing)
                ),
            )?);
        }
    }
    Ok(findings)
}

/// The inputs of a cloud login that take a long-lived key.
fn static_keys(step: &Step) -> &'static [&'static str] {
    if step.uses_action("aws-actions/configure-aws-credentials") {
        &["aws-access-key-id", "aws-secret-access-key"]
    } else if step.uses_action("google-github-actions/auth") {
        &["credentials_json"]
    } else if step.uses_action("azure/login") {
        &["creds"]
    } else {
        &[]
    }
}

/// Whether `text` is a `${{ }}` that reads a named secret, such as `secrets.AWS_SECRET_ACCESS_KEY`.
fn reads_secret(text: &str) -> bool {
    expression::expressions(text)
        .iter()
        .any(|expression| permissions::is_secret_value(expression))
}

pub fn cloud_keys(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        for step in common::steps(&job) {
            // A session token comes with temporary credentials, so the key is not a long-lived one.
            if step.uses_action("aws-actions/configure-aws-credentials")
                && present(step.input("aws-session-token"))
            {
                continue;
            }
            let Some(key) = static_keys(&step)
                .iter()
                .copied()
                .find(|key| step.input_str(key).is_some_and(reads_secret))
            else {
                continue;
            };
            findings.push(common::finding(
                workflow,
                &CLOUD_KEYS,
                step.route.with_key("with").with_key(key.to_owned()),
                step.location.clone(),
                format!("`{key}` reads a long-lived cloud key from `secrets`; OIDC gives a short-lived token instead"),
            )?);
        }
    }
    Ok(findings)
}
