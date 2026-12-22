//! Jobs that deploy without an `environment`, so no protection rule of an environment can hold the
//! deployment for approval. OWASP asks for approval before production deployments
//! (CheatSheetSeries at a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe, line 182), and a job gets the
//! required reviewers of an environment only by naming it
//! (deployments-and-environments.md at 3307f9dad9f9392d39c84fdb612f0c4046bbcc41, lines 24-28).

use yaml_serde::Value;

use super::shell::{self, Program, Spec};
use super::{Finding, Rule, common, runner, trigger_actor};
use crate::policy::{Persona, Severity};
use crate::workflow::Workflow;

pub const RULE: Rule = Rule {
    id: "unprotected-deployment",
    summary: "Jobs that deploy must name an environment, so its protection rules can hold the deployment.",
    tag: "repo-org-settings",
    severity: Severity::Warning,
    persona: Persona::Auditor,
    equivalents: &[],
    configurable: false,
    relational: false,
};

/// Actions whose documentation says that they deploy, matched by owner and name.
const DEPLOY_ACTIONS: &[&str] = &[
    "actions/deploy-pages",
    "aws-actions/amazon-ecs-deploy-task-definition",
    "Azure/webapps-deploy",
    "burnett01/rsync-deployments",
    "google-github-actions/deploy-cloudrun",
    "JamesIves/github-pages-deploy-action",
    "peaceiris/actions-gh-pages",
];

/// Global options of `kubectl` and `helm` that take a value, so the word after them is not the command.
const KUBECTL: Spec = Spec {
    short: &['n', 's'],
    long: &[
        "namespace",
        "context",
        "kubeconfig",
        "cluster",
        "user",
        "server",
        "token",
        "as",
    ],
};
const HELM: Spec = Spec {
    short: &['n'],
    long: &[
        "namespace",
        "kube-context",
        "kubeconfig",
        "kube-apiserver",
        "kube-token",
    ],
};

/// Tools that run a Kubernetes cluster on the runner.
const LOCAL_CLUSTER_TOOLS: &[&str] = &["kind", "minikube", "k3d", "k3s", "microk8s"];

/// Actions whose documentation says that they log in to a cloud, so the job reaches the clusters of that
/// cloud: aws-actions/configure-aws-credentials (README line 3), Azure/login (line 1), and
/// google-github-actions/auth (line 3).
const CLOUD_LOGIN_ACTIONS: &[&str] = &[
    "aws-actions/configure-aws-credentials",
    "Azure/login",
    "google-github-actions/auth",
];

/// Whether `value` grants the `id-token` scope with write access, as a mapping entry or `write-all`.
fn grants_id_token(value: &Value) -> bool {
    match value {
        Value::String(scope) => scope == "write-all",
        Value::Mapping(scopes) => scopes
            .get("id-token")
            .is_some_and(|access| access.as_str() == Some("write")),
        _ => false,
    }
}

/// Whether the job shows that its `kubectl` and `helm` commands reach a cluster that is not local:
/// a named secret other than the automatic token (`trigger_actor::reads_secret`), a cloud login step,
/// an `id-token` with write access, or a self-hosted runner. A cluster the file does not name is not
/// shown, so its commands are not reported without one of these.
fn reaches_cluster(workflow: &Workflow, job: &common::Job, steps: &[common::Step]) -> bool {
    let self_hosted = runner::job_labels(job).contains(&"self-hosted");
    let id_token = job
        .get("permissions")
        .or_else(|| workflow.value.get("permissions"))
        .is_some_and(grants_id_token);
    trigger_actor::reads_secret(workflow, job)
        || steps.iter().any(|step| {
            CLOUD_LOGIN_ACTIONS
                .iter()
                .any(|action| step.uses_action(action))
        })
        || id_token
        || self_hosted
}

/// Whether a `cloudflare/wrangler-action` step deploys: its `command` input is `deploy`, `pages deploy`, or
/// `versions deploy` on some line, or the input is missing (the default is `deploy`,
/// cloudflare/wrangler-action action.yml at a17640ae5ec0d99c8c75e908aa69f5519037cd4e, line 39). An expression
/// is unknown, so it does not count.
fn wrangler_deploys(step: &common::Step) -> bool {
    if !step.uses_action("cloudflare/wrangler-action") {
        return false;
    }
    match step.input_str("command") {
        None | Some("") => true,
        Some(text) if text.contains("${{") => false,
        Some(text) => text.lines().any(|line| {
            matches!(
                line.split_whitespace().collect::<Vec<_>>().as_slice(),
                ["deploy", ..] | ["pages", "deploy", ..] | ["versions", "deploy", ..]
            )
        }),
    }
}

/// Options that make a command print its change instead of making it.
const PREVIEW_FLAGS: &[&str] = &["--dry-run"];

/// The command `program` runs when it changes a running system, as `kubectl apply`, or `None` when
/// it only reads, previews, or runs a command this rule does not know.
fn deploy_command(program: &Program) -> Option<String> {
    if program
        .args
        .iter()
        .any(|arg| PREVIEW_FLAGS.contains(&arg.split('=').next().unwrap_or_default()))
    {
        return None;
    }
    let words = match program.name {
        "kubectl" => shell::leading_options(program.args, &KUBECTL).1,
        "helm" => shell::leading_options(program.args, &HELM).1,
        "terraform" => shell::leading_options(program.args, &Spec::NONE).1,
        "sam" => program.args,
        _ => return None,
    };
    let (&subcommand, _) = words.split_first()?;
    let changes = matches!(
        (program.name, subcommand),
        ("kubectl", "apply" | "replace" | "patch")
            | ("helm", "install" | "upgrade")
            | ("terraform", "apply")
            | ("sam", "deploy")
    );
    changes.then(|| format!("{} {subcommand}", program.name))
}

/// Whether `program` runs a local cluster tool or creates a cloud cluster (`eksctl create cluster`,
/// `gcloud container clusters create`, `az aks create`), so the `kubectl` and `helm` commands of the job
/// reach a cluster that the job itself made.
fn creates_cluster(program: &Program) -> bool {
    LOCAL_CLUSTER_TOOLS.contains(&program.name)
        || match program.name {
            "eksctl" => matches!(program.args, ["create", "cluster", ..]),
            "gcloud" => program
                .args
                .windows(2)
                .any(|words| matches!(words, ["clusters", "create" | "create-auto"])),
            "az" => matches!(program.args, ["aks", "create", ..]),
            _ => false,
        }
}

/// Whether a step runs an action named after a local cluster tool, as `helm/kind-action`,
/// `medyagh/setup-minikube`, or `./.github/actions/k3d` are.
fn names_local_cluster(step: &common::Step) -> bool {
    step.uses().is_some_and(|uses| {
        uses.split('@')
            .next()
            .unwrap_or_default()
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|word| {
                LOCAL_CLUSTER_TOOLS
                    .iter()
                    .any(|tool| tool.eq_ignore_ascii_case(word))
            })
    })
}

/// The first deployment in a job's steps, named as a deploy action or as a command, or `None`.
fn first_deployment(steps: &[common::Step], reaches: bool) -> Option<String> {
    steps.iter().find_map(|step| {
        if let Some(action) = DEPLOY_ACTIONS
            .iter()
            .copied()
            .find(|action| step.uses_action(action))
        {
            return Some(format!("`{action}`"));
        }
        if wrangler_deploys(step) {
            return Some("`cloudflare/wrangler-action`".to_owned());
        }
        let script = step.run()?;
        shell::commands(script)
            .iter()
            .filter_map(|command| shell::program(&command.words))
            .find_map(|program| {
                let command = deploy_command(&program)?;
                let kube = matches!(program.name, "kubectl" | "helm");
                (!kube || reaches).then(|| format!("`{command}`"))
            })
    })
}

pub fn detect(workflow: &Workflow) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for job in common::jobs(workflow) {
        if job
            .get("environment")
            .is_some_and(|environment| !environment.is_null())
        {
            continue;
        }
        // A job that only pull requests start deploys previews and checks, not what users reach.
        let reachable = common::triggers(workflow).iter().any(|trigger| {
            trigger.name != "pull_request" && !trigger_actor::excludes_event(&job, trigger.name)
        });
        if !reachable {
            continue;
        }
        let steps = common::steps(&job);
        let own_cluster = steps.iter().any(|step| {
            names_local_cluster(step)
                || step.run().is_some_and(|script| {
                    shell::commands(script)
                        .iter()
                        .filter_map(|command| shell::program(&command.words))
                        .any(|program| creates_cluster(&program))
                })
        });
        let reaches = reaches_cluster(workflow, &job, &steps);
        if let Some(deployment) = first_deployment(&steps, reaches && !own_cluster) {
            findings.push(common::finding(
                workflow,
                &RULE,
                job.route.clone(),
                job.location(),
                format!(
                    "job deploys with {deployment} and has no `environment`, so no protection rule can hold the deployment"
                ),
            )?);
        }
    }
    Ok(findings)
}
