//! Jobs that deploy without an `environment`, so no protection rule of an environment can hold the
//! deployment for approval. OWASP asks for approval before production deployments
//! (CheatSheetSeries at a35ce33e406f6e7fe9053ea95c9de56b2a7fbdbe, line 182), and a job gets the
//! required reviewers of an environment only by naming it
//! (deployments-and-environments.md at 3307f9dad9f9392d39c84fdb612f0c4046bbcc41, lines 24-28).

use super::shell::{self, Program, Spec};
use super::{Finding, Rule, common, trigger_actor};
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
    "cloudflare/wrangler-action",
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

/// Actions whose documentation says that they start a Kubernetes cluster on the runner.
const LOCAL_CLUSTER_ACTIONS: &[&str] = &["helm/kind-action", "container-tools/kind-action"];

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

/// Whether `program` creates a cluster on the runner, so the `kubectl` and `helm` commands of the job
/// reach a cluster that the job itself made.
fn creates_local_cluster(program: &Program) -> bool {
    match program.name {
        "kind" => matches!(program.args, ["create", "cluster", ..]),
        "minikube" => matches!(program.args, ["start", ..]),
        "k3d" => matches!(program.args, ["cluster", "create", ..]),
        _ => false,
    }
}

/// The first deployment in a job's steps, named as a deploy action or as a command, or `None`.
fn first_deployment(steps: &[common::Step], local: bool) -> Option<String> {
    steps.iter().find_map(|step| {
        if let Some(action) = DEPLOY_ACTIONS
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
                let command = deploy_command(&program)?;
                let kube = matches!(program.name, "kubectl" | "helm");
                (!(kube && local)).then(|| format!("`{command}`"))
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
        let local = steps.iter().any(|step| {
            LOCAL_CLUSTER_ACTIONS
                .iter()
                .any(|action| step.uses_action(action))
                || step.run().is_some_and(|script| {
                    shell::commands(script)
                        .iter()
                        .filter_map(|command| shell::program(&command.words))
                        .any(|program| creates_local_cluster(&program))
                })
        });
        if let Some(deployment) = first_deployment(&steps, local) {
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
