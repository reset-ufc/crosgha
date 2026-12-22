use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ColorChoice, Parser, Subcommand};

use crate::config::Config;
use crate::filesystem::Source;
use crate::follow::{self, Followed};
use crate::github::{ApiError, GitHub};
use crate::policy::Calls;
use crate::report::{self, FileReport, RunError, Unwritten};
use crate::rules::{self, Located, Place};
use crate::tree::{self, Entry, LocalTree, RemoteTree, Scanned, Tree};
use crate::workflow::{Kind, Workflow};
use crate::{config, engine, filesystem, hook, migrate, policy};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Detect and fix GitHub Actions workflow smells.",
    args_conflicts_with_subcommands = true
)]
struct Args {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Workflow paths, repository roots, or GitHub owner/repo[@ref] to scan.
    #[arg(value_name = "INPUT", default_value = ".github/workflows")]
    paths: Vec<PathBuf>,

    #[command(flatten)]
    modes: Modes,

    /// Sensitivity: regular (default), pedantic (adds code smells), or auditor (everything).
    #[arg(long, value_enum, default_value_t = policy::Persona::Regular)]
    persona: policy::Persona,

    /// zizmor's alias for `--persona pedantic`: https://docs.zizmor.sh/usage/#using-personas
    #[arg(long, hide = true, conflicts_with = "persona")]
    pedantic: bool,

    /// Never contact the GitHub API, even when a token is available.
    #[arg(long)]
    offline: bool,

    /// GitHub token for remote inputs and online rules; also read from GH_TOKEN or GITHUB_TOKEN.
    #[arg(long, env = "GH_TOKEN", hide_env_values = true)]
    gh_token: Option<String>,

    /// GitHub host for online rules, such as a GitHub Enterprise Server domain.
    #[arg(long, env = "GH_HOST", default_value = "github.com")]
    gh_hostname: String,

    /// Skip online rules even when a token is available.
    #[arg(long)]
    no_online_audits: bool,

    /// Also check the actions that steps call from other repositories, read through the GitHub
    /// API at the commit their ref names and followed through composite actions. Needs a token;
    /// costs 1 or 2 requests per distinct action and commit, plus 1 per ref that is not a SHA.
    #[arg(long, conflicts_with_all = ["offline", "no_online_audits", "fix"])]
    follow_actions: bool,

    /// Config file for every input; also read from CROSGHA_CONFIG or ZIZMOR_CONFIG.
    // The variables are read in `load_configs`, where an empty one counts as unset.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Do not discover or load crosgha.yml or zizmor.yml, even one named by `--config`.
    // No clap conflict, so the config variables also yield to `--no-config`.
    #[arg(long)]
    no_config: bool,

    /// Report findings that inline comments or the config ignore.
    #[arg(long)]
    no_ignores: bool,

    /// Hide findings below this zizmor severity: informational and low map to note,
    /// medium to warning, high to error.
    #[arg(long, value_parser = ["unknown", "informational", "low", "medium", "high"])]
    min_severity: Option<String>,

    /// Accepted for zizmor compatibility; crosgha findings carry no confidence level.
    #[arg(long, value_parser = ["unknown", "low", "medium", "high"])]
    min_confidence: Option<String>,

    /// `owner/name` whose Actions settings online rules check for local inputs; a remote input
    /// checks its own repository.
    #[arg(long, env = "GITHUB_REPOSITORY")]
    repository: Option<String>,

    /// Also write a SARIF report to this file, whatever `--format` prints.
    #[arg(long, value_name = "FILE")]
    sarif_file: Option<PathBuf>,

    /// Report format: text (also `plain`), json, sarif, github (workflow annotations), or agent
    /// (brief lines for AI agents). Defaults to github when GITHUB_ACTIONS=true, text otherwise.
    #[arg(short, long, value_enum)]
    format: Option<report::Format>,

    /// When to color text output: auto (a terminal without NO_COLOR), always, or never.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,

    /// Minimum severity that makes a scan fail (any, note, warning, error, or none).
    #[arg(long, value_enum, default_value_t = policy::FailOn::Any)]
    fail_on: policy::FailOn,
}

/// Flags that make a run do something other than a read-only scan, which the pre-push hook must
/// not store.
#[derive(Debug, clap::Args)]
struct Modes {
    /// Apply verified fixes to workflow files.
    #[arg(long)]
    fix: bool,

    /// Print every rule with its taxonomy tag, severity, persona, and scope, then exit;
    /// `--format json` adds each rule's summary, equivalents, and whether it reads a config.
    #[arg(long)]
    list_rules: bool,
}

impl Modes {
    /// The first mode flag set. Destructured without `..`, so a new mode cannot be left out.
    fn flag(&self) -> Option<&'static str> {
        let Modes { fix, list_rules } = self;
        [(*fix, "--fix"), (*list_rules, "--list-rules")]
            .into_iter()
            .find_map(|(set, flag)| set.then_some(flag))
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Replace another scanner's GitHub Action steps with the crosgha Action.
    Migrate {
        /// Scanner whose steps are replaced.
        #[arg(long, value_enum)]
        from: migrate::Tool,

        /// Action reference to insert, `owner/repo@<40-char SHA>`. Without it, the latest
        /// crosgha release is looked up with GH_TOKEN or GITHUB_TOKEN.
        #[arg(long, requires = "action_version")]
        action: Option<String>,

        /// Version comment written after `--action`, such as `v0.1.0`.
        #[arg(long)]
        action_version: Option<String>,

        /// Workflow file or directory to migrate.
        #[arg(value_name = "PATH", default_value = ".github/workflows")]
        path: PathBuf,
    },
    /// Install or remove a git pre-push hook that scans the workflows before every push.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
}

impl Commands {
    fn name(&self) -> &'static str {
        match self {
            Commands::Migrate { .. } => "migrate",
            Commands::Hook { .. } => "hook",
        }
    }
}

#[derive(Debug, Subcommand)]
enum HookAction {
    /// Write the pre-push hook; arguments after `--` are passed to every scan.
    Install {
        #[arg(last = true, value_name = "SCAN_ARGS")]
        args: Vec<String>,
    },
    /// Remove the pre-push hook if crosgha installed it.
    Uninstall,
}

/// # Panics
///
/// Only on a bug: an input classified as remote that no longer parses as one.
pub fn run() -> ExitCode {
    let args = Args::parse();
    match args.color {
        // zizmor honors FORCE_COLOR (https://docs.zizmor.sh/usage/, "Cargo-style output"); like
        // anstream's CLICOLOR_FORCE, a non-empty value forces color unless NO_COLOR is set.
        ColorChoice::Auto
            if std::env::var_os("FORCE_COLOR").is_some_and(|value| !value.is_empty())
                && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()) =>
        {
            anstream::ColorChoice::Always.write_global()
        }
        ColorChoice::Auto => {}
        ColorChoice::Always => anstream::ColorChoice::Always.write_global(),
        ColorChoice::Never => anstream::ColorChoice::Never.write_global(),
    }
    match &args.command {
        Some(Commands::Migrate {
            from,
            action,
            action_version,
            path,
        }) => return run_migrate(*from, action.clone().zip(action_version.clone()), path),
        Some(Commands::Hook { action }) => return run_hook(action),
        None => {}
    }
    if args.modes.list_rules {
        return match args.format {
            None | Some(report::Format::Text) => emit(&report::rules(), ExitCode::SUCCESS),
            Some(report::Format::Json) => emit(&report::rules_json(), ExitCode::SUCCESS),
            Some(_) => fail("--list-rules prints text or json"),
        };
    }
    let (remote, local): (Vec<_>, Vec<_>) = args
        .paths
        .iter()
        .cloned()
        .partition(|path| !path.exists() && remote_input(path, &args.gh_hostname).is_some());
    if !remote.is_empty() && args.modes.fix {
        return fail("--fix does not support remote inputs");
    }
    if !remote.is_empty() && args.offline {
        return fail("--offline does not support remote inputs");
    }
    // One client for every input, so an action called from several inputs is read once.
    let follower = match (args.follow_actions, token(&args)) {
        (false, _) => None,
        (true, Some(token)) => Some(GitHub::new(&api_url(&args.gh_hostname), token)),
        (true, None) => {
            return fail("--follow-actions requires --gh-token, GH_TOKEN, or GITHUB_TOKEN");
        }
    };
    let result = (|| {
        let mut scan = if local.is_empty() {
            Scan::default()
        } else {
            scan(&args, &local, follower.as_ref())?
        };
        let mut seen = HashSet::new();
        for path in remote {
            let (slug, reference) =
                remote_input(&path, &args.gh_hostname).expect("classified remote input");
            if !seen.insert((slug.clone(), reference.clone())) {
                continue;
            }
            let added = scan_remote(&args, &slug, &reference, follower.as_ref())?;
            scan.files.extend(added.files);
            scan.repository.extend(added.repository);
            scan.errors.extend(added.errors);
            scan.followed.extend(added.followed);
        }
        anchor(&mut scan.repository, &scan.files);
        // After every input's files, so no repository-wide finding is anchored on another
        // repository's action.
        let followed = std::mem::take(&mut scan.followed);
        scan.files.extend(followed);
        Ok::<_, String>(scan)
    })();
    match result {
        Ok(mut scan) => {
            // Checked before `--fix` writes anything, so a refused run leaves every file as it was.
            if let Some(target) = &args.sarif_file
                && sarif_replaces_input(target, &scan)
            {
                return fail(format_args!(
                    "{}: refused: the SARIF report would replace an input of the scan or a file in `.github/workflows`",
                    target.display()
                ));
            }
            if args.modes.fix {
                write_fixes(&mut scan.files, &scan.errors);
            }
            finish(&args, &scan)
        }
        Err(error) => fail(error),
    }
}

fn remote_input(path: &Path, host: &str) -> Option<(String, String)> {
    let input = path.to_str()?;
    let input = if let Some(url) = input.strip_prefix("https://") {
        let name = host
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        url.strip_prefix(name)?.strip_prefix('/')?
    } else {
        input
    };
    let (slug, reference) = input.split_once('@').unwrap_or((input, "HEAD"));
    let (owner, repo) = slug.split_once('/')?;
    let segment = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    // Owners never hold dots, which keeps the default `.github/workflows` and `../x` local paths:
    // https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
    if !segment(owner)
        || owner.contains('.')
        || !segment(repo)
        || matches!(repo, "." | "..")
        || reference.is_empty()
        || !reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte))
        || reference.contains("..")
    {
        return None;
    }
    Some((slug.to_owned(), reference.to_owned()))
}

/// Scans `slug` at `reference` through the GitHub API: the workflows, the actions the
/// repository runs or publishes, and the repository rules, all read at one commit, with the
/// config found in the repository.
fn scan_remote(
    args: &Args,
    slug: &str,
    reference: &str,
    follower: Option<&GitHub>,
) -> Result<Scan, String> {
    if args.modes.fix {
        return Err("--fix does not support remote inputs".to_owned());
    }
    if args.offline {
        return Err("--offline does not support remote inputs".to_owned());
    }
    let token = token(args).ok_or("remote inputs require --gh-token, GH_TOKEN, or GITHUB_TOKEN")?;
    let github = GitHub::new(&api_url(&args.gh_hostname), token.clone());
    let sha = github
        .commit(slug, reference)?
        .ok_or_else(|| format!("GitHub repository or ref not found: {slug}@{reference}"))?;
    let tree = RemoteTree::new(&github, slug, &sha)?;
    let workflows: Vec<String> = tree
        .files(".github/workflows")?
        .into_iter()
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
        .map(|name| format!(".github/workflows/{name}"))
        .collect();
    // As for a local repository, a root action alone is something to scan.
    if workflows.is_empty() && tree::action_file(&tree, "")?.is_none() {
        let missing = if tree.entry(".github/workflows")? == Some(Entry::Directory) {
            "no .yml or .yaml workflow files found in .github/workflows"
        } else {
            ".github/workflows does not exist"
        };
        return Err(format!("{slug}@{sha}: {missing}"));
    }
    let config = if args.no_config {
        Config::default()
    } else if let Some(path) = explicit_config(args) {
        Config::load(&path)?
    } else {
        Config::discover_in(&tree)?.unwrap_or_default()
    };
    warn_unused(std::slice::from_ref(&config));
    let mut settings = policy::Settings {
        persona: if args.pedantic {
            policy::Persona::Pedantic
        } else {
            args.persona
        },
        github: (!args.no_online_audits).then(|| GitHub::new(&api_url(&args.gh_hostname), token)),
        config,
        ignores: !args.no_ignores,
        min_severity: args.min_severity.as_deref().and_then(config::severity),
        hosted: hosted(&args.gh_hostname),
        calls: calls_for(follower),
    };
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut found = Found {
        files: &mut files,
        errors: &mut errors,
        owners: Vec::new(),
    };
    let mut seen: HashSet<PathBuf> = workflows
        .iter()
        .filter_map(|path| tree.identity(path))
        .collect();
    let mut runs = rules::RunNodes::new();
    let called = inspect_remote(&tree, &workflows, &settings, &mut found, &mut runs).concat();
    let called_actions = tree::actions(&tree, called, &mut seen, |paths| {
        inspect_remote(&tree, paths, &settings, &mut found, &mut runs)
    })?;
    for file in files
        .iter_mut()
        .filter(|file| called_actions.contains(&file.path))
    {
        let findings = called_findings(file, &settings)?;
        rules::add_called(&mut file.inspection.findings, findings);
    }
    let owners = vec![0; files.len()];
    let mut config = [std::mem::take(&mut settings.config)];
    let checked = add_reusable(
        &mut files,
        &owners,
        &mut config,
        &mut settings,
        |file| file.path.clone(),
        |_, path| tree.identity(path),
    );
    let [config] = config;
    settings.config = config;
    checked?;
    let followed = follower.map_or_else(Followed::default, |github| {
        let roots: Vec<&FileReport> = files.iter().collect();
        follow::follow(github, &roots, &settings)
    });
    errors.extend(followed.errors);
    let mut repository = if tree.entry(".github")? == Some(Entry::Directory) {
        let secret = secret_scanning(rules::detect_secret_scanning(slug, &settings), &mut errors);
        rules::detect_repository(&tree, &settings, &runs, secret, Some(slug))?
    } else {
        Vec::new()
    };
    if let Some(online) = &settings.github {
        for failure in online.failures() {
            let message = format!("{failure}; online checks that needed it were skipped");
            errors.push(RunError::Skipped(message));
        }
    }
    // A remote input names its repository, so its own Actions settings are checked;
    // `--repository` (and `GITHUB_REPOSITORY`, the caller's repository in Actions) names the
    // repository of the local inputs.
    let checked = rules::detect_settings(slug, &tree.path(""), &settings);
    add_settings(checked, &mut repository, &mut errors);
    Ok(Scan {
        files,
        repository,
        errors,
        followed: followed.files,
    })
}

/// Reads and inspects `paths` of a remote tree in parallel, adds each to `found`, and returns the
/// local actions each one calls.
fn inspect_remote(
    tree: &dyn Tree,
    paths: &[String],
    settings: &policy::Settings,
    found: &mut Found,
    runs: &mut rules::RunNodes,
) -> Vec<Vec<String>> {
    let inspections = engine::parallel_map(paths, |path| {
        let kind = tree::kind(path);
        let text = tree
            .read(path)?
            .ok_or_else(|| format!("{} is not a file", kind.noun()))?;
        let file = path.rsplit('/').next().unwrap_or(path);
        engine::inspect(Source { text, bom: false }, kind, false, settings, file)
    });
    let mut called = Vec::with_capacity(paths.len());
    for (path, inspected) in paths.iter().zip(inspections) {
        let calls = inspected
            .as_ref()
            .map(|inspection| inspection.local_actions.clone())
            .unwrap_or_default();
        if let (Ok(inspection), Some(key)) = (&inspected, tree.identity(path))
            && inspection.kind == Kind::Workflow
        {
            runs.insert(key, inspection.run_node.clone());
        }
        called.push(calls);
        found.add(tree.path(path), None, 0, inspected);
    }
    called
}

/// Whether GitHub's secret scanning is enabled, which `missing-security-tooling` accepts in place of a workflow. A
/// read the token may not make is unknown and says nothing, so the offline result stands; any other failure makes
/// the scan incomplete, as for `repo-org-settings`.
fn secret_scanning(checked: Result<bool, ApiError>, errors: &mut Vec<RunError>) -> bool {
    match checked {
        Ok(enabled) => enabled,
        Err(error) if error.denied() => false,
        Err(error) => {
            let message = format!("secret scanning was not read: {error}");
            report::warning(format_args!("{message}; the scan is incomplete"));
            errors.push(RunError::Skipped(message));
            false
        }
    }
}

/// Adds the findings of `repo-org-settings`, or says why it was skipped. Reading Actions settings
/// needs a permission `GITHUB_TOKEN` cannot be granted, so a denied read only warns; any other
/// failure makes the scan incomplete.
fn add_settings(
    checked: Result<Vec<Located>, ApiError>,
    repository: &mut Vec<Located>,
    errors: &mut Vec<RunError>,
) {
    match checked {
        Ok(found) => repository.extend(found),
        Err(error) => {
            let message = format!("repo-org-settings was skipped: {error}");
            if error.denied() {
                report::warning(&message);
            } else {
                report::warning(format_args!("{message}; the scan is incomplete"));
                errors.push(RunError::Skipped(message));
            }
        }
    }
}

/// Reports `error` and exits 2.
fn fail(error: impl Display) -> ExitCode {
    report::error(error);
    ExitCode::from(2)
}

/// What a scan found, and what kept it from checking everything.
#[derive(Default)]
struct Scan {
    files: Vec<FileReport>,
    repository: Vec<Located>,
    errors: Vec<RunError>,
    /// The actions of other repositories that `--follow-actions` reached from `files`.
    followed: Vec<FileReport>,
}

/// The token from `--gh-token`, `GH_TOKEN`, or `GITHUB_TOKEN`; an empty one counts as unset.
fn token(args: &Args) -> Option<String> {
    args.gh_token
        .clone()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok())
        .filter(|token| !token.is_empty())
}

/// Whether the workflows run on github.com, whose retirements the `HOSTED` checks state.
/// Tests point `--gh-hostname` at a fake API, so debug builds also accept
/// `CROSGHA_TEST_HOSTED` to run those checks there; release builds ignore it.
fn hosted(host: &str) -> bool {
    api_url(host).eq_ignore_ascii_case("https://api.github.com")
        || (cfg!(debug_assertions) && std::env::var_os("CROSGHA_TEST_HOSTED").is_some())
}

/// The calls of each file are read only when they are followed (`--follow-actions`).
fn calls_for(follower: Option<&GitHub>) -> Calls {
    if follower.is_some() {
        Calls::Collect
    } else {
        Calls::Skip
    }
}

fn scan(args: &Args, paths: &[PathBuf], follower: Option<&GitHub>) -> Result<Scan, String> {
    // Each workflow, `.github`, and Dependabot file is paired with the index of its input path.
    let (dependabot, inputs): (Vec<_>, Vec<_>) = paths
        .iter()
        .cloned()
        .zip(0..)
        .partition(|(path, _)| filesystem::is_dependabot(path));
    let workflows = discover(&inputs)?;
    let token = token(args);
    let (mut configs, owners) = load_configs(args, paths)?;
    warn_unused(&configs);
    let owned = |items: Vec<(PathBuf, usize)>| -> Vec<(PathBuf, usize)> {
        items
            .into_iter()
            .map(|(path, input)| (path, owners[input]))
            .collect()
    };
    let bases: Vec<PathBuf> = workflows
        .iter()
        .map(|(_, input)| filesystem::base(&paths[*input]))
        .collect();
    let workflows = owned(workflows);
    let mut settings = policy::Settings {
        persona: if args.pedantic {
            policy::Persona::Pedantic
        } else {
            args.persona
        },
        github: token
            .filter(|_| !args.offline && !args.no_online_audits)
            .map(|token| GitHub::new(&api_url(&args.gh_hostname), token)),
        config: Config::default(),
        ignores: !args.no_ignores,
        min_severity: args.min_severity.as_deref().and_then(config::severity),
        hosted: hosted(&args.gh_hostname),
        calls: calls_for(follower),
    };
    let inspections = per_config(
        &workflows,
        &mut configs,
        &mut settings,
        |paths, settings| engine::inspect_files(paths, args.modes.fix, settings),
    );
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut found = Found {
        files: &mut files,
        errors: &mut errors,
        owners: Vec::new(),
    };
    for (((path, owner), base), inspected) in workflows.into_iter().zip(bases).zip(inspections) {
        found.add(path, Some(&base), owner, inspected);
    }
    let roots = owned(repository_roots(paths));
    let called = repository_actions(
        &roots,
        &mut found,
        &mut configs,
        &mut settings,
        args.modes.fix,
    )?;
    let owners = std::mem::take(&mut found.owners);
    add_reusable(
        &mut files,
        &owners,
        &mut configs,
        &mut settings,
        |file| canonical(&file.path),
        |file, path| workflow_root(&file.path).map(|root| canonical(&root.join(path))),
    )?;
    let positions: Vec<(usize, usize)> = files
        .iter()
        .zip(&owners)
        .enumerate()
        .filter(|(_, (file, _))| called.contains(&canonical(&file.path)))
        .map(|(position, (_, owner))| (position, *owner))
        .collect();
    let added = per_config(
        &positions,
        &mut configs,
        &mut settings,
        |group, settings| {
            group
                .iter()
                .map(|&position| called_findings(&files[position], settings))
                .collect()
        },
    );
    for ((position, _), findings) in positions.into_iter().zip(added) {
        rules::add_called(&mut files[position].inspection.findings, findings?);
    }
    let followed = follower.map_or_else(Followed::default, |github| {
        follow_calls(github, &files, &owners, &mut configs, &mut settings)
    });
    errors.extend(followed.errors);
    let github_dirs = owned(github_dirs(paths));
    let dependabot = outside(owned(dependabot), &github_dirs);
    // Repository rules read the files parsed above instead of reading them again.
    let parsed: Scanned = files
        .iter()
        .map(|file| {
            (
                filesystem::identity(&file.path),
                file.inspection.source.text.as_str(),
            )
        })
        .collect();
    let runs: rules::RunNodes = files
        .iter()
        .filter(|file| file.inspection.kind == Kind::Workflow)
        .map(|file| {
            (
                filesystem::identity(&file.path),
                file.inspection.run_node.clone(),
            )
        })
        .collect();
    // `--repository` names the one repository of the local inputs, so it is not read for several.
    let named = args
        .repository
        .as_deref()
        .filter(|_| github_dirs.len() == 1);
    // Each config group reads secret scanning with its own settings, so a directory's `missing-security-tooling`
    // follows its config.
    let secret_reads = per_config(
        &github_dirs,
        &mut configs,
        &mut settings,
        |dirs, settings| {
            dirs.iter()
                .map(|_| named.map(|name| rules::detect_secret_scanning(name, settings)))
                .collect()
        },
    );
    let secrets: Vec<((PathBuf, bool), usize)> = github_dirs
        .iter()
        .zip(secret_reads)
        .map(|((github, owner), read)| {
            let secret = read.is_some_and(|checked| secret_scanning(checked, &mut errors));
            ((github.clone(), secret), *owner)
        })
        .collect();
    let mut repository = per_config(&secrets, &mut configs, &mut settings, |dirs, settings| {
        engine::parallel_map(dirs, |(github, secret)| {
            let root = github.parent().unwrap_or(Path::new("")).to_path_buf();
            rules::detect_repository(
                &LocalTree::new(root, &parsed),
                settings,
                &runs,
                *secret,
                named,
            )
        })
    });
    repository.extend(per_config(
        &dependabot,
        &mut configs,
        &mut settings,
        |paths, settings| {
            paths
                .iter()
                .map(|path| rules::detect_dependabot(path, settings))
                .collect()
        },
    ));
    let mut repository: Vec<Located> = repository
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect();
    // A GitHub API failure (rate limit, 5xx, network, bad token) skips only the online checks that
    // needed the answer; the rest is still reported. The scan is then incomplete and exits 2
    // without writing fixes, so CI does not pass on checks that never ran. A settings read the token
    // is not permitted to make is expected in Actions and only skips `repo-org-settings`.
    if let Some(github) = &settings.github {
        for failure in github.failures() {
            let message = format!("{failure}; online checks that needed it were skipped");
            report::warning(format_args!("{message}, so the scan is incomplete"));
            errors.push(RunError::Skipped(message));
        }
    }
    if let Some(name) = &args.repository {
        let first = [(paths[0].clone(), owners[0])];
        let checked = per_config(&first, &mut configs, &mut settings, |scanned, settings| {
            vec![rules::detect_settings(name, &scanned[0], settings)]
        });
        for result in checked {
            add_settings(result, &mut repository, &mut errors);
        }
    }
    Ok(Scan {
        files,
        repository,
        errors,
        followed: followed.files,
    })
}

/// Follows the calls of each config's files with that config (`follow::follow`).
fn follow_calls(
    github: &GitHub,
    files: &[FileReport],
    owners: &[usize],
    configs: &mut [Config],
    settings: &mut policy::Settings,
) -> Followed {
    let mut followed = Followed::default();
    for (owner, config) in configs.iter_mut().enumerate() {
        let roots: Vec<&FileReport> = files
            .iter()
            .zip(owners)
            .filter(|(_, of)| **of == owner)
            .map(|(file, _)| file)
            .collect();
        if roots.is_empty() {
            continue;
        }
        std::mem::swap(&mut settings.config, config);
        let found = follow::follow(github, &roots, settings);
        std::mem::swap(&mut settings.config, config);
        followed.files.extend(found.files);
        followed.errors.extend(found.errors);
    }
    followed
}

/// The workflows of every input, each scanned once.
fn discover(inputs: &[(PathBuf, usize)]) -> Result<Vec<(PathBuf, usize)>, String> {
    let mut workflows = Vec::new();
    for (path, input) in inputs {
        let found = filesystem::discover(path)?;
        workflows.extend(found.into_iter().map(|workflow| (workflow, *input)));
    }
    workflows.sort();
    let mut seen = HashSet::new();
    workflows.retain(|(path, _)| seen.insert(filesystem::identity(path)));
    // A link to another scanned workflow is reported, and fixed, once through its target.
    workflows.retain(|(path, _)| {
        filesystem::link_target(path).is_none_or(|target| !seen.contains(&target))
    });
    Ok(workflows)
}

/// The repository root of each input that has one (`filesystem::repository_root`), each once.
fn repository_roots(paths: &[PathBuf]) -> Vec<(PathBuf, usize)> {
    let mut roots: Vec<(PathBuf, usize)> = paths
        .iter()
        .zip(0..)
        .filter_map(|(path, input)| filesystem::repository_root(path).map(|root| (root, input)))
        .collect();
    roots.sort();
    let mut seen = HashSet::new();
    roots.retain(|(root, _)| seen.insert(fs::canonicalize(root).unwrap_or_else(|_| root.clone())));
    roots
}

/// The files a scan reported and the ones it could not read or parse.
struct Found<'a> {
    files: &'a mut Vec<FileReport>,
    errors: &'a mut Vec<RunError>,
    /// The index of the config of each file in `files`.
    owners: Vec<usize>,
}

impl Found<'_> {
    /// Adds the file at `path`; `base` is where its fix may be written from, and `None` for a
    /// file that is never written.
    fn add(
        &mut self,
        path: PathBuf,
        base: Option<&Path>,
        owner: usize,
        inspected: Result<engine::Inspection, String>,
    ) {
        match inspected {
            Ok(inspection) => {
                self.files.push(FileReport {
                    path,
                    base: base.map(Path::to_path_buf),
                    inspection,
                    unwritten: None,
                    reached: None,
                });
                self.owners.push(owner);
            }
            Err(message) => {
                report::error(format_args!("{}: {message}", path.display()));
                self.errors.push(RunError::File { path, message });
            }
        }
    }
}

/// Inspects the actions each repository root runs or publishes (`tree::actions`), with the
/// config of the input that owns the root.
fn repository_actions(
    roots: &[(PathBuf, usize)],
    found: &mut Found,
    configs: &mut [Config],
    settings: &mut policy::Settings,
    apply_fixes: bool,
) -> Result<HashSet<PathBuf>, String> {
    let scanned_paths =
        found
            .files
            .iter()
            .map(|file| &file.path)
            .chain(found.errors.iter().filter_map(|error| match error {
                RunError::File { path, .. } => Some(path),
                _ => None,
            }));
    // `LocalTree::identity`: the file every link to it resolves to.
    let mut seen: HashSet<PathBuf> = scanned_paths.map(|path| canonical(path)).collect();
    let mut called_actions = HashSet::new();
    let unread = Scanned::new();
    for (root, owner) in roots {
        let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let called: Vec<String> = found
            .files
            .iter()
            .filter(|file| filesystem::identity(&file.path).starts_with(&resolved))
            .flat_map(|file| file.inspection.local_actions.iter().cloned())
            .collect();
        let tree = LocalTree::new(root.clone(), &unread);
        called_actions.extend(tree::actions(&tree, called, &mut seen, |batch| {
            let paths: Vec<(PathBuf, usize)> =
                batch.iter().map(|path| (tree.path(path), *owner)).collect();
            let inspections = per_config(&paths, configs, settings, |paths, settings| {
                engine::inspect_files(paths, apply_fixes, settings)
            });
            let mut called = Vec::with_capacity(paths.len());
            for ((path, _), inspected) in paths.into_iter().zip(inspections) {
                let calls = inspected
                    .as_ref()
                    .map(|inspection| inspection.local_actions.clone())
                    .unwrap_or_default();
                called.push(calls);
                found.add(path, Some(root), *owner, inspected);
            }
            called
        })?);
    }
    Ok(called_actions)
}

/// The identity `repository_actions` compares a scanned file by: its canonical path, or the
/// canonical parent joined with its name when the file itself cannot be resolved.
fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| filesystem::identity(path))
}

/// The findings that need the whole scan's call graph, for a file that a scanned file calls.
fn called_findings(
    file: &FileReport,
    settings: &policy::Settings,
) -> Result<Vec<rules::Finding>, String> {
    let workflow = file
        .inspection
        .kind
        .parse(file.inspection.source.text.clone())?;
    rules::called_action(&workflow, settings, &file_name(&file.path))
}

/// The base name of `path`, as a report names it.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The directory above `.github/workflows` that holds a workflow file, where GitHub resolves its
/// `./` paths. Another file has none known, so its calls are not checked.
fn workflow_root(path: &Path) -> Option<PathBuf> {
    let workflows = path.parent()?;
    let github = workflows.parent()?;
    if workflows.file_name()? != "workflows" || github.file_name()? != ".github" {
        return None;
    }
    let root = github.parent()?;
    Some(if root.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        root.to_path_buf()
    })
}

/// Adds the findings of the job-level calls each workflow makes to a reusable workflow of its
/// repository (`rules::reusable_calls`, `rules::reusable_chains`). `file_key` is the identity of a
/// scanned file, and `call_key` the identity of a path of the caller's repository; a local call
/// names the scanned file with the same identity. The graph is built from what each file recorded
/// while it was parsed, so only the callers that make a local call or get a flag are parsed again,
/// with the files they name, each once.
fn add_reusable(
    files: &mut [FileReport],
    owners: &[usize],
    configs: &mut [Config],
    settings: &mut policy::Settings,
    file_key: impl Fn(&FileReport) -> PathBuf,
    call_key: impl Fn(&FileReport, &str) -> Option<PathBuf>,
) -> Result<(), String> {
    let keys: HashMap<PathBuf, usize> = files
        .iter()
        .enumerate()
        .filter(|(_, file)| file.inspection.kind == Kind::Workflow)
        .map(|(position, file)| (file_key(file), position))
        .collect();
    let edges: Vec<Vec<rules::Edge>> = files
        .iter()
        .map(|file| {
            if file.inspection.kind != Kind::Workflow {
                return Vec::new();
            }
            file.inspection
                .reusable_uses
                .iter()
                .map(|uses| {
                    let callee = uses
                        .strip_prefix("./")
                        .and_then(|path| call_key(file, path))
                        .and_then(|key| keys.get(&key).copied());
                    rules::Edge {
                        uses: uses.clone(),
                        callee,
                    }
                })
                .collect()
        })
        .collect();
    let chains = rules::reusable_chains(&edges);
    let callers: Vec<usize> = (0..files.len())
        .filter(|&position| {
            !chains[position].is_empty()
                || edges[position]
                    .iter()
                    .any(|edge| edge.uses.starts_with("./"))
        })
        .collect();
    let mut needed: Vec<usize> = callers
        .iter()
        .flat_map(|&position| {
            std::iter::once(position).chain(edges[position].iter().filter_map(|edge| edge.callee))
        })
        .collect();
    needed.sort_unstable();
    needed.dedup();
    let parsed: HashMap<usize, Workflow> = {
        let shared: &[FileReport] = files;
        let parsed = engine::compute_map(&needed, |&position| {
            let file = &shared[position];
            file.inspection
                .kind
                .parse(file.inspection.source.text.clone())
                .ok()
        });
        needed
            .iter()
            .zip(parsed)
            .filter_map(|(position, workflow)| Some((*position, workflow?)))
            .collect()
    };
    let positions: Vec<(usize, usize)> = callers
        .iter()
        .map(|&position| (position, owners[position]))
        .collect();
    let found = per_config(&positions, configs, settings, |group, settings| {
        group
            .iter()
            .map(|&position| {
                let Some(caller) = parsed.get(&position) else {
                    return Ok(Vec::new());
                };
                let callee = |path: &str| {
                    let edge = edges[position]
                        .iter()
                        .find(|edge| edge.uses.strip_prefix("./") == Some(path))?;
                    parsed.get(&edge.callee?)
                };
                rules::reusable_calls(
                    caller,
                    callee,
                    settings,
                    &file_name(&files[position].path),
                    &chains[position],
                )
            })
            .collect()
    });
    for ((position, _), findings) in positions.into_iter().zip(found) {
        rules::add_called(&mut files[position].inspection.findings, findings?);
    }
    Ok(())
}

/// The `.github` directory of each input that has one, each once.
fn github_dirs(paths: &[PathBuf]) -> Vec<(PathBuf, usize)> {
    let mut github_dirs: Vec<(PathBuf, usize)> = paths
        .iter()
        .zip(0..)
        .filter_map(|(path, input)| filesystem::github_dir(path).map(|github| (github, input)))
        .collect();
    github_dirs.sort();
    let mut seen = HashSet::new();
    github_dirs.retain(|(github, _)| seen.insert(filesystem::identity(github)));
    github_dirs
}

/// Dependabot files outside the scanned `.github` directories, whose repository rules already
/// check them.
fn outside(
    dependabot: Vec<(PathBuf, usize)>,
    github_dirs: &[(PathBuf, usize)],
) -> Vec<(PathBuf, usize)> {
    let scanned: Vec<PathBuf> = github_dirs
        .iter()
        .filter_map(|(github, _)| github.canonicalize().ok())
        .collect();
    dependabot
        .into_iter()
        .filter(|(path, _)| {
            path.canonicalize()
                .ok()
                .and_then(|path| path.parent().map(Path::to_path_buf))
                .is_none_or(|parent| !scanned.contains(&parent))
        })
        .collect()
}

/// Places each repository-wide finding on the first scanned workflow inside its directory, in
/// path order.
fn anchor(repository: &mut [Located], files: &[FileReport]) {
    for located in repository {
        if let Place::Repository { anchor } = &mut located.place {
            // A remote repository is named `owner/repo@sha:` (`Tree::path`), the prefix of every
            // path in it, and no local directory is spelled that way.
            let remote = located.path.to_str().filter(|path| path.ends_with(':'));
            let directory = filesystem::identity(&located.path);
            let inside = |path: &Path| match remote {
                Some(root) => path.to_str().is_some_and(|path| path.starts_with(root)),
                None => filesystem::identity(path).starts_with(&directory),
            };
            *anchor = files
                .iter()
                .find(|file| inside(&file.path))
                .map(|file| file.path.clone());
        }
    }
}

/// Whether `--sarif-file` would replace an input of the scan, or any file in a `.github/workflows`
/// directory. Both sides are resolved first, so a relative path, an absolute one, and a symbolic
/// link to the same file match, and a target that does not exist yet is checked too.
fn sarif_replaces_input(target: &Path, scan: &Scan) -> bool {
    let target = filesystem::write_target(target);
    let errored = scan.errors.iter().filter_map(|error| match error {
        RunError::File { path, .. } => Some(path.as_path()),
        RunError::Skipped(_) => None,
    });
    let mut inputs = scan
        .files
        .iter()
        .map(|file| file.path.as_path())
        .chain(errored);
    target
        .ancestors()
        .any(|directory| directory.ends_with(".github/workflows"))
        || inputs.any(|input| filesystem::write_target(input) == target)
}

/// A workflow that failed to parse or an incomplete scan blocks every write, so those runs leave
/// every file as it was and report the original findings. A failed write still exits 2, after
/// the other files were written.
fn write_fixes(files: &mut [FileReport], errors: &[RunError]) {
    let blocked = if errors
        .iter()
        .any(|error| matches!(error, RunError::File { .. }))
    {
        Some("not written because a workflow failed to parse")
    } else if !errors.is_empty() {
        Some("not written because the scan is incomplete")
    } else {
        None
    };
    for file in files {
        let Some(outcome) = file
            .inspection
            .fix
            .as_ref()
            .filter(|outcome| outcome.applied() > 0)
        else {
            continue;
        };
        file.unwritten = match blocked {
            Some(reason) => Some(Unwritten::Blocked(reason.to_owned())),
            None => filesystem::replace(
                &file.path,
                file.base.as_deref().unwrap_or(Path::new("")),
                &file.inspection.source,
                &outcome.source,
            )
            .err()
            .map(|error| {
                report::error(format_args!("{}: {error}", file.path.display()));
                Unwritten::Failed(error)
            }),
        };
    }
}

/// Writes the reports and picks the exit status: 2 for a run failure, 1 for findings at the
/// `--fail-on` level, 0 otherwise.
fn finish(args: &Args, scan: &Scan) -> ExitCode {
    // `followed` is empty by now: `run` moved it into `files`.
    let Scan {
        files,
        repository,
        errors,
        followed: _,
    } = scan;
    if let Some(target) = &args.sarif_file
        && let Err(error) = std::fs::File::create(target)
            .and_then(|mut file| report::write_sarif(&mut file, files, repository, errors))
    {
        return fail(format_args!("{}: {error}", target.display()));
    }
    let format = args.format.unwrap_or(
        if std::env::var_os("GITHUB_ACTIONS").is_some_and(|value| value == "true") {
            report::Format::Github
        } else {
            report::Format::Text
        },
    );
    let findings = files
        .iter()
        .flat_map(|file| file.shown().1)
        .chain(repository.iter().map(|located| &located.finding));
    let status = if !report::failures(files, errors).is_empty() {
        ExitCode::from(2)
    } else if findings
        .map(|finding| finding.severity)
        .any(|severity| args.fail_on.matches(severity))
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    emit_with(status, |out| {
        report::write(format, files, repository, errors, args.modes.fix, out)
    })
}

/// Prints `text` and returns `status`.
fn emit(text: &str, status: ExitCode) -> ExitCode {
    emit_with(status, |out| out.write_all(text.as_bytes()))
}

/// Writes stdout through `write` and returns `status`. A reader that closed the pipe (`| head`)
/// wanted no more output, so that ends the run quietly; any other write failure exits 2.
fn emit_with(
    status: ExitCode,
    write: impl FnOnce(&mut dyn Write) -> std::io::Result<()>,
) -> ExitCode {
    let mut stdout = anstream::stdout().lock();
    match write(&mut stdout).and_then(|()| stdout.flush()) {
        Ok(()) => status,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => status,
        Err(error) => {
            report::error(format_args!("cannot write the report: {error}"));
            ExitCode::from(2)
        }
    }
}

/// Configs and, for each input path, the index of its config. `--config` (or its environment
/// variables) applies to every input; otherwise each input discovers its own, so the result never
/// depends on the order of the inputs. Inputs that find the same file share one entry.
fn load_configs(args: &Args, paths: &[PathBuf]) -> Result<(Vec<Config>, Vec<usize>), String> {
    let explicit = explicit_config(args);
    if args.no_config || explicit.is_some() {
        let config = match explicit.filter(|_| !args.no_config) {
            Some(path) => Config::load(&path)?,
            None => Config::default(),
        };
        return Ok((vec![config], vec![0; paths.len()]));
    }
    let mut found: Vec<Option<PathBuf>> = Vec::new();
    let mut configs = Vec::new();
    let mut owners = Vec::new();
    for input in paths {
        let discovered = Config::discover(input)?;
        let path = discovered.as_ref().map(|(path, _)| path.clone());
        let owner = match found.iter().position(|known| *known == path) {
            Some(owner) => owner,
            None => {
                found.push(path);
                configs.push(discovered.map(|(_, config)| config).unwrap_or_default());
                configs.len() - 1
            }
        };
        owners.push(owner);
    }
    Ok((configs, owners))
}

/// The config file `--config`, `CROSGHA_CONFIG`, or `ZIZMOR_CONFIG` names for every input; an
/// empty variable counts as unset.
fn explicit_config(args: &Args) -> Option<PathBuf> {
    args.config.clone().or_else(|| {
        ["CROSGHA_CONFIG", "ZIZMOR_CONFIG"]
            .iter()
            .filter_map(std::env::var_os)
            .find(|value| !value.is_empty())
            .map(PathBuf::from)
    })
}

/// Warns about config keys that no crosgha rule reads, so a file written for zizmor still loads.
fn warn_unused(configs: &[Config]) {
    for id in configs.iter().flat_map(rules::unknown_ids) {
        report::warning(format_args!(
            "`rules.{id}` matches no crosgha rule and is ignored"
        ));
    }
    for id in configs.iter().flat_map(rules::unused_options) {
        report::warning(format_args!(
            "`rules.{id}.config` has no crosgha equivalent and is ignored"
        ));
    }
}

/// Runs `run` once per config on the items it owns, with that config in `settings`. Results keep
/// the order of `items`.
fn per_config<T: Clone, R>(
    items: &[(T, usize)],
    configs: &mut [Config],
    settings: &mut policy::Settings,
    run: impl Fn(&[T], &policy::Settings) -> Vec<R>,
) -> Vec<R> {
    let mut results = Vec::with_capacity(items.len());
    for (owner, config) in configs.iter_mut().enumerate() {
        let (positions, group): (Vec<usize>, Vec<T>) = items
            .iter()
            .enumerate()
            .filter(|(_, (_, of))| *of == owner)
            .map(|(position, (item, _))| (position, item.clone()))
            .unzip();
        if group.is_empty() {
            continue;
        }
        std::mem::swap(&mut settings.config, config);
        results.extend(positions.into_iter().zip(run(&group, settings)));
        std::mem::swap(&mut settings.config, config);
    }
    results.sort_by_key(|(position, _)| *position);
    results.into_iter().map(|(_, result)| result).collect()
}

/// `github.com` uses api.github.com; Enterprise Server hosts serve the API under `/api/v3`.
/// A full URL is used as given. Host names compare case-insensitively, without a trailing slash.
fn api_url(host: &str) -> String {
    let host = host.trim_end_matches('/');
    if host.contains("://") {
        host.to_owned()
    } else if host.eq_ignore_ascii_case("github.com") {
        "https://api.github.com".to_owned()
    } else {
        format!("https://{host}/api/v3")
    }
}

fn run_hook(action: &HookAction) -> ExitCode {
    let result = match action {
        HookAction::Install { args } => {
            // A typo stored in the hook would block every later push, and anything but a plain
            // scan would edit files, always pass, or remove the hook on its first run.
            let parsed = Args::try_parse_from(
                std::iter::once("crosgha").chain(args.iter().map(String::as_str)),
            );
            let culprit = match &parsed {
                Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => Some("--help"),
                Err(error) if error.kind() == clap::error::ErrorKind::DisplayVersion => {
                    Some("--version")
                }
                Err(_) => None,
                Ok(parsed) => match &parsed.command {
                    Some(command) => Some(command.name()),
                    None => parsed.modes.flag(),
                },
            };
            match (parsed, culprit) {
                (_, Some(culprit)) => Err(format!(
                    "`{culprit}` cannot be stored in the pre-push hook, which only scans; \
                     pass scan options such as --offline or --persona"
                )),
                (Err(error), None) => Err(error.to_string()),
                (Ok(_), None) => {
                    hook::install(args).map(|hook| format!("Installed {}.", hook.display()))
                }
            }
        }
        HookAction::Uninstall => hook::uninstall().map(|removed| match removed {
            Some(hook) => format!("Removed {}.", hook.display()),
            None => "No pre-push hook to remove.".to_owned(),
        }),
    };
    match result {
        Ok(message) => emit(&format!("{message}\n"), ExitCode::SUCCESS),
        Err(error) => fail(error),
    }
}

fn run_migrate(
    tool: migrate::Tool,
    action: Option<(String, String)>,
    path: &std::path::Path,
) -> ExitCode {
    use std::fmt::Write as _;

    let resolved = match action {
        Some(action) => Ok(action),
        None => latest_release(),
    };
    let result =
        resolved.and_then(|(action, version)| migrate::run(path, tool, &action, Some(&version)));
    match result {
        Ok(summary) => {
            for note in &summary.notes {
                report::note(note);
            }
            let mut text = format!(
                "Migrated {} step(s) in {} workflow file(s).\n",
                summary.steps, summary.files
            );
            if let Some(config) = &summary.config {
                let _ = writeln!(text, "Wrote {}.", config.display());
            }
            emit(&text, ExitCode::SUCCESS)
        }
        Err(error) => fail(error),
    }
}

/// `owner/repo@sha` and tag of the latest crosgha release, from Cargo.toml's `repository`.
fn latest_release() -> Result<(String, String), String> {
    let repository = env!("CARGO_PKG_REPOSITORY").trim_start_matches("https://github.com/");
    let token = ["GH_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|token| !token.is_empty()))
        .ok_or(
            "pass --action and --action-version, or set GH_TOKEN to look up the latest release",
        )?;
    let host = std::env::var("GH_HOST").unwrap_or_else(|_| "github.com".to_owned());
    let github = GitHub::new(&api_url(&host), token);
    let release = github
        .get(&format!("/repos/{repository}/releases/latest"))?
        .ok_or_else(|| format!("{repository} has no release yet"))?;
    let tag = release
        .get("tag_name")
        .and_then(|tag| tag.as_str())
        .ok_or("release has no tag")?
        .to_owned();
    let commit = github
        .get(&format!("/repos/{repository}/commits/{tag}"))?
        .ok_or_else(|| format!("tag {tag} not found"))?;
    let sha = commit
        .get("sha")
        .and_then(|sha| sha.as_str())
        .ok_or("tag has no commit")?;
    Ok((format!("{repository}@{sha}"), tag))
}
