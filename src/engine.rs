use std::num::NonZero;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::filesystem::{self, Source};
use crate::fix::{self, FixOutcome};
use crate::policy::{Calls, Settings};
use crate::rules::{self, Call, Finding};
use crate::workflow::Kind;

pub struct Inspection {
    pub kind: Kind,
    /// The source the findings' lines point into.
    pub source: Source,
    pub findings: Vec<Finding>,
    pub fix: Option<FixOutcome>,
    /// Local actions the file calls (`uses: ./path`), which the scan inspects next.
    pub local_actions: Vec<String>,
    /// The `uses` of each job-level call to a reusable workflow, local or not, which the scan
    /// resolves after it has read them all.
    pub reusable_uses: Vec<String>,
    /// Actions of other repositories the file's steps call, which `--follow-actions` reads.
    pub calls: Vec<Call>,
    /// The name and `workflow_run` triggers the repository chain rule reads, taken from this parse.
    pub run_node: rules::RunNode,
}

/// Parses `source` as `kind` and runs the rules that read that kind of file, wherever the source
/// came from.
pub fn inspect(
    source: Source,
    kind: Kind,
    apply_fixes: bool,
    settings: &Settings,
    file: &str,
) -> Result<Inspection, String> {
    let workflow = kind.parse(source.text.clone())?;
    let findings = rules::detect_all(&workflow, settings, file)?;
    let local_actions = rules::local_actions(&workflow);
    let reusable_uses = rules::reusable_uses(&workflow);
    let run_node = rules::workflow_run_node(&workflow);
    let calls = match settings.calls {
        Calls::Collect => rules::calls(&workflow)?,
        Calls::Skip => Vec::new(),
    };
    // Without a proposal the fix pass would only scan the same source again.
    let fix = if apply_fixes && findings.iter().any(|finding| finding.fix.is_some()) {
        Some(fix::apply(workflow, &findings, settings, file)?)
    } else {
        None
    };
    Ok(Inspection {
        kind,
        source,
        findings,
        fix,
        local_actions,
        reusable_uses,
        calls,
        run_node,
    })
}

/// Reads and inspects `paths` in parallel, each as the kind its name says (`filesystem::kind`).
pub fn inspect_files(
    paths: &[PathBuf],
    apply_fixes: bool,
    settings: &Settings,
) -> Vec<Result<Inspection, String>> {
    let inspect_file = |path: &PathBuf| {
        let file = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let kind = filesystem::kind(path);
        // A symbolic link is refused only if a fix has to be written through it.
        filesystem::read(path)
            .map_err(|error| format!("cannot read {}: {error}", kind.noun()))
            .and_then(|source| inspect(source, kind, apply_fixes, settings, &file))
    };
    // Online rules wait for the GitHub API, so there every core helps.
    if settings.github.is_some() {
        parallel_map(paths, inspect_file)
    } else {
        compute_map(paths, inspect_file)
    }
}

/// Maps `items` on every available core. Results keep the order of `items`, so reports stay
/// deterministic.
pub fn parallel_map<T: Sync, R: Send>(items: &[T], map: impl Fn(&T) -> R + Sync) -> Vec<R> {
    map_with(cores(), items, map)
}

/// `parallel_map` for work that waits for no network, on one core in a musl build. The threads of a
/// musl build share one allocator lock, and parsing allocates all the time: v0.27.0 took about 2 s
/// for 892 workflows on one core and 11 to 14 s on 12 cores.
pub fn compute_map<T: Sync, R: Send>(items: &[T], map: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = if cfg!(target_env = "musl") {
        1
    } else {
        cores()
    };
    map_with(workers, items, map)
}

fn cores() -> usize {
    thread::available_parallelism().map_or(1, NonZero::get)
}

fn map_with<T: Sync, R: Send>(workers: usize, items: &[T], map: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let workers = workers.min(items.len());
    let mut done: Vec<(usize, R)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    // Items differ widely in cost, so each worker takes the next one when free.
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            break done;
                        };
                        done.push((index, map(item)));
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}
