use std::borrow::Cow;
use std::fmt::{Display, Write};
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};

use anstyle::{AnsiColor, Style};
use clap::ValueEnum;

use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use crate::engine::Inspection;
use crate::policy::Severity;
use crate::rules::{self, Finding, Located, Place, Rule};
use crate::workflow::Kind;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Format {
    /// Diagnostics with source snippets for people; `plain` is zizmor's name for it.
    #[value(alias = "plain")]
    Text,
    Json,
    Sarif,
    /// GitHub workflow command annotations, zizmor's `github` format.
    Github,
    /// One brief line per finding for AI agents.
    Agent,
}

/// Writes the report in `format` to `out`. JSON streams its findings as they are written; the other
/// formats are built in full first. `fix` is whether `--fix` was requested; each file's `unwritten`
/// says whether its fixes reached the disk.
pub fn write(
    format: Format,
    files: &[FileReport],
    repository: &[Located],
    errors: &[RunError],
    fix: bool,
    out: &mut dyn io::Write,
) -> io::Result<()> {
    match format {
        Format::Text => out.write_all(text(files, repository, errors, fix).as_bytes()),
        Format::Json => write_json(out, files, repository, errors),
        Format::Sarif => write_sarif(out, files, repository, errors),
        Format::Github => out.write_all(github(files, repository).as_bytes()),
        Format::Agent => out.write_all(agent(files, repository).as_bytes()),
    }
}

pub struct FileReport {
    pub path: PathBuf,
    /// The directory the scan reached `path` from; a fix is never written through a symbolic link
    /// below it. `None` for a remote file, which is never written.
    pub base: Option<PathBuf>,
    pub inspection: Inspection,
    /// Why the verified fixes of this file are not on disk.
    pub unwritten: Option<Unwritten>,
    /// How `--follow-actions` reached a file of another repository; `None` for a scanned file.
    pub reached: Option<Reached>,
}

/// The `uses:` lines that lead from scanned files to an action of another repository.
pub struct Reached {
    /// The shortest chain from each scanned `uses:` line that reaches the file, in scan order;
    /// each starts at that line and ends at the line that calls this file.
    pub chains: Vec<Vec<Link>>,
    /// For each finding, the chains it is reported through: those whose first line does not
    /// ignore it.
    pub through: Vec<Vec<usize>>,
}

/// One `uses:` line of a chain, with the span of its key.
#[derive(Clone)]
pub struct Link {
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub uses: String,
}

pub enum Unwritten {
    /// The run did not write any fix.
    Blocked(String),
    /// Writing this file failed, which makes the run exit 2.
    Failed(String),
}

impl Unwritten {
    fn reason(&self) -> &str {
        match self {
            Unwritten::Blocked(reason) | Unwritten::Failed(reason) => reason,
        }
    }
}

impl FileReport {
    /// The source and findings to report: what remains in the written fix, or the original.
    pub fn shown(&self) -> (&str, &[Finding]) {
        match (&self.inspection.fix, &self.unwritten) {
            (Some(outcome), None) => (&outcome.source, &outcome.remaining),
            _ => (&self.inspection.source.text, &self.inspection.findings),
        }
    }

    /// Fixes written to the file.
    pub fn fixed(&self) -> usize {
        match (&self.inspection.fix, &self.unwritten) {
            (Some(outcome), None) => outcome.applied(),
            _ => 0,
        }
    }
}

/// What kept the run from checking everything, which makes it exit 2. The text formats print it
/// on stderr as it happens; JSON and SARIF carry it so CI consumers see the failure.
pub enum RunError {
    /// A workflow that could not be read or parsed.
    File { path: PathBuf, message: String },
    /// A GitHub API failure whose online checks were skipped.
    Skipped(String),
}

/// Everything that makes the run exit 2, with the file it concerns: the run errors and the
/// fixes that failed to write.
pub fn failures<'a>(
    files: &'a [FileReport],
    errors: &'a [RunError],
) -> Vec<(Option<&'a Path>, &'a str)> {
    let unreadable = errors.iter().filter_map(|error| match error {
        RunError::File { path, message } => Some((Some(path.as_path()), message.as_str())),
        RunError::Skipped(_) => None,
    });
    let unwritten = files.iter().filter_map(|file| match &file.unwritten {
        Some(Unwritten::Failed(message)) => Some((Some(file.path.as_path()), message.as_str())),
        _ => None,
    });
    let skipped = errors.iter().filter_map(|error| match error {
        RunError::Skipped(message) => Some((None, message.as_str())),
        RunError::File { .. } => None,
    });
    unreadable.chain(unwritten).chain(skipped).collect()
}

/// rustc-style diagnostics with the offending source line, then a summary. The styles are
/// ANSI codes that `anstream` strips unless stdout is a color terminal.
fn text(files: &[FileReport], repository: &[Located], errors: &[RunError], fix: bool) -> String {
    let texts = Texts::new(files, repository);
    let mut output = String::new();
    let mut shown = Vec::new();
    for item in reported(files, repository, &texts) {
        diagnostic(&mut output, &item);
        shown.push(item.finding);
    }
    for attempt in attempts(files, &texts) {
        if let Some(reason) = attempt.reason {
            let finding = attempt.finding;
            let _ = writeln!(
                output,
                "Not fixed: {}:{}:{} [{}]: {reason}",
                attempt.path.display(),
                finding.line,
                char_column(Some(attempt.lines), finding.line, finding.column),
                finding.rule.id
            );
        }
    }
    let fixed: usize = files.iter().map(FileReport::fixed).sum();
    let failures = failures(files, errors);
    let failed = match failures.iter().filter(|(path, _)| path.is_some()).count() {
        0 => String::new(),
        failed => {
            let level = style(Severity::Error);
            format!(" ({level}{failed} failed{level:#})")
        }
    };
    if fixed > 0 {
        let _ = writeln!(
            output,
            "{SUCCESS}Fixed{SUCCESS:#} {} in {}{failed}.",
            count(fixed, "finding"),
            files_count(files.iter().filter(|file| file.fixed() > 0))
        );
        if !shown.is_empty() {
            let _ = writeln!(
                output,
                "Remaining: {}{}.",
                count(shown.len(), "finding"),
                breakdown(&shown)
            );
        }
    } else if shown.is_empty() {
        let mark = match failures.is_empty() {
            true => format!("{SUCCESS}✓{SUCCESS:#} "),
            false => String::new(),
        };
        let checked = files_count(files);
        let _ = writeln!(output, "{mark}Checked {checked}{failed}: no findings.");
    } else {
        let _ = writeln!(
            output,
            "Checked {}{failed}: {}{}.",
            files_count(files),
            count(shown.len(), "finding"),
            breakdown(&shown)
        );
        // A file of another repository is never fixed.
        let fixable = reported(files, repository, &texts)
            .iter()
            .filter(|item| item.via.is_none() && item.finding.fix.is_some())
            .count();
        if fixable > 0 && !fix {
            let _ = writeln!(
                output,
                "{} a fix: rerun with {BOLD}--fix{BOLD:#}.",
                match fixable {
                    1 => "1 finding has".to_owned(),
                    _ => format!("{fixable} findings have"),
                }
            );
        }
    }
    if errors
        .iter()
        .any(|error| matches!(error, RunError::Skipped(_)))
    {
        let level = style(Severity::Error);
        let _ = writeln!(
            output,
            "{level}The scan is incomplete:{level:#} checks that needed a failed GitHub API \
             request did not run."
        );
    }
    output
}

const BOLD: Style = Style::new().bold();
const GUTTER: Style = AnsiColor::Blue.on_default().bold();
const SUCCESS: Style = AnsiColor::Green.on_default().bold();

fn style(severity: Severity) -> Style {
    match severity {
        Severity::Error => AnsiColor::Red.on_default().bold(),
        Severity::Warning => AnsiColor::Yellow.on_default().bold(),
        Severity::Note => AnsiColor::Cyan.on_default().bold(),
    }
}

/// `3 findings`, `1 workflow file`.
fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// `2 workflow files`, `1 action file`, `2 workflow files and 1 action file`, or with actions
/// of other repositories, `1 workflow file, 1 action file, and 3 referenced actions`.
fn files_count<'a>(files: impl IntoIterator<Item = &'a FileReport>) -> String {
    let mut workflows = 0;
    let mut actions = 0;
    let mut referenced = 0;
    for file in files {
        match (&file.reached, file.inspection.kind) {
            (Some(_), _) => referenced += 1,
            (None, Kind::Action) => actions += 1,
            (None, Kind::Workflow) => workflows += 1,
        }
    }
    let mut parts: Vec<String> = [
        (workflows, "workflow file"),
        (actions, "action file"),
        (referenced, "referenced action"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, noun)| count(n, noun))
    .collect();
    match parts.len() {
        0 => count(0, "workflow file"),
        1 => parts.remove(0),
        2 => parts.join(" and "),
        _ => {
            let last = parts.pop().unwrap_or_default();
            format!("{}, and {last}", parts.join(", "))
        }
    }
}

/// ` (1 error, 2 notes)`, colored by severity, skipping severities without findings.
fn breakdown(findings: &[&Finding]) -> String {
    let parts: Vec<String> = [Severity::Error, Severity::Warning, Severity::Note]
        .into_iter()
        .filter_map(|severity| {
            let n = findings
                .iter()
                .filter(|finding| finding.severity == severity)
                .count();
            let level = style(severity);
            (n > 0).then(|| format!("{level}{}{level:#}", count(n, severity.as_str())))
        })
        .collect();
    format!(" ({})", parts.join(", "))
}

fn diagnostic(output: &mut String, item: &Reported) {
    let Reported {
        path,
        finding,
        lines,
        ref via,
        ..
    } = *item;
    let level = style(finding.severity);
    let _ = writeln!(
        output,
        "{level}{}[{}]{level:#}{BOLD}: {}{BOLD:#}",
        finding.severity.as_str(),
        finding.rule.id,
        finding.message
    );
    let text = lines.and_then(|lines| lines.get(finding.line));
    let number = finding.line.to_string();
    let pad = " ".repeat(number.len());
    match (finding.line, text) {
        (0, _) => {
            let _ = writeln!(output, "{pad}{GUTTER}-->{GUTTER:#} {}", path.display());
        }
        _ => {
            let _ = writeln!(
                output,
                "{pad}{GUTTER}-->{GUTTER:#} {}:{}:{}",
                path.display(),
                finding.line,
                char_column(lines, finding.line, finding.column)
            );
        }
    }
    if let Some(text) = text {
        // Columns are byte offsets; a span past the line's end (a multi-line node) stops there.
        let start = finding.column.saturating_sub(1).min(text.len());
        let end = match finding.end_line == finding.line {
            true => finding.end_column.saturating_sub(1).min(text.len()),
            false => text.trim_end().len(),
        };
        // ponytail: one space per char, so wide (CJK) characters misalign the carets; use
        // unicode-width if that shows up in real workflows.
        let indent: String = text
            .get(..start)
            .unwrap_or_default()
            .chars()
            .map(|c| if c == '\t' { '\t' } else { ' ' })
            .collect();
        let carets = "^".repeat(
            text.get(start..end)
                .map_or(0, |span| span.chars().count())
                .max(1),
        );
        let _ = writeln!(output, "{pad} {GUTTER}|{GUTTER:#}");
        let _ = writeln!(output, "{GUTTER}{number} |{GUTTER:#} {text}");
        let _ = writeln!(
            output,
            "{pad} {GUTTER}|{GUTTER:#} {indent}{level}{carets} {}{level:#}",
            finding.location
        );
        let _ = writeln!(output, "{pad} {GUTTER}|{GUTTER:#}");
    } else {
        let _ = writeln!(
            output,
            "{pad} {GUTTER}={GUTTER:#} {BOLD}at{BOLD:#}: {}",
            finding.location
        );
    }
    if let Some(via) = via {
        let _ = writeln!(
            output,
            "{pad} {GUTTER}={GUTTER:#} {BOLD}via{BOLD:#}: {}",
            chain(via[0])
        );
        if via.len() > 1 {
            let _ = writeln!(
                output,
                "{pad} {GUTTER}={GUTTER:#} {BOLD}via{BOLD:#}: {} (`--format json` lists every chain)",
                others(via.len() - 1)
            );
        }
    }
    let _ = writeln!(
        output,
        "{pad} {GUTTER}={GUTTER:#} {BOLD}help{BOLD:#}: {}",
        finding.rule.summary
    );
    let equivalents = finding.rule.equivalents_suffix();
    let mut notes = Vec::new();
    if finding.rule.tag != finding.rule.id {
        notes.push(format!("taxonomy tag `{}`", finding.rule.tag));
    }
    if let Some(named) = equivalents
        .strip_prefix(" (")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        notes.push(format!("same as {named}"));
    }
    if !notes.is_empty() {
        let _ = writeln!(
            output,
            "{pad} {GUTTER}={GUTTER:#} {BOLD}note{BOLD:#}: {}",
            notes.join("; ")
        );
    }
    output.push('\n');
}

pub fn rules() -> String {
    let catalog: Vec<(&Rule, &str)> = crate::rules::all().collect();
    let width = |field: fn(&Rule) -> &str| {
        catalog
            .iter()
            .map(|(rule, _)| field(rule).len())
            .max()
            .unwrap_or_default()
    };
    let (id, tag) = (width(|rule| rule.id), width(|rule| rule.tag));
    catalog
        .iter()
        .map(|(rule, scope)| {
            let level = style(rule.severity);
            let actions = rules::action_checks(rule);
            let actions = match actions.is_empty() {
                true => "-".to_owned(),
                false => actions.join(","),
            };
            format!(
                "{BOLD}{:id$}{BOLD:#}  {:tag$}  {level}{:7}{level:#}  {:8}  {scope:10}  {actions}\n",
                rule.id,
                rule.tag,
                rule.severity.as_str(),
                rule.persona.as_str()
            )
        })
        .collect()
}

/// `error: message` on stderr, styled like the report.
pub fn error(message: impl Display) {
    let level = style(Severity::Error);
    anstream::eprintln!("{level}error{level:#}: {message}");
}

pub fn warning(message: impl Display) {
    let level = style(Severity::Warning);
    anstream::eprintln!("{level}warning{level:#}: {message}");
}

pub fn note(message: impl Display) {
    let level = style(Severity::Note);
    anstream::eprintln!("{level}note{level:#}: {message}");
}

/// The `--list-rules` catalog with the fields SARIF rule descriptors carry.
pub fn rules_json() -> String {
    let rules: Vec<Value> = crate::rules::all()
        .map(|(rule, scope)| {
            json!({
                "id": rule.id,
                "tag": rule.tag,
                "severity": rule.severity.as_str(),
                "persona": rule.persona.as_str(),
                "scope": scope,
                "actions": rules::action_checks(rule),
                "summary": rule.summary,
                "equivalents": equivalents(rule),
                "configurable": rule.configurable,
            })
        })
        .collect();
    let report = json!({
        "version": 1,
        "tool": { "name": "crosgha", "version": env!("CARGO_PKG_VERSION") },
        "rules": rules,
    });
    format!("{report:#}\n")
}

/// A text split into lines once. `get(n)` is `text.lines().nth(n - 1)`, so a finding's line is an
/// index, not a walk from the top of the file.
struct Lines<'a>(Vec<&'a str>);

impl<'a> Lines<'a> {
    fn new(text: &'a str) -> Self {
        Self(text.lines().collect())
    }

    fn get(&self, line: usize) -> Option<&'a str> {
        self.0.get(line.checked_sub(1)?).copied()
    }
}

/// The text a file's findings point into, and the text as read when a fix changed it.
struct FileLines<'a> {
    shown: Lines<'a>,
    original: Lines<'a>,
}

/// Every text a report points into, split once. Entries line up with `files` and `repository`.
struct Texts<'a> {
    files: Vec<FileLines<'a>>,
    /// `None` for a repository-wide finding, which points at no file.
    repository: Vec<Option<Lines<'a>>>,
}

impl<'a> Texts<'a> {
    fn new(files: &'a [FileReport], repository: &'a [Located]) -> Self {
        Self {
            files: files
                .iter()
                .map(|file| FileLines {
                    shown: Lines::new(file.shown().0),
                    original: Lines::new(&file.inspection.source.text),
                })
                .collect(),
            repository: repository
                .iter()
                .map(|located| match &located.place {
                    Place::File(source) => Some(Lines::new(source)),
                    Place::Repository { .. } => None,
                })
                .collect(),
        }
    }
}

/// A reported finding and where it points.
struct Reported<'a> {
    path: &'a Path,
    finding: &'a Finding,
    /// The lines the finding's span points into; `None` for a repository-wide finding.
    lines: Option<&'a Lines<'a>>,
    /// The workflow and text a repository-wide finding is placed on in annotations and SARIF.
    anchor: Option<(&'a Path, &'a str)>,
    /// For a finding in another repository's action, the chains of `uses:` lines it is reported
    /// through; never empty.
    via: Option<Vec<&'a [Link]>>,
}

/// `.github/workflows/ci.yml:14 `org/a@v1` > org/a@<sha>:action.yml:8 `org/b@v2``
fn chain(links: &[Link]) -> String {
    let hops: Vec<String> = links
        .iter()
        .map(|link| format!("{}:{} `{}`", relative(&link.path), link.line, link.uses))
        .collect();
    hops.join(" > ")
}

/// The first chain, and how many other scanned `uses:` lines also lead to the finding.
fn via_text(via: &[&[Link]]) -> String {
    match via {
        [] => String::new(),
        [first] => chain(first),
        [first, rest @ ..] => format!("{}; {}", chain(first), others(rest.len())),
    }
}

fn others(n: usize) -> String {
    match n {
        1 => "1 more scanned `uses:` line leads here".to_owned(),
        _ => format!("{n} more scanned `uses:` lines lead here"),
    }
}

/// The lines a scanned or followed file at `path` is reported with.
fn lines_of<'a>(files: &[FileReport], texts: &'a Texts<'a>, path: &Path) -> Option<&'a Lines<'a>> {
    let index = files.iter().position(|file| file.path == path)?;
    Some(&texts.files[index].shown)
}

/// Where annotations, SARIF, and agent lines place `item`: its own file and span, or, for a
/// finding in another repository's action, the scanned `uses:` line its first chain starts at,
/// since code scanning and editors can open only files of the scanned repository. The second
/// value is the prefix that then names the finding's own file and line in the message.
fn placed<'a>(
    files: &[FileReport],
    texts: &'a Texts<'a>,
    item: &Reported<'a>,
) -> (Placement<'a>, String) {
    let finding = item.finding;
    match &item.via {
        Some(via) => {
            let root = &via[0][0];
            let placement = Placement {
                path: &root.path,
                lines: lines_of(files, texts, &root.path),
                line: root.line,
                column: root.column,
                end_line: root.end_line,
                end_column: root.end_column,
            };
            let prefix = format!("{}:{}: ", relative(item.path), finding.line);
            (placement, prefix)
        }
        None => (
            Placement {
                path: item.path,
                lines: item.lines,
                line: finding.line,
                column: finding.column,
                end_line: finding.end_line,
                end_column: finding.end_column,
            },
            String::new(),
        ),
    }
}

/// A file span that a report points at.
struct Placement<'a> {
    path: &'a Path,
    lines: Option<&'a Lines<'a>>,
    line: usize,
    column: usize,
    end_line: usize,
    end_column: usize,
}

/// ` (via ...)` after the message of a finding in another repository's action.
fn via_suffix(item: &Reported) -> String {
    item.via
        .as_ref()
        .map(|via| format!(" (via {})", via_text(via)))
        .unwrap_or_default()
}

/// Every reported finding: what remains after `--fix`, or everything found.
fn reported<'a>(
    files: &'a [FileReport],
    repository: &'a [Located],
    texts: &'a Texts<'a>,
) -> Vec<Reported<'a>> {
    let workflows = files.iter().zip(&texts.files).flat_map(|(file, lines)| {
        file.shown()
            .1
            .iter()
            .enumerate()
            .map(move |(index, finding)| Reported {
                path: &file.path,
                finding,
                lines: Some(&lines.shown),
                anchor: None,
                via: file.reached.as_ref().map(|reached| {
                    reached.through[index]
                        .iter()
                        .map(|chain| reached.chains[*chain].as_slice())
                        .collect()
                }),
            })
    });
    let repository = repository
        .iter()
        .zip(&texts.repository)
        .map(|(located, lines)| {
            let (lines, anchor) = match &located.place {
                Place::File(_) => (lines.as_ref(), None),
                Place::Repository { anchor } => {
                    let anchor = anchor.as_ref().and_then(|anchor| {
                        let file = files.iter().find(|file| file.path == *anchor)?;
                        Some((file.path.as_path(), file.shown().0))
                    });
                    (None, anchor)
                }
            };
            Reported {
                path: &located.path,
                finding: &located.finding,
                lines,
                anchor,
                via: None,
            }
        });
    workflows.chain(repository).collect()
}

/// A proposed fix, its status, and why it is not in the file.
struct FixReport<'a> {
    path: &'a Path,
    /// The lines `finding`'s span points into.
    lines: &'a Lines<'a>,
    finding: &'a Finding,
    status: &'static str,
    reason: Option<&'a str>,
}

/// Every proposed fix. A rejected fix in a written file points at its finding among the remaining
/// ones, whose lines an applied fix above it may have moved; any other at the original source.
fn attempts<'a>(
    files: &'a [FileReport],
    texts: &'a Texts<'a>,
) -> impl Iterator<Item = FixReport<'a>> {
    files.iter().zip(&texts.files).flat_map(|(file, lines)| {
        file.inspection.fix.iter().flat_map(move |outcome| {
            outcome.attempts.iter().map(move |attempt| {
                let (status, reason) = match (&attempt.rejected, &file.unwritten) {
                    (Some(reason), _) => ("rejected", Some(reason.as_str())),
                    (None, Some(unwritten)) => ("not-written", Some(unwritten.reason())),
                    (None, None) => ("applied", None),
                };
                let moved = attempt.remaining.filter(|_| file.unwritten.is_none());
                let (lines, finding) = match moved {
                    Some(index) => (&lines.shown, &outcome.remaining[index]),
                    None => (&lines.original, &file.inspection.findings[attempt.finding]),
                };
                FixReport {
                    path: &file.path,
                    lines,
                    finding,
                    status,
                    reason,
                }
            })
        })
    })
}

fn equivalents(rule: &Rule) -> Value {
    rule.equivalents
        .iter()
        .map(|(tool, id)| json!({ "tool": tool, "rule": id }))
        .collect()
}

/// The stable, versioned JSON report for scripts and the Action. Each struct declares its fields in
/// the order of their keys, which the report sorts alphabetically.
#[derive(Serialize)]
struct JsonReport<'a> {
    errors: Vec<JsonError<'a>>,
    findings: JsonFindings<'a>,
    fixes: JsonFixes<'a>,
    summary: JsonSummary,
    tool: JsonTool,
    version: u8,
}

#[derive(Serialize)]
struct JsonError<'a> {
    message: &'a str,
    path: Option<Cow<'a, str>>,
}

#[derive(Serialize)]
struct JsonSummary {
    errors: usize,
    files: usize,
    findings: usize,
    fixed: usize,
    referenced_actions: usize,
}

#[derive(Serialize)]
struct JsonTool {
    name: &'static str,
    version: &'static str,
}

/// The findings, built one at a time as they are written.
struct JsonFindings<'a> {
    items: Vec<Reported<'a>>,
    files: &'a [FileReport],
    texts: &'a Texts<'a>,
}

impl Serialize for JsonFindings<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.items
                .iter()
                .map(|item| json_finding(item, self.files, self.texts)),
        )
    }
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    column: usize,
    end_column: usize,
    end_line: usize,
    #[serde(serialize_with = "serialize_equivalents")]
    equivalents: &'static [(&'static str, &'static str)],
    line: usize,
    location: &'a str,
    message: &'a str,
    path: Cow<'a, str>,
    rule: &'static str,
    severity: &'static str,
    tag: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<Vec<Vec<JsonLink<'a>>>>,
}

#[derive(Serialize)]
struct JsonLink<'a> {
    column: usize,
    line: usize,
    path: Cow<'a, str>,
    uses: &'a str,
}

#[derive(Serialize)]
struct JsonEquivalent<'a> {
    rule: &'a str,
    tool: &'a str,
}

/// Each `(tool, rule)` pair of a rule as a `{"rule", "tool"}` object.
fn serialize_equivalents<S: Serializer>(
    pairs: &&[(&str, &str)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(
        pairs
            .iter()
            .map(|&(tool, rule)| JsonEquivalent { rule, tool }),
    )
}

fn json_finding<'a>(
    item: &Reported<'a>,
    files: &'a [FileReport],
    texts: &'a Texts<'a>,
) -> JsonFinding<'a> {
    let finding = item.finding;
    let via = item.via.as_ref().map(|via| {
        via.iter()
            .map(|links| {
                links
                    .iter()
                    .map(|link| JsonLink {
                        column: char_column(
                            lines_of(files, texts, &link.path),
                            link.line,
                            link.column,
                        ),
                        line: link.line,
                        path: link.path.to_string_lossy(),
                        uses: &link.uses,
                    })
                    .collect()
            })
            .collect()
    });
    JsonFinding {
        column: char_column(item.lines, finding.line, finding.column),
        end_column: char_column(item.lines, finding.end_line, finding.end_column),
        end_line: finding.end_line,
        equivalents: finding.rule.equivalents,
        line: finding.line,
        location: &finding.location,
        message: &finding.message,
        path: item.path.to_string_lossy(),
        rule: finding.rule.id,
        severity: finding.severity.as_str(),
        tag: finding.rule.tag,
        via,
    }
}

/// The fixes, built one at a time as they are written.
struct JsonFixes<'a> {
    files: &'a [FileReport],
    texts: &'a Texts<'a>,
}

impl Serialize for JsonFixes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(attempts(self.files, self.texts).map(|attempt| {
            let finding = attempt.finding;
            JsonFix {
                column: char_column(Some(attempt.lines), finding.line, finding.column),
                line: finding.line,
                location: &finding.location,
                path: attempt.path.to_string_lossy(),
                reason: attempt.reason,
                rule: finding.rule.id,
                status: attempt.status,
            }
        }))
    }
}

#[derive(Serialize)]
struct JsonFix<'a> {
    column: usize,
    line: usize,
    location: &'a str,
    path: Cow<'a, str>,
    reason: Option<&'a str>,
    rule: &'static str,
    status: &'static str,
}

/// Writes the JSON report to `out`, pretty-printed with a final newline.
fn write_json(
    out: &mut dyn io::Write,
    files: &[FileReport],
    repository: &[Located],
    errors: &[RunError],
) -> io::Result<()> {
    use std::io::Write as _;
    let texts = Texts::new(files, repository);
    let items = reported(files, repository, &texts);
    let failed = failures(files, errors);
    let report = JsonReport {
        errors: failed
            .iter()
            .map(|&(path, message)| JsonError {
                message,
                path: path.map(|path| path.to_string_lossy()),
            })
            .collect(),
        summary: JsonSummary {
            errors: failed.len(),
            files: files.len(),
            findings: items.len(),
            fixed: files.iter().map(FileReport::fixed).sum(),
            referenced_actions: files.iter().filter(|file| file.reached.is_some()).count(),
        },
        findings: JsonFindings {
            items,
            files,
            texts: &texts,
        },
        fixes: JsonFixes {
            files,
            texts: &texts,
        },
        tool: JsonTool {
            name: "crosgha",
            version: env!("CARGO_PKG_VERSION"),
        },
        version: 1,
    };
    let mut out = BufWriter::new(out);
    serde_json::to_writer_pretty(&mut out, &report).map_err(io::Error::from)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Taxonomy tags outside the security dimensions (maintainability and correctness).
const QUALITY_TAGS: &[&str] = &[
    "missing-timeout",
    "error-suppression",
    "missing-concurrency",
    "broad-trigger",
    "missing-fork-guard",
    "missing-matrix/test-diversity",
    "cache-misuse",
    "redundant/duplicated-steps",
    "long-job/complexity",
    "readability",
    "deprecated-command/feature",
    "syntax/schema-validity",
    "embedded-script-lint",
    "insecure-protocol",
];

/// The non-compliant and compliant examples of the rule `id`: its section of
/// `docs/rule-examples.md`, which `tests/report.rs` regenerates from the fixtures, without the
/// heading and summary that SARIF already carries.
fn examples(id: &str) -> &'static str {
    let heading = format!("\n## `{id}`\n\n");
    let examples = include_str!("../docs/rule-examples.md");
    let Some(start) = examples.find(&heading) else {
        return "";
    };
    let section = &examples[start + heading.len()..];
    let section = &section[..section.find("\n## ").unwrap_or(section.len())];
    section
        .find("\n\n")
        .map_or("", |summary| &section[summary..])
}

/// Writes the SARIF 2.1.0 report to `out`, pretty-printed with a final newline. Results are
/// serialized one at a time, as `write_json` does. The fields GitHub code scanning requires:
/// https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
/// `partialFingerprints` is left to `upload-sarif`, which computes GitHub's line hash.
pub fn write_sarif(
    out: &mut dyn io::Write,
    files: &[FileReport],
    repository: &[Located],
    errors: &[RunError],
) -> io::Result<()> {
    use std::io::Write as _;
    let texts = Texts::new(files, repository);
    let catalog: Vec<&Rule> = rules::all().map(|(rule, _)| rule).collect();
    let descriptors: Vec<Value> = catalog
        .iter()
        .map(|rule| {
            let security = !QUALITY_TAGS.contains(&rule.tag);
            let precision = match rule.persona {
                crate::policy::Persona::Regular => "high",
                crate::policy::Persona::Pedantic => "medium",
                crate::policy::Persona::Auditor => "low",
            };
            let mut properties = json!({
                "tags": [if security { "security" } else { "maintainability" }, rule.tag],
                "precision": precision,
            });
            if security {
                // GitHub maps 7.0-8.9 to high, 4.0-6.9 to medium, and 0.1-3.9 to low.
                let score = match rule.severity {
                    crate::policy::Severity::Error => "8.0",
                    crate::policy::Severity::Warning => "5.0",
                    crate::policy::Severity::Note => "2.0",
                };
                properties["security-severity"] = json!(score);
            } else {
                let problem = match rule.severity {
                    crate::policy::Severity::Error => "error",
                    crate::policy::Severity::Warning => "warning",
                    crate::policy::Severity::Note => "recommendation",
                };
                properties["problem.severity"] = json!(problem);
            }
            let help = format!(
                "{} Taxonomy tag: `{}`.{}",
                rule.summary,
                rule.tag,
                rule.equivalents_suffix()
            );
            json!({
                "id": rule.id,
                "name": rule.id,
                "shortDescription": { "text": rule.summary },
                "fullDescription": { "text": rule.summary },
                "help": { "markdown": format!("{help}{}", examples(rule.id)), "text": help },
                "defaultConfiguration": { "level": rule.severity.as_str() },
                "properties": properties,
            })
        })
        .collect();
    // Run failures are tool execution notifications, not results.
    let failed = failures(files, errors);
    let notifications: Vec<Value> = failed
        .iter()
        .map(|(path, message)| {
            let mut notification = json!({
                "level": "error",
                "message": { "text": message },
            });
            if let Some(path) = path {
                notification["locations"] = json!([{
                    "physicalLocation": { "artifactLocation": { "uri": artifact_uri(path) } },
                }]);
            }
            notification
        })
        .collect();
    let report = SarifReport {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        runs: [SarifRun {
            column_kind: "utf16CodeUnits",
            invocations: [SarifInvocation {
                execution_successful: failed.is_empty(),
                tool_execution_notifications: notifications,
            }],
            results: SarifResults {
                items: reported(files, repository, &texts),
                catalog: &catalog,
                files,
                texts: &texts,
            },
            tool: SarifTool {
                driver: SarifDriver {
                    information_uri: env!("CARGO_PKG_REPOSITORY"),
                    name: "crosgha",
                    rules: descriptors,
                    version: env!("CARGO_PKG_VERSION"),
                },
            },
        }],
        version: "2.1.0",
    };
    let mut out = BufWriter::new(out);
    serde_json::to_writer_pretty(&mut out, &report).map_err(io::Error::from)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// The SARIF log. Each struct declares its fields in the order of their keys, which the report
/// sorts alphabetically.
#[derive(Serialize)]
struct SarifReport<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    runs: [SarifRun<'a>; 1],
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun<'a> {
    column_kind: &'static str,
    invocations: [SarifInvocation; 1],
    results: SarifResults<'a>,
    tool: SarifTool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    tool_execution_notifications: Vec<Value>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    information_uri: &'static str,
    name: &'static str,
    rules: Vec<Value>,
    version: &'static str,
}

/// The results, built one at a time as they are written.
struct SarifResults<'a> {
    items: Vec<Reported<'a>>,
    catalog: &'a [&'a Rule],
    files: &'a [FileReport],
    texts: &'a Texts<'a>,
}

impl Serialize for SarifResults<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.items
                .iter()
                .map(|item| sarif_result(item, self.catalog, self.files, self.texts)),
        )
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    level: &'static str,
    locations: Vec<SarifLocation>,
    message: SarifMessage,
    rule_id: &'static str,
    rule_index: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysical,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysical {
    artifact_location: SarifArtifact,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifact {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    end_column: usize,
    end_line: usize,
    start_column: usize,
    start_line: usize,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

/// One result, placed as `placed` says: a finding of a file at its own span, a finding of another
/// repository's action at the scanned `uses:` line, and a repository-wide finding at line 1 of its
/// anchor workflow.
fn sarif_result(
    item: &Reported,
    catalog: &[&Rule],
    files: &[FileReport],
    texts: &Texts,
) -> SarifResult {
    let finding = item.finding;
    let index = catalog
        .iter()
        .position(|rule| rule.id == finding.rule.id)
        .unwrap_or_default();
    let (message, location) = match (item.lines, item.anchor) {
        (Some(_), _) => {
            let (at, prefix) = placed(files, texts, item);
            let message = format!(
                "{prefix}{}: {}{}",
                finding.location,
                finding.message,
                via_suffix(item)
            );
            let region = SarifRegion {
                end_column: utf16_column(at.lines, at.end_line, at.end_column),
                end_line: at.end_line,
                start_column: utf16_column(at.lines, at.line, at.column),
                start_line: at.line,
            };
            (message, Some((artifact_uri(at.path), region)))
        }
        // GitHub needs a file location for a result ("At least one location is required for code
        // scanning to display a result", per the page above), so a repository-wide finding names
        // its directory in the message and points at line 1 of its anchor.
        (None, anchor) => {
            let message = format!(
                "{}: {}: {}",
                relative(item.path),
                finding.location,
                finding.message
            );
            let location = anchor.map(|(workflow, source)| {
                let line = source.lines().next().unwrap_or_default();
                let region = SarifRegion {
                    end_column: line.encode_utf16().count() + 1,
                    end_line: 1,
                    start_column: 1,
                    start_line: 1,
                };
                (artifact_uri(workflow), region)
            });
            (message, location)
        }
    };
    SarifResult {
        level: finding.severity.as_str(),
        locations: location
            .into_iter()
            .map(|(uri, region)| SarifLocation {
                physical_location: SarifPhysical {
                    artifact_location: SarifArtifact { uri },
                    region,
                },
            })
            .collect(),
        message: SarifMessage { text: message },
        rule_id: finding.rule.id,
        rule_index: index,
    }
}

/// `::error`/`::warning`/`::notice` workflow commands, escaped like actions/toolkit does:
/// https://github.com/actions/toolkit/blob/main/packages/core/src/command.ts
fn github(files: &[FileReport], repository: &[Located]) -> String {
    let texts = Texts::new(files, repository);
    let data = |text: &str| {
        text.replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A")
    };
    let property = |text: &str| data(text).replace(':', "%3A").replace(',', "%2C");
    reported(files, repository, &texts)
        .into_iter()
        .map(|item| {
            let finding = item.finding;
            let command = match finding.severity {
                crate::policy::Severity::Error => "error",
                crate::policy::Severity::Warning => "warning",
                crate::policy::Severity::Note => "notice",
            };
            let message = format!(
                "{}: {}{}",
                finding.location,
                finding.message,
                finding.rule.equivalents_suffix()
            );
            // A repository-wide finding points at the workflow its SARIF result uses, since a
            // directory is not a file; its message names the directory instead.
            if item.lines.is_none() {
                let file = item
                    .anchor
                    .map(|(workflow, _)| {
                        format!("file={},line=1,endLine=1,", property(&relative(workflow)))
                    })
                    .unwrap_or_default();
                return format!(
                    "::{command} {file}title={}::{}\n",
                    property(finding.rule.id),
                    data(&format!("{}: {message}", relative(item.path))),
                );
            }
            let (at, prefix) = placed(files, &texts, &item);
            // actions/toolkit: columns "cannot be sent when startLine and endLine are different
            // values".
            let columns = match at.line == at.end_line {
                true => format!(
                    ",col={},endColumn={}",
                    char_column(at.lines, at.line, at.column),
                    char_column(at.lines, at.end_line, at.end_column)
                ),
                false => String::new(),
            };
            format!(
                "::{command} file={},line={},endLine={}{columns},title={}::{}\n",
                property(&relative(at.path)),
                at.line,
                at.end_line,
                property(finding.rule.id),
                data(&format!("{prefix}{message}{}", via_suffix(&item))),
            )
        })
        .collect()
}

/// `path:line:col: severity rule: message help: summary`, one line each, like oxlint's agent
/// format; the rule summary is the help because it states what the rule requires.
fn agent(files: &[FileReport], repository: &[Located]) -> String {
    let texts = Texts::new(files, repository);
    reported(files, repository, &texts)
        .into_iter()
        .map(|item| {
            let finding = item.finding;
            let (at, prefix) = placed(files, &texts, &item);
            let line = format!(
                "{}:{}:{}: {} {}: {prefix}{}: {}{}{} help: {}",
                relative(at.path),
                at.line,
                char_column(at.lines, at.line, at.column),
                finding.severity.as_str(),
                finding.rule.id,
                finding.location,
                finding.message,
                finding.rule.equivalents_suffix(),
                via_suffix(&item),
                finding.rule.summary
            );
            format!("{}\n", line.replace(['\r', '\n'], " "))
        })
        .collect()
}

/// A path relative to the working directory, which is the repository root in CI.
fn relative(path: &Path) -> String {
    std::env::current_dir()
        .ok()
        .and_then(|root| path.strip_prefix(root).ok())
        .unwrap_or(path)
        .to_string_lossy()
        .trim_start_matches("./")
        .to_owned()
}

/// A URI reference for `path` with every byte outside RFC 3986's unreserved characters and `/`
/// percent-encoded, so no character in a file name is read as URI syntax. A path outside the
/// working directory stays absolute and becomes a `file:` URI (RFC 8089).
fn artifact_uri(path: &Path) -> String {
    let path = relative(path);
    let mut uri = match path.starts_with('/') {
        true => "file://".to_owned(),
        false => String::new(),
    };
    for byte in path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                uri.push(char::from(byte));
            }
            _ => {
                let _ = write!(uri, "%{byte:02X}");
            }
        }
    }
    uri
}

/// SARIF's `columnKind` is `utf16CodeUnits`.
fn utf16_column(lines: Option<&Lines>, line: usize, column: usize) -> usize {
    recount(lines, line, column, |text| text.encode_utf16().count())
}

/// The other formats count characters, as GitHub's annotations do.
fn char_column(lines: Option<&Lines>, line: usize, column: usize) -> usize {
    recount(lines, line, column, |text| text.chars().count())
}

/// Finding columns count UTF-8 bytes; `unit` measures the text before one in another unit.
fn recount(lines: Option<&Lines>, line: usize, column: usize, unit: fn(&str) -> usize) -> usize {
    lines
        .and_then(|lines| lines.get(line))
        .and_then(|text| text.get(..column.checked_sub(1)?))
        .map_or(column, |before| unit(before) + 1)
}
