#![allow(
    clippy::disallowed_methods,
    reason = "tests stage files and run the binary"
)]

//! Rules that read the repository around the workflows: Dependabot, security tooling, and local
//! actions, in a local directory and in a remote repository read through the fake GitHub API.

mod common;

use common::{
    Api, COMMIT, Failure, TOKEN, TempDir, bin, copy_tree, diagnostics, fixture, github_api,
    hex_decode, percent_decode,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn missing_release_cooldown_and_missing_security_tooling_check_the_repository() {
    let scan = |repo: &str| {
        let output = bin()
            .args(["--persona", "auditor", "--offline", "--fail-on", "none"])
            .arg(fixture(&format!("repos/{repo}/.github/workflows")))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let insecure = scan("insecure");
    let cooldown = diagnostics(&insecure, "missing-release-cooldown");
    // Line 13 sets only `semver-major-days`, so other updates keep Dependabot's 3-day default.
    assert_eq!(cooldown.len(), 2, "{insecure}");
    assert!(cooldown[0].1.contains("dependabot.yml:9:"), "{insecure}");
    assert!(cooldown[1].1.contains("dependabot.yml:13:"), "{insecure}");
    // Offline, the owner's `.github` default is not read, and the SECURITY.md gap says so. CodeQL and dependency
    // review run, but the language list leaves workflows out and the review checks no license. Super-Linter runs the
    // workflow linters while its GitLeaks is switched off.
    let tooling = diagnostics(&insecure, "missing-security-tooling");
    assert_eq!(tooling.len(), 6, "{insecure}");
    for tool in [
        "OpenSSF Scorecard",
        "secret scanner",
        "license check",
        "does not analyze workflows",
    ] {
        assert!(
            tooling.iter().any(|(header, _)| header.contains(tool)),
            "{tool}: {insecure}"
        );
    }
    assert!(
        tooling.iter().any(|(header, _)| header.contains(
            "SECURITY.md (looked in .github, the root, and docs; the owner's .github repository was not read)"
        )),
        "{insecure}"
    );
    assert!(
        tooling.iter().any(|(header, _)| header
            .contains("code owners for .github/workflows (looked in .github, the root, and docs)")),
        "{insecure}"
    );

    // Comments, scripts, a `--version` run, and another tool's SARIF upload name the scanners without running them.
    // Renovate reads `.renovaterc.json5`, so updates are automated.
    let mentioned = scan("mentioned-tooling");
    let tooling = diagnostics(&mentioned, "missing-security-tooling");
    assert_eq!(tooling.len(), 7, "{mentioned}");
    assert!(
        !mentioned.contains("automated dependency updates"),
        "{mentioned}"
    );

    // Dependabot waits 3 days even without `cooldown`, which meets a 3-day minimum.
    let output = bin()
        .args([
            "--persona",
            "auditor",
            "--offline",
            "--fail-on",
            "none",
            "--config",
        ])
        .arg(fixture("cooldown-3-days.yml"))
        .arg(fixture("repos/insecure/.github/workflows"))
        .output()
        .unwrap();
    let relaxed = String::from_utf8(output.stdout).unwrap();
    assert!(!relaxed.contains("[missing-release-cooldown]"), "{relaxed}");

    let hardened = scan("hardened");
    assert!(
        !hardened.contains("[missing-release-cooldown]"),
        "{hardened}"
    );
    assert!(
        !hardened.contains("[missing-security-tooling]"),
        "{hardened}"
    );
}

/// Scans a copy of the fixture `repository` with the auditor persona and no API. `remove` deletes files, and
/// `write` creates or replaces them, both by path from the repository root.
fn scan_copy(label: &str, repository: &str, remove: &[&str], write: &[(&str, &str)]) -> String {
    let temp = TempDir::new(label);
    let copy = temp.join(repository);
    copy_tree(&fixture(&format!("repos/{repository}")), &copy);
    for path in remove {
        fs::remove_file(copy.join(path)).unwrap();
    }
    for (path, text) in write {
        let file = copy.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    let output = bin()
        .args(["--persona", "auditor", "--offline", "--fail-on", "none"])
        .arg(copy.join(".github/workflows"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Each step is the only one of its repository, so each form is recognized, or not, on its own.
#[test]
fn a_step_that_runs_a_scanner_closes_the_gap_of_its_kind() {
    const NONE: &[&str] = &[];
    const SECRET: &[&str] = &["secret scanner"];
    const WORKFLOW: &[&str] = &["GitHub Actions scanner"];
    const BOTH: &[&str] = &["secret scanner", "GitHub Actions scanner"];
    let sha = "a".repeat(40);
    let cases = [
        ("uses: GitGuardian/ggshield-action@SHA", SECRET),
        ("uses: zricethezav/gitleaks-action@SHA", SECRET),
        (
            "run: gitleaks --config .gitleaks.toml detect --redact",
            SECRET,
        ),
        ("run: trufflehog github --org example", SECRET),
        ("run: gitleaks version", NONE),
        ("uses: github/super-linter/slim@SHA", BOTH),
        ("uses: docker://rhysd/actionlint:latest", WORKFLOW),
        ("uses: docker://rhysd/actionlint:1.7.7@sha256:SHA", WORKFLOW),
        ("uses: docker://rhysd/actionlint-other:latest", NONE),
        ("uses: reviewdog/action-actionlint@SHA", WORKFLOW),
        ("run: uvx zizmor@1.2.3 --format plain .", WORKFLOW),
        ("run: uvx --from zizmor==1.2.3 zizmor .", WORKFLOW),
        ("run: uvx ruff check zizmor", NONE),
        (
            "run: pipx run --pip-args='--constraint=pins.txt' zizmor .",
            WORKFLOW,
        ),
        ("run: uv tool run zizmor .", WORKFLOW),
        ("run: uv run --group lint zizmor .", WORKFLOW),
        ("run: uv run zizmor --version", NONE),
        ("run: pip install zizmor", NONE),
        ("run: poutine analyze_local .", WORKFLOW),
        (
            "run: ${{ steps.get_actionlint.outputs.executable }} -color",
            WORKFLOW,
        ),
        ("run: ${{ steps.tool.outputs.executable }} -color", NONE),
    ];
    for (step, found) in cases {
        let step = step.replace("SHA", &sha);
        let workflow = format!(
            "on: [push]\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    steps:\n      - {step}\n"
        );
        let report = scan_copy(
            "scanner-step",
            "missing-security-tooling",
            &[],
            &[(".github/workflows/ci.yml", &workflow)],
        );
        let gaps = diagnostics(&report, "missing-security-tooling");
        for kind in BOTH {
            let missing = gaps.iter().any(|(header, _)| header.contains(kind));
            assert_eq!(missing, !found.contains(kind), "{step}: {kind}\n{report}");
        }
    }
}

/// Whether the report has the code owners gap of `missing-security-tooling`.
fn code_owners_gap(report: &str) -> bool {
    diagnostics(report, "missing-security-tooling")
        .iter()
        .any(|(header, _)| header.contains("code owners for .github/workflows"))
}

/// A CODEOWNERS line gives the workflow an owner when the last line that covers it names one, as the docs
/// describe. Each case says whether the scan reports no code owners gap.
#[test]
fn code_owners_decide_by_the_last_line_that_covers_a_workflow() {
    let cases = [
        ("* @owner\n", true),
        ("/.github/ @owner\n", true),
        (".github/workflows/security.yml @owner\n", true),
        ("*.yml @owner\n", true),
        ("**/workflows/*.yml @owner\n", true),
        ("/.github/workflows/security.yml @owner # ok @other\n", true),
        (
            "/.github/ @owner\n/.github/workflows/security.yml @other\n",
            true,
        ),
        (
            "/.github/workflows/ @owner\n/.github/workflows/security.yml\n",
            false,
        ),
        (
            "/.github/workflows/security.yml @owner\n/.github/workflows/security.yml\n",
            false,
        ),
        ("* @owner\n/.github/workflows/\n", false),
        ("/docs/ @owner\n", false),
        ("*.md @owner\n", false),
        ("# only a comment\n", false),
        // A `!` pattern and an unknown word are not modeled, so the scan reports nothing.
        ("!/.github/workflows/security.yml @owner\n", true),
        ("/.github/workflows/security.yml @owner oops\n", true),
    ];
    for (text, covered) in cases {
        let report = scan_copy(
            "code-owners",
            "hardened",
            &[],
            &[(".github/CODEOWNERS", text)],
        );
        assert_eq!(code_owners_gap(&report), !covered, "{text:?}\n{report}");
    }
}

/// GitHub reads the first CODEOWNERS file in `.github`, the root, then `docs`, and an earlier file hides the
/// later ones. A file over 3 MB is not loaded, so it gives no owners.
#[test]
fn code_owners_are_read_from_the_first_place_that_has_one() {
    let report = scan_copy(
        "code-owners-place",
        "hardened",
        &[],
        &[
            (".github/CODEOWNERS", "# none\n"),
            ("CODEOWNERS", "* @owner\n"),
        ],
    );
    assert!(code_owners_gap(&report), "{report}");

    let report = scan_copy(
        "code-owners-root",
        "hardened",
        &[".github/CODEOWNERS"],
        &[("CODEOWNERS", "* @owner\n")],
    );
    assert!(!code_owners_gap(&report), "{report}");

    let report = scan_copy(
        "code-owners-docs",
        "hardened",
        &[".github/CODEOWNERS"],
        &[("docs/CODEOWNERS", "* @owner\n")],
    );
    assert!(!code_owners_gap(&report), "{report}");

    let large = format!("# {}\n* @owner\n", "x".repeat(4 * 1024 * 1024));
    let report = scan_copy(
        "code-owners-size",
        "hardened",
        &[],
        &[(".github/CODEOWNERS", large.as_str())],
    );
    assert!(code_owners_gap(&report), "{report}");
}

/// SECURITY.md counts in `.github`, the root, or `docs`, in any letter case. Without one, the gap says that
/// the owner's `.github` repository was not read, because a scan offline cannot see it.
#[test]
fn security_policy_is_read_from_the_places_github_reads() {
    let security_gap = |report: &str| {
        diagnostics(report, "missing-security-tooling")
            .iter()
            .any(|(header, _)| header.contains("no SECURITY.md"))
    };
    for path in ["SECURITY.md", "docs/SECURITY.md", ".github/security.md"] {
        let report = scan_copy(
            "security-place",
            "hardened",
            &[".github/SECURITY.md"],
            &[(path, "# Policy\n")],
        );
        assert!(!security_gap(&report), "{path}: {report}");
    }

    let report = scan_copy("security-none", "hardened", &[".github/SECURITY.md"], &[]);
    assert!(security_gap(&report), "{report}");
    assert!(
        report.contains("the owner's .github repository was not read)"),
        "{report}"
    );
}

/// Through the API, the owner's `.github` repository supplies the SECURITY.md of a repository that has none,
/// for a local scan with `--repository` and for a remote input alike.
#[test]
fn security_policy_default_comes_from_the_owner_through_the_api() {
    let repository = fixture("repos/missing-security-tooling");
    let (api, _) = github_api(Api::default());
    let mut local = bin();
    local
        .args(["--persona", "auditor", "--fail-on", "none"])
        .args(["--gh-hostname", &api, "--gh-token", TOKEN])
        .args(["--repository", "fixture/missing-security-tooling"])
        .arg(&repository);
    let local = reported(
        local,
        &repository.display().to_string(),
        "/missing-security-tooling/",
    );
    let remote = remote_findings(&api);
    assert_eq!(remote.findings, local.findings, "{local:#?}");
    assert!(
        !remote
            .findings
            .iter()
            .any(|finding| finding.4.contains("SECURITY.md")),
        "{remote:#?}"
    );
    assert!(
        remote
            .findings
            .iter()
            .any(|finding| finding.4.contains("code owners")),
        "{remote:#?}"
    );
}

/// A 404 for the owner's `.github` repository means there is no default, and the gap says so. Any other
/// failure says nothing about SECURITY.md.
#[test]
fn security_policy_gap_follows_the_owner_answer() {
    let (api, _) = github_api(Api {
        failures: &[("/repos/fixture/.github", "404 Not Found", "", "Not Found")],
        ..Api::default()
    });
    let remote = remote_findings(&api);
    assert!(
        remote.findings.iter().any(|finding| finding.4.contains(
            "SECURITY.md (looked in .github, the root, and docs, and the owner's .github repository)"
        )),
        "{remote:#?}"
    );

    let (api, _) = github_api(Api {
        failures: &[(
            "/repos/fixture/.github",
            "500 Internal Server Error",
            "",
            "Server Error",
        )],
        ..Api::default()
    });
    let remote = remote_findings(&api);
    assert!(
        !remote
            .findings
            .iter()
            .any(|finding| finding.4.contains("SECURITY.md")),
        "{remote:#?}"
    );
}

/// Scans the fixture `missing-security-tooling` as the remote input `fixture/missing-security-tooling` with a
/// token, through the fake API at `api`.
fn remote_findings(api: &str) -> Reported {
    let mut remote = bin();
    remote
        .args(["--persona", "auditor", "--fail-on", "none"])
        .args(["--gh-hostname", api, "--gh-token", TOKEN])
        .arg("fixture/missing-security-tooling");
    let prefix = format!("fixture/missing-security-tooling@{COMMIT}:");
    reported(remote, &prefix, &prefix)
}

#[test]
fn retired_runtime_flags_local_actions_of_the_repository() {
    let output = bin()
        .args(["--offline", "--fail-on", "none"])
        .arg(fixture("repos/runtime/.github/workflows"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut retired: Vec<String> = diagnostics(&stdout, "retired-runtime")
        .into_iter()
        .map(|(_, at)| {
            let location = at.split("repos/runtime/").nth(1).unwrap();
            location.rsplit_once(':').unwrap().0.to_owned()
        })
        .collect();
    retired.sort();
    // node24 and composite actions pass; a reused action is reported once, a missing one not at all.
    assert_eq!(
        retired,
        [
            ".github/actions/old/action.yml:4",
            "action.yml:4",
            "tools/legacy/action.yaml:4",
        ],
        "{stdout}"
    );
}

#[test]
fn pre_is_reported_only_for_local_actions_that_a_scanned_file_calls() {
    let scan = |args: &[PathBuf]| {
        let output = bin()
            .args(["--offline", "--fail-on", "none"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let pre_findings = |stdout: &str| {
        let mut found: Vec<String> = diagnostics(stdout, "schema-validity")
            .into_iter()
            .filter(|(header, _)| header.contains("`runs.pre`"))
            .map(|(_, at)| {
                let location = at.split("repos/pre/").nth(1).unwrap();
                location.rsplit_once(':').unwrap().0.to_owned()
            })
            .collect();
        found.sort();
        found
    };
    // The root action (`uses: ./`), a workflow's action, and one a composite action calls. The
    // Docker action's `pre-entrypoint` and the published action that no file calls pass.
    let expected = [
        ".github/actions/called/action.yml:5",
        ".github/actions/nested/action.yml:5",
        "action.yml:5",
    ];
    let workflows = fixture("repos/pre/.github/workflows");
    let stdout = scan(std::slice::from_ref(&workflows));
    assert_eq!(pre_findings(&stdout), expected);
    // The called action's invalid input ID (line 8) is reported after its `pre` (line 5): a called
    // finding joins the file's findings in line order, not at the end.
    let called: Vec<&str> = diagnostics(&stdout, "schema-validity")
        .into_iter()
        .filter(|(_, at)| at.contains("called/action.yml"))
        .map(|(_, at)| at)
        .collect();
    assert_eq!(called.len(), 2, "{stdout}");
    assert!(called[0].contains("called/action.yml:5:"), "{stdout}");
    assert!(called[1].contains("called/action.yml:8:"), "{stdout}");
    // An action given as an input and also called is reported once, not once per way it is reached.
    let given = fixture("repos/pre/.github/actions/called/action.yml");
    assert_eq!(pre_findings(&scan(&[workflows, given])), expected);
}

#[test]
fn reusable_calls_are_checked_against_the_called_workflow() {
    let output = bin()
        .args(["--offline", "--fail-on", "none"])
        .arg(fixture("repos/reusable/.github/workflows"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut found: Vec<String> = diagnostics(&stdout, "schema-validity")
        .into_iter()
        .map(|(_, at)| {
            let location = at.split("repos/reusable/").nth(1).unwrap();
            location.rsplit_once(':').unwrap().0.to_owned()
        })
        .collect();
    found.sort();
    // The unknown input (line 12), the missing required input (16), the missing required and the
    // undeclared secret (22, 27), the subdirectory path (35), a call to a file without
    // `workflow_call` (39), and a call with no `with` that leaves a required input out (41).
    // `secrets: inherit`, the absent file, and the defaulted input pass.
    assert_eq!(
        found,
        [
            ".github/workflows/caller.yml:12",
            ".github/workflows/caller.yml:16",
            ".github/workflows/caller.yml:22",
            ".github/workflows/caller.yml:27",
            ".github/workflows/caller.yml:35",
            ".github/workflows/caller.yml:39",
            ".github/workflows/caller.yml:41",
        ]
    );
}

#[test]
fn a_called_file_that_does_not_parse_adds_no_call_findings() {
    let output = bin()
        .args(["--offline", "--fail-on", "none"])
        .arg(fixture("repos/reusable-unparsed/.github/workflows"))
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    // The scan reports the file that does not parse; its caller is then checked against nothing,
    // so the undeclared `with.unknown` passes.
    assert!(String::from_utf8_lossy(&output.stderr).contains("broken.yml"));
    assert!(diagnostics(&stdout, "schema-validity").is_empty());
}

/// The `file:line` of each `schema-validity` finding in the fixture repository `repo`, sorted.
fn schema_lines(repo: &str) -> Vec<String> {
    let output = bin()
        .args(["--offline", "--fail-on", "none"])
        .arg(fixture(&format!("repos/{repo}/.github/workflows")))
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut found: Vec<String> = diagnostics(&stdout, "schema-validity")
        .into_iter()
        .map(|(_, at)| {
            let location = at.split(&format!("repos/{repo}/")).nth(1).unwrap();
            location.rsplit_once(':').unwrap().0.to_owned()
        })
        .collect();
    found.sort();
    found
}

#[test]
fn reusable_nesting_stops_at_ten_levels_and_loops_are_reported() {
    // A chain of ten workflows (ten-01 to ten-10) passes. In the chain of eleven, long-10 is the
    // tenth workflow, so its call to long-11 starts level eleven.
    assert_eq!(
        schema_lines("reusable-depth"),
        [".github/workflows/long-10.yml:6"]
    );
    // loop-b calls loop-a, which calls loop-b: the closing call is in loop-b. The diamond passes.
    assert_eq!(
        schema_lines("reusable-loop"),
        [".github/workflows/loop-b.yml:6"]
    );
}

#[test]
fn reusable_unique_calls_stop_at_fifty_with_nested_calls_counted() {
    // count-root calls exactly 50 workflows, nest-root reaches exactly 50 through nest-hub, and
    // over-root reaches 51 directly; nest-over reaches 51 through over-hub, flagged in over-hub.
    assert_eq!(
        schema_lines("reusable-count"),
        [
            ".github/workflows/over-hub.yml:104",
            ".github/workflows/over-root.yml:107",
        ]
    );
}

#[test]
fn reusable_permissions_are_compared_only_when_written() {
    // The inherited read, the unlisted scope, and `{}` against `read-all` are reported. Equal
    // grants and `write-all` (in perms-all) pass.
    assert_eq!(
        schema_lines("reusable-permissions"),
        [
            ".github/workflows/perms-caller.yml:15",
            ".github/workflows/perms-caller.yml:18",
            ".github/workflows/perms-caller.yml:9",
        ]
    );
}

#[test]
fn reusable_cache_mode_is_compared_only_when_the_caller_sets_one() {
    // Inherited `read` against `write`, `none`, and `write-only` against `read` are reported.
    // The equal job, the covering write caller, and the caller without cache-mode pass.
    assert_eq!(
        schema_lines("reusable-cache"),
        [
            ".github/workflows/cache-caller.yml:14",
            ".github/workflows/cache-caller.yml:17",
            ".github/workflows/cache-caller.yml:8",
        ]
    );
}

#[test]
fn github_com_only_rules_are_skipped_for_another_host() {
    let scan = |host: &str, path: PathBuf| -> Vec<String> {
        let output = bin()
            .args([
                "--offline",
                "--fail-on",
                "none",
                "-f",
                "json",
                "--gh-hostname",
                host,
            ])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["rule"].as_str().unwrap().to_owned())
            .filter(|rule| rule == "removed-feature" || rule == "retired-runtime")
            .collect()
    };
    let hosted = fixture("rules/removed-feature.before.yml");
    let java = fixture("rules/removed-feature.setup-java.before.yml");
    let runtime = fixture("repos/runtime/.github/workflows");

    let on_github = scan("github.com", hosted.clone());
    assert!(on_github.len() > 5);
    // Host names are case-insensitive, and a trailing slash names the same API.
    for spelling in ["GitHub.COM", "github.com/", "https://api.github.com/"] {
        assert_eq!(scan(spelling, hosted.clone()), on_github, "{spelling}");
    }
    assert_eq!(scan("ghe.example.com", hosted), Vec::<String>::new());
    // The setup-java distribution removal is a fact about the action, not about the host.
    assert_eq!(scan("ghe.example.com", java), ["removed-feature"; 2]);
    assert_eq!(scan("github.com", runtime.clone()).len(), 3);
    assert_eq!(scan("ghe.example.com", runtime), Vec::<String>::new());
}

#[test]
fn dependabot_config_input_is_audited_not_parsed_as_a_workflow() {
    let dependabot = fixture("repos/cooldown/.github/dependabot.yml");
    let scan = |paths: &[PathBuf]| {
        let output = bin()
            .args(["--persona", "auditor", "--offline", "--fail-on", "none"])
            .args(paths)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    // Config is discovered next to the file: `.github/crosgha.yml` raises the minimum to 12 days.
    let alone = scan(std::slice::from_ref(&dependabot));
    let cooldown = diagnostics(&alone, "missing-release-cooldown");
    assert_eq!(cooldown.len(), 2, "{alone}");
    assert!(cooldown[0].1.contains("dependabot.yml:3:"), "{alone}");
    assert!(cooldown[1].1.contains("dependabot.yml:9:"), "{alone}");
    // A lone Dependabot file says nothing about the repository's workflows.
    assert!(!alone.contains("[missing-security-tooling]"), "{alone}");

    let both = scan(&[fixture("repos/cooldown/.github/workflows"), dependabot]);
    assert_eq!(
        diagnostics(&both, "missing-release-cooldown").len(),
        2,
        "{both}"
    );
}

/// What one scan says about one repository, with every path relative to the repository root.
#[derive(Debug, PartialEq)]
struct Reported {
    status: Option<i32>,
    files: u64,
    errors: usize,
    /// `(path, line, column, rule, message)` of each finding in the JSON report.
    findings: Vec<(String, u64, u64, String, String)>,
    /// `(rule, path, line)` of each SARIF result that has a location; a repository-wide finding
    /// is placed on a file.
    sarif: Vec<(String, String, u64)>,
}

/// Runs `command` on one repository whose report paths start with `prefix` (in SARIF, `marker`
/// ends the part of each URI that is dropped).
fn reported(mut command: Command, prefix: &str, marker: &str) -> Reported {
    let temp = TempDir::new("equivalence");
    let sarif_path = temp.join("report.sarif");
    let output = command
        .args(["--format", "json", "--sarif-file"])
        .arg(&sarif_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| panic!("{error}: {stderr}"));
    let relative = |path: &str| {
        let relative = path
            .strip_prefix(prefix)
            .unwrap_or_else(|| panic!("{path} is not in {prefix}"));
        relative.trim_start_matches('/').to_owned()
    };
    let mut findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                relative(finding["path"].as_str().unwrap()),
                finding["line"].as_u64().unwrap(),
                finding["column"].as_u64().unwrap(),
                finding["rule"].as_str().unwrap().to_owned(),
                finding["message"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    findings.sort();
    let sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    let mut results: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|result| {
            let location = &result["locations"][0]["physicalLocation"];
            let uri = percent_decode(location["artifactLocation"]["uri"].as_str()?);
            let (_, path) = uri
                .split_once(marker)
                .unwrap_or_else(|| panic!("{uri} is not in {marker}"));
            Some((
                result["ruleId"].as_str().unwrap().to_owned(),
                path.to_owned(),
                location["region"]["startLine"].as_u64().unwrap(),
            ))
        })
        .collect();
    results.sort();
    Reported {
        status: output.status.code(),
        files: report["summary"]["files"].as_u64().unwrap(),
        errors: report["errors"].as_array().unwrap().len(),
        findings,
        sarif: results,
    }
}

/// The same repository scanned from a local directory and as `fixture/<name>` through the fake
/// API, which serves that directory at `COMMIT`; both runs take the same `args`.
fn local_and_remote(repository: &Path, api: &str, args: &[&str]) -> (Reported, Reported) {
    let name = repository.file_name().unwrap().to_str().unwrap();
    let mut local = bin();
    local
        .args(["--fail-on", "none", "--gh-hostname", api])
        .args(args)
        .arg(repository);
    let local = reported(
        local,
        &repository.display().to_string(),
        &format!("/{name}/"),
    );
    let mut remote = bin();
    let input = format!("fixture/{name}");
    remote
        .args([
            "--fail-on",
            "none",
            "--gh-hostname",
            api,
            "--gh-token",
            TOKEN,
        ])
        .args(args)
        .arg(&input);
    let prefix = format!("{input}@{COMMIT}:");
    let remote = reported(remote, &prefix, &prefix);
    (local, remote)
}

/// Every fixture repository (plus `composite` with a symbolic link to one of its actions) gives the
/// same report scanned locally and remotely at the same commit: workflows, the root action and
/// local actions it reaches, the repository rules, the config it discovers, and where SARIF places
/// repository-wide findings. `--no-online-audits` still reads the repository, and nothing else.
#[test]
fn a_remote_repository_reports_what_its_local_copy_reports() {
    let (api, requests) = github_api(Api::default());
    let mut repositories: Vec<PathBuf> = fs::read_dir(fixture("repos"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    repositories.sort();
    let args = ["--persona", "auditor", "--no-online-audits"];
    let mut checked = Vec::new();
    for repository in &repositories {
        let (local, remote) = local_and_remote(repository, &api, &args);
        assert_eq!(remote, local, "{}", repository.display());
        checked.extend(local.findings.into_iter().map(|finding| finding.3));
    }
    for rule in [
        "missing-release-cooldown",
        "missing-security-tooling",
        "deprecated-command",
        "script-injection",
    ] {
        assert!(
            checked.iter().any(|checked| checked == rule),
            "no fixture repository reported {rule}"
        );
    }
    let read: Vec<String> = requests.lock().unwrap().clone();
    let unexpected: Vec<&String> = read
        .iter()
        .filter(|path| {
            let endpoint = path
                .strip_prefix("/repos/fixture/")
                .and_then(|path| path.split_once('/'))
                .map(|(_, endpoint)| endpoint);
            !endpoint.is_some_and(|endpoint| {
                ["commits/", "git/trees/", "contents/"]
                    .iter()
                    .any(|allowed| endpoint.starts_with(allowed))
            })
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "--no-online-audits made API requests: {unexpected:?}"
    );

    // A symbolic link is not followed remotely (the API lists it without its target), and locally
    // it is the action it points to, which the workflow also calls: the reports still agree.
    let temp = TempDir::new("linked-repository");
    let copy = temp.join("composite");
    copy_tree(&fixture("repos/composite"), &copy);
    std::os::unix::fs::symlink("setup", copy.join(".github/actions/alias")).unwrap();
    let (linked_api, _) = github_api(Api {
        repositories: temp.to_path_buf(),
        ..Api::default()
    });
    let (local, remote) = local_and_remote(&copy, &linked_api, &args);
    assert_eq!(remote, local);
    assert_eq!(remote.files, 5, "{remote:#?}");
}

/// `repo-org-settings` checks the remote input's own repository, even when `GITHUB_REPOSITORY`
/// names another one, and reports what a local copy reports with `--repository` naming it.
#[test]
fn a_remote_repository_checks_its_own_actions_settings() {
    let (api, requests) = github_api(Api::default());
    let repository = fixture("repos/repo-org-settings");
    let mut local = bin();
    local
        .args(["--persona", "pedantic", "--fail-on", "none"])
        .args(["--gh-hostname", &api, "--gh-token", TOKEN])
        .args(["--repository", "fixture/repo-org-settings"])
        .arg(&repository);
    let local = reported(
        local,
        &repository.display().to_string(),
        "/repo-org-settings/",
    );
    let mut remote = bin();
    remote
        .env("GITHUB_REPOSITORY", "example/project")
        .args(["--persona", "pedantic", "--fail-on", "none"])
        .args(["--gh-hostname", &api, "--gh-token", TOKEN])
        .arg("fixture/repo-org-settings");
    let prefix = format!("fixture/repo-org-settings@{COMMIT}:");
    let remote = reported(remote, &prefix, &prefix);
    assert_eq!(remote, local);
    let settings: Vec<_> = remote
        .sarif
        .iter()
        .filter(|(rule, ..)| rule == "repo-org-settings")
        .collect();
    assert_eq!(
        settings,
        [&(
            "repo-org-settings".to_owned(),
            ".github/workflows/ci.yml".to_owned(),
            1
        )],
        "{remote:#?}"
    );
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path.contains("example/project")),
        "GITHUB_REPOSITORY was read for a remote input"
    );
}

/// An enabled GitHub secret scanning replaces the secret scanner note. A disabled one, and a response without the
/// `security_and_analysis` block that a token without admin access gets, keep it.
#[test]
fn github_secret_scanning_stands_in_for_a_secret_scanner_workflow() {
    let (api, _) = github_api(Api::default());
    let repository = fixture("repos/insecure");
    let secret_notes = |name: &str| {
        let mut command = bin();
        command
            .args(["--persona", "auditor", "--fail-on", "none"])
            .args(["--gh-hostname", &api, "--gh-token", TOKEN])
            .args(["--repository", name])
            .arg(&repository);
        let scanned = reported(command, &repository.display().to_string(), "/insecure/");
        scanned
            .findings
            .iter()
            .filter(|finding| finding.4.contains("secret scanner"))
            .count()
    };
    assert_eq!(secret_notes("example/secret-on"), 0);
    assert_eq!(secret_notes("example/secret-off"), 1);
    assert_eq!(secret_notes("example/no-block"), 1);
}

/// GitHub truncates a recursive tree over 100,000 entries or 7 MB. The scan then lists, one
/// request each, only the directories its lookups need, and reports what the full tree reports.
#[test]
fn a_truncated_tree_is_read_one_directory_at_a_time() {
    let args = ["--persona", "auditor", "--no-online-audits"];
    let repository = fixture("repos/composite");
    let (api, _) = github_api(Api::default());
    let (local, complete) = local_and_remote(&repository, &api, &args);
    assert_eq!(complete, local);
    let (api, requests) = github_api(Api {
        truncated: true,
        ..Api::default()
    });
    let (_, truncated) = local_and_remote(&repository, &api, &args);
    assert_eq!(truncated, complete);

    let trees = "/repos/fixture/composite/git/trees/";
    let mut listed: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .filter_map(|path| path.strip_prefix(trees))
        .filter(|tree| !tree.ends_with("?recursive=1"))
        .map(|tree| {
            let decoded = hex_decode(tree).unwrap();
            decoded.strip_prefix("tree:").unwrap().to_owned()
        })
        .collect();
    listed.sort();
    // The root and `.github` hold the configs and Dependabot files; the rest lead to the
    // workflows and to each called action, and `tools/unused`, which nothing calls, is not read.
    assert_eq!(
        listed,
        [
            "",
            ".github",
            ".github/actions",
            ".github/actions/cache",
            ".github/actions/node",
            ".github/actions/setup",
            ".github/workflows",
            "docker",
        ]
    );
}

/// A file the tree lists but the API refuses, or no longer has, is an error of that file: the rest
/// of the repository is still reported and the run exits 2. A refused Dependabot config stops the
/// run, as an unreadable config does.
#[test]
fn a_remote_file_that_cannot_be_read_fails_only_that_file() {
    let contents = |repository: &str, path: &str| -> &'static str {
        format!("/repos/fixture/{repository}/contents/{path}?ref={COMMIT}").leak()
    };
    let node = contents("composite", ".github/actions/node/action.yml");
    let refused: &'static [Failure] =
        vec![(node, "403 Forbidden", "", "Resource not accessible")].leak();
    let gone: &'static [Failure] = vec![(node, "404 Not Found", "", "Not Found")].leak();
    for (failures, reason) in [(refused, "HTTP 403"), (gone, "disappeared")] {
        let (api, _) = github_api(Api {
            failures,
            ..Api::default()
        });
        let output = bin()
            .args(["--no-online-audits", "--no-config", "-f", "json"])
            .args(["--gh-hostname", &api, "--gh-token", TOKEN])
            .arg("fixture/composite")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(
            stderr.contains(".github/actions/node/action.yml") && stderr.contains(reason),
            "{stderr}"
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["errors"].as_array().unwrap().len(), 1, "{report:#}");
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["rule"] == "deprecated-command"
                        && finding["path"]
                            .as_str()
                            .unwrap()
                            .ends_with(".github/actions/setup/action.yml")
                }),
            "{report:#}"
        );
    }

    let dependabot = contents("insecure", ".github/dependabot.yml");
    let limited: &'static [Failure] = vec![(
        dependabot,
        "403 Forbidden",
        "x-ratelimit-remaining: 0\r\nx-ratelimit-reset: 9999999999\r\n",
        "API rate limit exceeded",
    )]
    .leak();
    let (api, _) = github_api(Api {
        failures: limited,
        ..Api::default()
    });
    let output = bin()
        .args(["--persona", "pedantic", "--no-online-audits", "--no-config"])
        .args(["--gh-hostname", &api, "--gh-token", TOKEN])
        .arg("fixture/insecure")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("rate limit"), "{stderr}");
}

/// Of the chains in the fixture, only the one that reaches a fourth level is reported, on that workflow. The
/// others run: one at the limit, a shared name reached by a root, and a loop that a root feeds.
#[test]
fn workflow_run_chains_report_only_the_workflow_at_the_fourth_level() {
    let output = bin()
        .args([
            "--persona",
            "auditor",
            "--offline",
            "--fail-on",
            "none",
            "--format",
            "json",
        ])
        .arg(fixture("repos/workflow-run-chain"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut chains: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "workflow-run-chain")
        .map(|finding| {
            (
                finding["path"].as_str().unwrap().to_owned(),
                finding["message"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    chains.sort();
    let expected = [
        (
            "05-notify.yml",
            "never runs: workflow_run chain Build -> Test -> Package -> Publish -> Notify is deeper than the 3 levels GitHub runs",
        ),
        (
            "23-prune.yml",
            "never runs: workflow_run chain .github/workflows/19-unnamed.yml -> Mirror -> Sync -> Archive -> Prune is deeper than the 3 levels GitHub runs",
        ),
    ];
    assert_eq!(chains.len(), expected.len(), "{chains:?}");
    for ((path, message), (file, text)) in chains.iter().zip(expected) {
        assert!(path.ends_with(file), "{path}");
        assert_eq!(message, text);
    }
}

/// `unlocked-action` reports only a step of an onboarded workflow whose action the lockfile does not list for
/// that workflow. The fixture's other steps, a sub-path action of a listed repository, a workflow the lockfile
/// does not list, a reusable workflow call, a local action, and a container image are not reported.
#[test]
fn unlocked_action_reports_only_onboarded_steps_missing_from_the_lockfile() {
    let output = bin()
        .args(["--persona", "auditor", "--offline", "--fail-on", "none"])
        .arg(fixture("repos/unlocked-action"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let unlocked = diagnostics(&stdout, "unlocked-action");
    assert_eq!(unlocked.len(), 1, "{stdout}");
    assert!(
        unlocked[0]
            .0
            .contains("`actions/setup-node@v4` is not in the list of this workflow in `.github/workflows/actions.lock`"),
        "{stdout}"
    );
    assert!(unlocked[0].1.contains("ci.yml:"), "{stdout}");
}

/// A lockfile that does not parse is one finding that names the file. No step is reported from it.
#[test]
fn an_unreadable_lockfile_is_one_finding() {
    let temp = TempDir::new("unreadable-lockfile");
    copy_tree(&fixture("repos/unlocked-action"), &temp);
    fs::write(
        temp.join(".github/workflows/actions.lock"),
        "workflows: [\n",
    )
    .unwrap();
    let output = bin()
        .args(["--persona", "auditor", "--offline", "--fail-on", "none"])
        .arg(&*temp)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let unlocked = diagnostics(&stdout, "unlocked-action");
    assert_eq!(unlocked.len(), 1, "{stdout}");
    assert!(
        unlocked[0]
            .0
            .contains("`.github/workflows/actions.lock` cannot be read"),
        "{stdout}"
    );
    assert!(unlocked[0].1.contains("actions.lock:"), "{stdout}");
}

/// `impostor-commit` checks each commit of the lockfile against the ref it was resolved from. The fake API
/// reports `main...2222…` as diverged, and the tags of `actions/checkout` do not hold that commit.
#[test]
fn impostor_commit_checks_the_commits_of_the_lockfile() {
    let temp = TempDir::new("impostor-lockfile");
    fs::create_dir_all(temp.join(".github/workflows")).unwrap();
    fs::write(
        temp.join(".github/workflows/ci.yml"),
        "name: CI\non: push\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    steps:\n      - run: make\n",
    )
    .unwrap();
    fs::write(
        temp.join(".github/workflows/actions.lock"),
        "version: 'v0.0.3'\nworkflows:\n    '.github/workflows/ci.yml':\n        - 'actions/checkout@main'\ndependencies:\n    'actions/checkout@main':\n        ref: 'main'\n        commit: 'sha1-2222222222222222222222222222222222222222'\n        owner_id: 44036562\n        repo_id: 197814629\n",
    )
    .unwrap();
    let (api, _) = github_api(Api::default());
    let output = bin()
        .args([
            "--persona",
            "auditor",
            "--fail-on",
            "none",
            "--no-config",
            "--gh-token",
            TOKEN,
            "--gh-hostname",
            &api,
        ])
        .arg(&*temp)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let impostor = diagnostics(&stdout, "impostor-commit");
    assert_eq!(impostor.len(), 1, "{stdout}");
    assert!(
        impostor[0]
            .0
            .contains("is not on main or a tag of actions/checkout"),
        "{stdout}"
    );
    assert!(impostor[0].1.contains("actions.lock:"), "{stdout}");
}
