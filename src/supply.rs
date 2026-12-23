//! `uphold supply-chain` -- origin, advisories, workflow security, first-party
//! git pins and committed secrets, in one run.
//!
//! Four external scanners over dependencies and workflows, orchestrated:
//! osv-scanner (known vulnerabilities and reported-malicious packages), zizmor
//! (workflow security), cargo-deny (origin, advisories, bans, licenses) and
//! cargo-vet (has anyone looked at this dependency). Beside them runs one check
//! of this crate's own: the git sources a Python lock or an npm manifest names,
//! which no registry holds and no scanner reads, checked against their own
//! remote (see `references`).
//!
//! Heuristic malware scanning of unreported packages is not done here. The
//! window it covered -- a malicious release published but not yet reported to
//! OSV -- is closed at install time instead, by the package manager's own
//! release-age setting, which refuses a version younger than the window.
//!
//! A sixth, gitleaks, reads commits rather than manifests, and owns secret
//! shapes: the token formats, entropy thresholds and allowlists the
//! `credentials` set's regexes approximated by hand. It runs only where the
//! policy inherits that set, and it is the one scanner here pinned to a
//! version, for the reason given at `GITLEAKS_VERSION`.
//!
//! It exists because seven repositories in one workspace carried this
//! orchestration as a ~100-line shell task, near-identical, and the copies had
//! already diverged: one grew a failure-output dump the others lack, so the
//! same red printed a reason on one machine and a bare FAILED on the rest.
//! The orchestration is one decision; seven transcriptions of it are seven
//! places for the next fix to miss.
//!
//! What this binary adds over the shell it replaces is the third answer. The
//! shell spelled "the scanner refused" and "the scanner is not installed" the
//! same way, exit 1 via `command not found`; here a tool that is not on PATH
//! is COULD NOT LOOK -- reported by name, never a pass, and exit 2 through the
//! one verdict ranking this crate has, so a machine missing a scanner blocks
//! exactly as loudly while saying what to install.
//!
//! What it deliberately does NOT do: re-judge any scanner's findings. A tool's
//! verdict is its own, its output is shown when it refuses, and the one filter
//! applied (cargo-deny's headline lines) drops classes that describe the
//! config rather than a dependency. A wrapper that re-judged findings would be
//! a second opinion nobody asked for, drifting from the tool it wraps.
//!
//! What IS read out of a scanner's output is the opposite of a finding: its
//! own admission that it did not look. Three of the four need it, because they
//! cannot say so in their exit code. cargo-vet answers 255 both for an
//! unvetted dependency and for a store it could not open; cargo-deny's exit 1
//! is a matched advisory or a database it could not fetch; and zizmor, handed
//! one unparseable workflow among good ones, skips it and exits 0. None of those
//! is a judgement about a dependency being re-judged here. Each is the record
//! that a question went unasked, which is this command's third verdict and the
//! reason it exists.
//!
//! THOSE READERS HAVE A FLOOR. Each was written by running one release of its
//! scanner, and a release old enough to print something else turns the
//! could-not-look it matches into whichever verdict the unmatched text falls
//! through to. So each scanner is asked its version before it runs, and one
//! older than its `Floor` -- or one whose version cannot be read -- is
//! could-not-look, the same shape as not on PATH. A floor, not a pin: the host
//! still supplies the scanner, and gitleaks alone is pinned, for its own reason.
//!
//! WHAT NOTHING HERE READS IS SAID OUT LOUD TOO. zizmor parses GitHub Actions
//! and nothing else, so a pipeline defined for any other vendor is read by no
//! scanner here -- an asymmetry of tooling, not preference: Actions is the CI
//! system somebody wrote a scanner for, and the defects are the same file to
//! file. The run prints those files rather than leaving the gap implicit in a
//! section list nobody enumerates.
//!
//! IT IS DECLARED RATHER THAN FILLED because the only candidate fails open.
//! checkov, the one scanner found that reads a CircleCI config, logs a YAML
//! parse error at debug level and exits 0, so a config it could not read comes
//! back indistinguishable from a clean one -- this command's third verdict
//! imported as a silent pass. Named here, not run.
//!
//! NOTHING HERE WRITES A LOCKFILE INTO THE TREE IT SCANS. Every scanner that
//! resolves -- cargo-deny, cargo-vet, `uv export`, and the `cargo metadata`
//! the cargo-deny section asks -- runs `--locked`, so a lock that is missing
//! or out of step is that tool's refusal. A lock written for the scan is an
//! untracked file after every sweep and a verdict on versions nobody builds,
//! which is the shape this command exists to refuse.
//!
//! What the run looks at is a RANGE, not a tree. Every scanner here reaches the
//! network, and a push that changes no lockfile, manifest or workflow was
//! paying for all five: the whole-tree form is now `--all`, and the pre-push
//! form scans what the push actually changed. The range comes from the same
//! `runner::Source` the pre-push guard reads, so there is one reader of what a
//! push is; no range and no flag is exit 2 rather than a fall-through to the
//! working tree, for the reason the guard refuses an absent source.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Policy;
use crate::error::{Exit, Fatal, Result, verdict};

mod references;

/// The zizmor policy run where the repository has none of its own.
const ZIZMOR_DEFAULT: &str = include_str!("../policy/zizmor.default.yml");

/// Directory names never descended into. The same list every copy of the
/// shell task carried: build output, vendored trees and upstream imports are
/// somebody else's manifests, and scanning them reports somebody else's
/// backlog.
const PRUNE: [&str; 5] = ["target", "node_modules", ".git", "vendor", "upstream"];

/// CI configuration no scanner here reads, by directory -- the whole of one
/// is pipeline definition. Named so the run can say the files went unscanned;
/// there is no scanner to point at them.
const UNSCANNED_CI_DIRS: [&str; 1] = [".circleci"];

/// The same by file name, for the vendors that put one pipeline in one file.
///
/// A list, not a pattern: `*.yml` at a repository root is a config file for
/// anything, and the declaration on files no CI runner reads is noise.
const UNSCANNED_CI_FILES: [&str; 4] = [
    ".gitlab-ci.yml",
    ".gitlab-ci.yaml",
    "azure-pipelines.yml",
    "Jenkinsfile",
];

/// What one section established.
enum Section {
    /// Ran and found nothing to refuse.
    Clean,
    /// Ran and refused; the reason was already printed.
    Failed,
    /// Could not run -- a missing tool, an enumeration that errored. Never a
    /// pass, and never spelled like a refusal.
    CouldNotLook(String),
    /// Nothing here for this section to read. Said out loud, because "no
    /// manifests found" and "checked and clean" must never look the same.
    Nothing(String),
}

/// One section: its banner, and the function that runs it.
type SectionRun<'a> = (&'static str, &'a dyn Fn(&Path, &Scope) -> Result<Section>);

/// The file names a scanner here reads. Everything else in a diff -- source,
/// documentation, a test fixture -- changes nothing any of these
/// tools would answer differently, so a range holding only those is a range with
/// nothing to scan rather than a range nobody scanned.
const MANIFEST_NAMES: [&str; 6] = [
    "Cargo.toml",
    "Cargo.lock",
    "uv.lock",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
];

/// The subset osv-scanner is handed by path. A manifest without a lock beside
/// it resolves to nothing pinned, and `-L` on one is a scan of a wish list.
const LOCK_NAMES: [&str; 3] = ["Cargo.lock", "uv.lock", "package-lock.json"];

/// What this run was asked to look at.
///
/// `Changed` carries paths relative to the root, submodule members included and
/// prefixed by their submodule path, because that is how every section names
/// what it read.
pub(crate) enum Scope {
    /// Every manifest in the tree -- `--all`, and what this command did before
    /// there was a range.
    Whole,
    /// What the ranges changed, filtered to the names above, and the ranges
    /// themselves as `(from, to)` commit pairs. gitleaks reads commits rather
    /// than files, so it is handed the second; every other section reads the
    /// first.
    Changed(Vec<PathBuf>, Vec<(String, String)>),
}

/// The bundled set whose inheritance turns the gitleaks section on.
///
/// Gated on the set rather than run everywhere because a missing scanner is
/// exit 2: a repository that never asked for credential scanning would
/// otherwise have every push refused on a machine without gitleaks, on the
/// strength of an uphold bump.
pub(crate) const SECRETS_SET: &str = "credentials";

/// `uphold supply-chain`. `secrets` is whether the policy inherits
/// [`SECRETS_SET`].
///
/// `policy` is read for the declared owner, which decides which git
/// dependencies are first party, and for any `[[supply_chain.waive]]` row left
/// from the guarddog section this command no longer has: those are named as
/// ignored, and are not a failure.
pub(crate) fn run(root: &Path, scope: &Scope, secrets: bool, policy: &Policy) -> Result<Exit> {
    let manifests_moved = !matches!(scope, Scope::Changed(paths, _) if paths.is_empty());
    if !manifests_moved && !secrets {
        println!(
            "supply chain: nothing in this range that a scanner reads -- no lockfile, \
                 manifest or workflow changed"
        );
        return Ok(Exit::Clean);
    }
    for waiver in &policy.supply_chain.waive {
        eprintln!(
            "supply chain: ignoring `[[supply_chain.waive]]` for {} ({}): scanner {:?} is no \
             longer run by uphold, so the row waives nothing. Remove it (its reason was: {})",
            waiver.package, waiver.check, waiver.scanner, waiver.reason
        );
    }
    let mut failed = 0_usize;
    let mut unread = 0_usize;
    let pinned = |at: &Path, over: &Scope| git_pins(at, over, policy);
    let mut sections: Vec<SectionRun<'_>> = Vec::new();
    if manifests_moved {
        let dependencies: [SectionRun<'_>; 5] = [
            (
                "OSV -- known vulnerabilities and reported-malicious packages",
                &osv,
            ),
            ("zizmor -- workflow security", &zizmor),
            ("cargo-deny -- origin, advisories, bans, licenses", &deny),
            ("cargo-vet -- has anyone looked at this dependency", &vet),
            (
                "git pins -- first-party git sources against their own remote",
                &pinned,
            ),
        ];
        sections.extend(dependencies);
    } else {
        println!(
            "supply chain: no lockfile, manifest or workflow changed in this range, so only \
             gitleaks has anything to read"
        );
    }
    sections.push((
        "gitleaks -- committed secrets",
        if secrets {
            &gitleaks
        } else {
            &gitleaks_not_asked
        },
    ));
    for (title, section) in sections {
        println!("\n== {title}");
        match section(root, scope)? {
            Section::Clean => {}
            Section::Failed => {
                failed += 1;
                println!("   FAILED");
            }
            Section::CouldNotLook(reason) => {
                unread += 1;
                eprintln!("   NOT CHECKED: {reason}");
            }
            Section::Nothing(reason) => println!("   {reason}"),
        }
    }
    println!();
    let exit = verdict(failed, unread);
    match exit {
        Exit::Clean => println!("supply chain: all checks passed"),
        Exit::Violations => println!("supply chain: FAILED -- see the sections marked above"),
        Exit::Broken => println!(
            "supply chain: {unread} check(s) could not look, which is not a pass -- see the \
             sections marked NOT CHECKED"
        ),
    }
    Ok(exit)
}

/// `uphold supply-chain --staged`: gitleaks alone, over the staged diff.
///
/// The pre-commit half of the secret scan. The range scan catches a secret at
/// pre-push, which is after it is in local history; a commit carrying one has
/// to be rewritten out, not just edited. gitleaks reads no network, so the
/// reason the other five sections stay off the commit path -- a round trip on
/// every commit -- is not a reason here, and they are not run: a commit moves
/// no pushed range, and their sweep is the push's job.
///
/// Gated on [`SECRETS_SET`] for the reason the range scan is: a missing
/// gitleaks is exit 2, and a policy that never asked for secret scanning must
/// not have every commit refused on a machine without it.
pub(crate) fn run_staged(root: &Path, secrets: bool) -> Result<Exit> {
    println!("== gitleaks -- secrets in the staged diff");
    let section = if !secrets {
        gitleaks_not_asked(root, &Scope::Whole)?
    } else if let Some(reason) = on_path("gitleaks").or_else(gitleaks_version_mismatch) {
        Section::CouldNotLook(reason)
    } else {
        gitleaks_passes(
            root,
            vec![(
                String::from("the staged diff"),
                Some(String::from("--staged")),
            )],
        )?
    };
    let exit = match section {
        Section::Clean => verdict(0, 0),
        Section::Nothing(reason) => {
            println!("   {reason}");
            verdict(0, 0)
        }
        Section::Failed => {
            println!("   FAILED");
            verdict(1, 0)
        }
        Section::CouldNotLook(reason) => {
            eprintln!("   NOT CHECKED: {reason}");
            verdict(0, 1)
        }
    };
    match exit {
        Exit::Clean => println!("secrets: the staged diff passed"),
        Exit::Violations => println!("secrets: FAILED -- unstage or remove what is marked above"),
        Exit::Broken => println!(
            "secrets: the staged diff could not be scanned, which is not a pass -- see NOT \
             CHECKED above"
        ),
    }
    Ok(exit)
}

fn on_path(tool: &str) -> Option<String> {
    if crate::probe::on_path(tool) {
        None
    } else {
        Some(format!("{tool} is not on PATH, so this was not checked"))
    }
}

/// A `major.minor.patch` release number, ordered the way releases are.
///
/// Hand-parsed rather than a semver crate: the only question asked of it is
/// "at least this", and a pre-release or build suffix is dropped rather than
/// ranked, so `1.30.0-rc1` counts as `1.30.0`. No scanner here ships one on
/// the channels a host installs from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64, u64, u64);

impl std::fmt::Display for Version {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The first `major.minor.patch` in what a tool printed for `--version`.
///
/// The FIRST, because osv-scanner prints its own version and then the
/// osv-scalibr library's on the next line, and the second is not the tool's.
/// A word is one number only if all three parts are digits: `cargo-deny`, the
/// word before the version, is not one, and neither is a two-part `3.2`.
fn parse_version(said: &str) -> Option<Version> {
    said.split_whitespace().find_map(|word| {
        let word = word.strip_prefix('v').unwrap_or(word);
        let release = word.split(['-', '+']).next()?;
        let mut parts = release.split('.');
        let mut number = || -> Option<u64> {
            let part = parts.next()?;
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        };
        let version = Version(number()?, number()?, number()?);
        parts.next().is_none().then_some(version)
    })
}

/// The oldest release of one scanner whose output this binary's reader of it
/// was measured against.
///
/// A floor, not a pin. The readers below match a scanner's exit codes and the
/// text it prints when it did not look; a release old enough to print
/// something else turns that could-not-look into whichever verdict the
/// unmatched text falls through to. A newer one may reword too, but that is a
/// release nobody here has measured yet, not one known to predate the reader.
/// Each floor sits beside the reader that depends on it, so raising one is the
/// same diff as changing the text the reader matches.
struct Floor {
    /// The name the refusal uses.
    tool: &'static str,
    /// The program that prints its version...
    program: &'static str,
    /// ...and what it is handed to print it.
    args: &'static [&'static str],
    /// The oldest release accepted.
    oldest: Version,
}

impl Floor {
    /// The version command as the reader would type it.
    fn asked(&self) -> String {
        std::iter::once(self.program)
            .chain(self.args.iter().copied())
            .collect::<Vec<&str>>()
            .join(" ")
    }
}

/// Why this scanner is not one to run, or `None` when it is.
///
/// Missing from PATH, a version it would not print, one this could not read,
/// and one older than the floor are each could-not-look: in every case the
/// reader downstream would be matching text nobody knows the shape of.
fn ready(floor: &Floor) -> Option<String> {
    if let Some(reason) = on_path(floor.program) {
        return Some(reason);
    }
    let asked = floor.asked();
    let tool = floor.tool;
    let output = match Command::new(floor.program).args(floor.args).output() {
        Ok(output) => output,
        Err(error) => {
            return Some(format!(
                "could not run `{asked}` to learn which {tool} this is: {error}, so this \
                 was not checked"
            ));
        }
    };
    let said = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Some(format!(
            "`{asked}` did not answer (is {tool} installed?), so which {tool} this is is \
             unknown and this was not checked: {}",
            first_said(&String::from_utf8_lossy(&output.stderr))
        ));
    }
    against_floor(floor, &said)
}

/// What a scanner's `--version` answer says about running it: `None` when the
/// version is at or above the floor, the reason otherwise.
fn against_floor(floor: &Floor, said: &str) -> Option<String> {
    let asked = floor.asked();
    let tool = floor.tool;
    let oldest = floor.oldest;
    let Some(found) = parse_version(said) else {
        return Some(format!(
            "`{asked}` printed no version this could read ({:?}), so this was not checked; \
             this uphold reads {tool} {oldest} or later",
            first_said(said)
        ));
    };
    if found < oldest {
        return Some(format!(
            "{tool} {found} is older than {oldest}, the oldest this uphold reads, so this \
             was not checked; upgrade {tool} to {oldest} or later"
        ));
    }
    None
}

/// Run one tool, show what it said when it refused, and read its answer.
///
/// A tool that died on a signal answered nothing, and nothing is could-not-
/// look rather than either verdict.
///
/// A NON-ZERO EXIT IS NOT ALWAYS A VERDICT. Some tools answer the same code
/// for "your tree is out of step" and for "I could not start" -- cargo-vet
/// answers 255 for both -- and mapping every non-zero code to a refusal files
/// the second under the first, which is the failure this command exists to
/// refuse, one layer down. The reader is handed stdout and stderr and names
/// the could-not-look when it sees one. A tool whose exit code already
/// separates the two passes a reader that never fires.
fn tool_read(
    root: &Path,
    program: &str,
    args: &[&str],
    unread: impl Fn(i32, &str, &str) -> Option<String>,
) -> Result<Section> {
    if let Some(reason) = on_path(program) {
        return Ok(Section::CouldNotLook(reason));
    }
    let output = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|error| Fatal::new(format!("could not run {program}: {error}")))?;
    let Some(code) = output.status.code() else {
        return Ok(Section::CouldNotLook(format!(
            "{program} was killed and gave no verdict"
        )));
    };
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    // THE READER IS ASKED BEFORE THE ZERO IS BELIEVED. A tool that skipped an
    // input it could not parse and exited 0 anyway -- zizmor, handed one bad
    // workflow among good ones -- is the same could-not-look as one that
    // refused to start, and a reader consulted only on failure would never see
    // it. The exit code is passed in because for some tools it is the whole
    // answer and for others it is the ambiguous part.
    let unread = unread(code, &out, &err);
    if unread.is_none() && code == 0 {
        return Ok(Section::Clean);
    }
    for line in out.lines().chain(err.lines()) {
        println!("   {line}");
    }
    if let Some(reason) = unread {
        return Ok(Section::CouldNotLook(reason));
    }
    Ok(Section::Failed)
}

/// Every file of one name under the root, with the prune list applied.
///
/// "It failed" is kept distinct from "it found nothing": an unreadable
/// directory poisons the enumeration rather than shrinking it, because a scan
/// that looked at part of a tree and reported on all of it is the shape this
/// repository exists to refuse.
fn find_named(root: &Path, name: &str) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let walk = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .filter_entry(|entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|file| !PRUNE.contains(&file))
        })
        .build();
    for entry in walk {
        let entry = entry.map_err(|error| {
            Fatal::new(format!(
                "could not enumerate the tree looking for {name}: {error}. A scan that \
                 looked at part of the tree must not report on all of it"
            ))
        })?;
        if entry.file_name().to_str() == Some(name)
            && entry.file_type().is_some_and(|kind| kind.is_file())
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    Ok(found)
}

/// Is this a path this run has anything to say about?
///
/// Two halves are what a scanner would read: a manifest or lock by name at any
/// depth, and any file under a `.github/workflows` directory. The third is the
/// opposite -- CI configuration nothing reads -- and it is here BECAUSE
/// nothing reads it: a push changing only a `.gitlab-ci.yml` would otherwise
/// leave an empty range, and be told there was nothing here a scanner reads
/// over the one file class whose being unread is worth saying out loud.
/// Nothing downstream is handed it: every section selects its own inputs by
/// name or by `is_workflow`.
/// A path with a pruned directory anywhere in it: vendored, generated or
/// upstream content, which the whole-tree walks leave out at every level.
fn pruned(path: &Path) -> bool {
    path.iter()
        .any(|part| part.to_str().is_some_and(|name| PRUNE.contains(&name)))
}

fn interesting(path: &Path) -> bool {
    let named = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| MANIFEST_NAMES.contains(&name));
    named || is_workflow(path) || is_unscanned_ci(path)
}

/// A file inside a `.github/workflows` directory, at any depth.
fn is_workflow(path: &Path) -> bool {
    let parts: Vec<&std::ffi::OsStr> = path.iter().collect();
    parts.windows(3).any(|window| {
        window.first() == Some(&".github".as_ref()) && window.get(1) == Some(&"workflows".as_ref())
    })
}

/// A CI configuration file no scanner in this set reads.
///
/// Mirrors `is_workflow`: anything under a listed directory at any depth, and
/// a listed name at any depth. The directory itself is not one -- a directory
/// is not a file anybody could have scanned.
fn is_unscanned_ci(path: &Path) -> bool {
    let parts: Vec<&std::ffi::OsStr> = path.iter().collect();
    let Some((last, ancestors)) = parts.split_last() else {
        return false;
    };
    let named = last
        .to_str()
        .is_some_and(|name| UNSCANNED_CI_FILES.contains(&name));
    let under = ancestors.iter().any(|part| {
        part.to_str()
            .is_some_and(|name| UNSCANNED_CI_DIRS.contains(&name))
    });
    named || under
}

/// Every unscanned CI file in scope, as root-relative paths.
///
/// The walk poisons on an unreadable directory like every other enumeration
/// here: a declaration naming two of three files understates the gap.
fn unscanned_ci(root: &Path, scope: &Scope) -> Result<Vec<PathBuf>> {
    if let Scope::Changed(paths, _) = scope {
        return Ok(paths
            .iter()
            .filter(|path| is_unscanned_ci(path))
            .cloned()
            .collect());
    }
    let mut found = Vec::new();
    let walk = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .filter_entry(|entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|file| !PRUNE.contains(&file))
        })
        .build();
    for entry in walk {
        let entry = entry.map_err(|error| {
            Fatal::new(format!(
                "could not enumerate the tree looking for CI configuration: {error}. A run \
                 that says which files went unscanned must not miss one"
            ))
        })?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        if is_unscanned_ci(relative) {
            found.push(relative.to_path_buf());
        }
    }
    found.sort();
    Ok(found)
}

/// Say which CI configuration nobody looked at, before zizmor says what it did.
///
/// A statement, not a verdict: neither count in `run` moves, because nothing
/// failed and nothing was prevented from looking. What it refuses is the
/// silence -- five green sections over an unread pipeline read like six.
fn declare_unscanned_ci(root: &Path, scope: &Scope) -> Result<()> {
    for path in unscanned_ci(root, scope)? {
        println!(
            "   {} is CI configuration no scanner here reads -- a declared gap, \
             not a scanner that failed",
            path.display()
        );
    }
    Ok(())
}

/// The scope of one or more ranges, submodule pointers expanded.
///
/// A range whose start is the all-zero id is a branch the remote does not have,
/// and there is no ancestor to diff against: that widens to every manifest and
/// says so, because the alternative is scanning nothing for the one push that
/// introduces everything.
pub(crate) fn scope_for_ranges(root: &Path, ranges: &[(String, String)]) -> Result<Scope> {
    let mut changed = BTreeSet::new();
    let mut read = Vec::new();
    for (from, to) in ranges {
        // A deleted ref pushes no content. Nothing arrives, so nothing is
        // scanned; the range would not even parse.
        if is_zero(to) {
            continue;
        }
        if is_zero(from) {
            println!(
                "   a branch the remote does not have: no ancestor to diff against, so every \
                 manifest and every commit is in scope"
            );
            return Ok(Scope::Whole);
        }
        // Collected only once the diff below has parsed it: a revision git
        // cannot resolve fails there, before any scanner is handed it.
        collect_range(root, Path::new(""), from, to, &mut changed)?;
        read.push((from.clone(), to.clone()));
    }
    Ok(Scope::Changed(changed.into_iter().collect(), read))
}

/// The same, from git's pre-push ref lines.
///
/// The line is `<local-ref> <local-sha> <remote-ref> <remote-sha>`, and the
/// range being pushed runs from the remote's sha to the local one. Parsed here
/// rather than anywhere new because `runner` already reassembles a runner's
/// environment INTO that shape, so both channels reach one parser.
///
/// A ref under [`NOTES`] is left out, and said so. Its commits carry notes --
/// text a tool attached to other commits, such as a signed gate record whose
/// cache-key hashes gitleaks reads as API keys -- and no manifest, so there is
/// nothing a dependency scanner could read. Kept in, its first push names the
/// all-zero sha and widens to every commit in the repository: one record
/// refuses the push that publishes it.
pub(crate) fn scope_for_push(root: &Path, refs: &str) -> Result<Scope> {
    let mut ranges = Vec::new();
    for line in refs.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if let [local_ref, local_sha, _remote_ref, remote_sha] = fields[..] {
            if local_ref.starts_with(NOTES) {
                println!(
                    "   {local_ref} is git notes, which no scanner here reads -- a declared gap, \
                     not a scanner that failed"
                );
                continue;
            }
            ranges.push(((*remote_sha).to_owned(), (*local_sha).to_owned()));
        }
    }
    scope_for_ranges(root, &ranges)
}

/// Where git keeps notes. The pushed-ref scope and gitleaks' every-commit pass
/// both leave it out, for the reason [`scope_for_push`] gives.
const NOTES: &str = "refs/notes/";

/// git's all-zero object id, in either of the lengths git writes it in.
fn is_zero(sha: &str) -> bool {
    !sha.is_empty() && sha.chars().all(|character| character == '0')
}

/// Refuse a changed file whose copy on disk is not the one the range ends at.
///
/// The range names WHICH files a scanner reads, and every scanner then opens
/// them in the working tree. `git push origin other-branch` typed on `main`
/// handed the scanners `main`'s manifests under the other branch's file names,
/// and an uncommitted edit did the same on the branch itself: a clean verdict
/// about bytes the push does not carry. A file missing from disk was worse, an
/// empty manifest counted as checked.
///
/// Compared by blob id, as git would store the file on disk, so a line-ending
/// or clean filter that the checkout applied does not read as a difference. A
/// path that is not a regular file at the end of the range -- a symlink, a
/// gitlink -- has no bytes a scanner opens by this name and is not compared.
fn on_disk_as_pushed(
    directory: &Path,
    path: &str,
    to: &str,
    ask: &impl Fn(&[&str]) -> Result<String>,
) -> Result<()> {
    let entry = ask(&["ls-tree", to, "--", path])?;
    let Some((meta, _)) = entry.split_once('\t') else {
        return Ok(());
    };
    let fields: Vec<&str> = meta.split_whitespace().collect();
    let [mode, "blob", pushed] = fields[..] else {
        return Ok(());
    };
    if mode == "120000" {
        return Ok(());
    }
    let here = directory.join(path);
    let on_disk = if here.is_file() {
        Some(ask(&["hash-object", "--", path])?)
    } else {
        None
    };
    if on_disk.as_deref().map(str::trim) == Some(pushed) {
        return Ok(());
    }
    let short: String = to.chars().take(12).collect();
    Err(Fatal::new(format!(
        "{} is in the range being scanned, and the copy on disk is {} the one {short} \
         carries. The scanners read the working tree, so a verdict here would be about \
         a file this range does not publish.\n\n\
         Check out {short}, or put the uncommitted change to that file aside, and run \
         this again.",
        here.display(),
        if on_disk.is_some() {
            "not"
        } else {
            "missing, so not"
        },
    )))
}

/// What one range changed under `prefix`, recursing through submodule pointers.
fn collect_range(
    root: &Path,
    prefix: &Path,
    from: &str,
    to: &str,
    out: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let directory = root.join(prefix);
    let range = format!("{from}..{to}");
    // A non-empty prefix is a submodule: a repository of its own, which the
    // hooked repository's environment would answer for instead.
    let ask = |args: &[&str]| {
        if prefix.as_os_str().is_empty() {
            crate::git::run(&directory, args)
        } else {
            crate::git::run_elsewhere(&directory, args)
        }
    };
    // `T` as well: a path whose type changed -- a gitlink, a symlink -- into a
    // regular file is new content at that path, and a scanner reads files.
    for line in ask(&["diff", "--name-only", "--diff-filter=ACMRT", &range])?.lines() {
        let path = prefix.join(line);
        if interesting(&path) && !pruned(&path) {
            on_disk_as_pushed(&directory, line, to, &ask)?;
            out.insert(path);
        }
    }

    // A gitlink is a pointer, and the pointer is the only thing the
    // superproject's diff shows. `--raw` is where the two shas it moved between
    // are written down; without them a bumped submodule reads as one changed
    // file called `sub`, which no scanner reads, and a member's new lockfile is
    // never looked at.
    for line in ask(&["diff", "--raw", &range])?.lines() {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let fields: Vec<&str> = meta.split_whitespace().collect();
        let [_, destination_mode, old, new, ..] = fields[..] else {
            continue;
        };
        // Only a pointer that is still a gitlink at the end of the range has a
        // tree to read. One deleted in the range -- the submodule removed, or
        // replaced by files tracked in its place -- points at nothing, and
        // whatever stands at the path now is in the diff above as files.
        // Expanding it demanded a checkout of a submodule that no longer
        // exists and refused the push for it.
        if destination_mode != "160000" {
            continue;
        }
        let submodule = prefix.join(path);
        // A vendored member is somebody else's repository: its workflows run in
        // its own CI and its manifests are its own backlog. `--all` prunes the
        // same tree, so a range must not read what the whole scan leaves out.
        if pruned(&submodule) {
            println!(
                "   {} moved, and it sits under a vendored tree this scan prunes, so it is \
                 not read -- the same gap `--all` declares",
                submodule.display()
            );
            continue;
        }
        expand_gitlink(root, &submodule, old, new, out)?;
    }
    Ok(())
}

/// One moved submodule pointer, read inside the submodule.
///
/// Three answers, and the difference between them is the point. The store has
/// both commits: diff them, and the members' own manifests are in scope. The
/// store has neither or only one -- a shallow clone, a fetch nobody ran -- and
/// the range cannot be read, so every manifest under it is, which is the
/// widening a scan must take when it cannot narrow. Not checked out at all is
/// neither: there is no tree to widen INTO, and reporting on a submodule whose
/// files are absent is the "looked at part of it, reported on all of it" shape
/// this crate exists to refuse.
fn expand_gitlink(
    root: &Path,
    submodule: &Path,
    old: &str,
    new: &str,
    out: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let directory = root.join(submodule);
    if !crate::git::is_checked_out(&directory) {
        return Err(Fatal::new(format!(
            "the submodule {} moved in this range and is not checked out, so its manifests \
             cannot be read. Run `git submodule update --init {}`, or scan the whole tree \
             with `uphold supply-chain --all`",
            submodule.display(),
            submodule.display()
        )));
    }
    let has = |sha: &str| -> Result<bool> {
        if is_zero(sha) {
            return Ok(false);
        }
        Ok(crate::git::try_run_elsewhere(
            &directory,
            &["cat-file", "-e", &format!("{sha}^{{commit}}")],
        )?
        .is_some())
    };
    if has(old)? && has(new)? {
        return collect_range(root, submodule, old, new, out);
    }
    println!(
        "   {} moved to a commit its object store does not have, so every manifest under it \
         is in scope",
        submodule.display()
    );
    widen_into(root, submodule, out)
}

/// Every manifest and workflow file under one directory, as root-relative paths.
fn widen_into(root: &Path, prefix: &Path, out: &mut BTreeSet<PathBuf>) -> Result<()> {
    let directory = root.join(prefix);
    let walk = ignore::WalkBuilder::new(&directory)
        .standard_filters(false)
        .filter_entry(|entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|file| !PRUNE.contains(&file))
        })
        .build();
    for entry in walk {
        let entry = entry.map_err(|error| {
            Fatal::new(format!(
                "could not enumerate {} for the manifests in scope: {error}. A scan that \
                 looked at part of the tree must not report on all of it",
                prefix.display()
            ))
        })?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        if interesting(relative) {
            out.insert(relative.to_path_buf());
        }
    }
    Ok(())
}

/// The changed paths carrying one of these names, as absolute paths.
fn selected(root: &Path, paths: &[PathBuf], names: &[&str]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| names.contains(&name))
        })
        .map(|path| root.join(path))
        .collect()
}

/// The directories those paths sit in, each named once.
fn directories_of(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = paths
        .iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    found.sort();
    found.dedup();
    found
}

fn osv(root: &Path, scope: &Scope) -> Result<Section> {
    if let Scope::Changed(paths, _) = scope {
        let locks = selected(root, paths, &LOCK_NAMES);
        if locks.is_empty() {
            return Ok(Section::Nothing(String::from("no lockfile in this range")));
        }
        if let Some(reason) = ready(&OSV_FLOOR) {
            return Ok(Section::CouldNotLook(reason));
        }
        // By path, and no exclude globs: the globs exist to keep a tree walk out
        // of somebody else's vendored manifests, and there is no walk here --
        // every path was named by the diff.
        let mut args = vec![
            String::from("scan"),
            String::from("source"),
            String::from("--allow-no-lockfiles"),
        ];
        for lock in &locks {
            args.push(String::from("-L"));
            args.push(lock.display().to_string());
        }
        println!("   {} lockfile(s) in this range", locks.len());
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        return tool_read(root, "osv-scanner", &borrowed, osv_could_not_look);
    }
    if let Some(reason) = ready(&OSV_FLOOR) {
        return Ok(Section::CouldNotLook(reason));
    }
    tool_read(
        root,
        "osv-scanner",
        &[
            "scan",
            "source",
            "-r",
            "--allow-no-lockfiles",
            // Glob form, not a bare directory name: a bare name is matched
            // against a full path, so `upstream` several levels down was
            // silently not excluded by it.
            "--experimental-exclude",
            "g:**/target/**",
            "--experimental-exclude",
            "g:**/node_modules/**",
            "--experimental-exclude",
            "g:**/vendor/**",
            "--experimental-exclude",
            "g:**/upstream/**",
            ".",
        ],
        osv_could_not_look,
    )
}

fn zizmor(root: &Path, scope: &Scope) -> Result<Section> {
    // This section's edge is the gap: what zizmor parses bounds what the whole
    // set covers. Before its early returns, so a missing zizmor and a tree
    // with no Actions workflow are still told.
    declare_unscanned_ci(root, scope)?;
    let (workflows, unit) = match scope {
        Scope::Whole => (find_workflow_dirs(root)?, "workflow directories"),
        // The changed files themselves, not their directory: zizmor reports per
        // workflow, and handing it the directory would print the whole
        // directory's backlog for one edited file.
        Scope::Changed(paths, _) => (
            paths
                .iter()
                .filter(|path| is_workflow(path))
                .map(|path| root.join(path))
                .collect(),
            "workflow file(s) in this range",
        ),
    };
    if workflows.is_empty() {
        return Ok(Section::Nothing(String::from(match scope {
            Scope::Whole => "no workflows here",
            Scope::Changed(..) => "no workflow changed in this range",
        })));
    }
    if let Some(reason) = ready(&ZIZMOR_FLOOR) {
        return Ok(Section::CouldNotLook(reason));
    }
    println!("   {} {unit}", workflows.len());
    // `--config` named explicitly: zizmor resolves it relative to a single
    // input path and finds none when handed several, then silently falls back
    // to its hash-pin default and invents a backlog. The repository's own
    // zizmor.yml wins; the bundled default answers where there is none, which
    // retires the byte-identical copy six repositories carried.
    let own = root.join("zizmor.yml");
    let (config, _kept): (PathBuf, Option<tempfile_guard::TempFile>) = if own.is_file() {
        (own, None)
    } else {
        let written = tempfile_guard::TempFile::containing(ZIZMOR_DEFAULT)?;
        (written.path.clone(), Some(written))
    };
    let mut args: Vec<String> = vec![
        String::from("--config"),
        config.display().to_string(),
        String::from("--persona=regular"),
        String::from("--no-progress"),
    ];
    args.extend(workflows.iter().map(|path| path.display().to_string()));
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    tool_read(root, "zizmor", &borrowed, zizmor_could_not_look)
}

fn find_workflow_dirs(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let walk = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .filter_entry(|entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|file| !PRUNE.contains(&file))
        })
        .build();
    for entry in walk {
        let entry = entry.map_err(|error| {
            Fatal::new(format!("could not enumerate workflow directories: {error}"))
        })?;
        if entry.file_type().is_some_and(|kind| kind.is_dir())
            && entry.path().ends_with(".github/workflows")
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    Ok(found)
}

/// The manifests cargo-deny can be pointed at, and the reasons for the ones
/// that could not be told apart from them.
///
/// Only crate and workspace roots count: a manifest with neither a `package`
/// nor a `workspace` table -- a fragment, a template -- is not a thing
/// cargo-deny can be pointed at. That is decided by parsing the TOML, not by
/// matching a line, because `[package] # note`, `[ package ]` and
/// `package.name = "x"` are all the same table to cargo and a text match
/// drops them without a word, so cargo-deny never runs on that crate.
///
/// A manifest that is unreadable or not TOML is returned as a reason rather
/// than skipped. Skipping it is the same silence by another road: the crate
/// goes unjudged and the sweep still reports a clean count. Cargo would refuse
/// it too, so it is named and the section says it could not look.
fn deny_roots(manifests: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<String>) {
    let mut roots = Vec::new();
    let mut unreadable = Vec::new();
    for manifest in manifests {
        let parsed = std::fs::read_to_string(&manifest)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                text.parse::<toml::Table>()
                    .map_err(|error| error.to_string())
            });
        match parsed {
            Ok(table) if table.contains_key("package") || table.contains_key("workspace") => {
                roots.push(manifest);
            }
            Ok(_) => {}
            Err(error) => unreadable.push(format!(
                "{}: not read as a Cargo manifest, so it was not judged: {}",
                manifest.display(),
                first_said(&error)
            )),
        }
    }
    (roots, unreadable)
}

fn deny(root: &Path, scope: &Scope) -> Result<Section> {
    let config = root.join("deny.toml");
    if !config.is_file() {
        return Ok(Section::Nothing(String::from(
            "no deny.toml at the root (write one to opt in)",
        )));
    }
    if let Some(reason) = ready(&DENY_FLOOR) {
        return Ok(Section::CouldNotLook(reason));
    }
    let manifests = match scope {
        Scope::Whole => find_named(root, "Cargo.toml")?,
        // A lock maps to the manifest beside it: cargo-deny is pointed at a
        // manifest, and a `Cargo.lock` that moved is exactly the dependency
        // change this section exists to read.
        Scope::Changed(paths, _) => {
            let mut found: Vec<PathBuf> =
                directories_of(&selected(root, paths, &["Cargo.toml", "Cargo.lock"]))
                    .into_iter()
                    .map(|directory| directory.join("Cargo.toml"))
                    .filter(|manifest| manifest.is_file())
                    .collect();
            found.sort();
            found
        }
    };
    let (crates, unreadable) = deny_roots(manifests);
    // A CRATE WITH NO LOCK OF ITS OWN IS NOT HANDED OVER BLIND. cargo-deny
    // resolves through `cargo metadata`, and pointed at a crate with no
    // Cargo.lock that cargo would use, cargo resolves a fresh one and writes
    // it into the scanned tree. Both halves are wrong: every sweep leaves an
    // untracked file behind, and the versions judged are ones nobody builds --
    // a vendored path-dependency crate without its own lockfile resolved
    // alone came out at different versions from the lock that ships it for
    // half its graph. So each one is first asked of the locks that are here:
    // see `pinned_by` for what each answer means.
    let mut parents = Parents::default();
    let mut run: Vec<PathBuf> = Vec::new();
    let mut through: Vec<(PathBuf, PathBuf)> = Vec::new();
    // A manifest that could not be read as TOML starts out among the crates
    // nobody looked at, and travels the same two exits as an unpinned one.
    let mut unpinned: Vec<String> = unreadable;
    for manifest in crates {
        if manifest.with_file_name("Cargo.lock").is_file() {
            run.push(manifest);
            continue;
        }
        let candidates = parents.candidates(root)?;
        match pinned_by(&manifest, &candidates, &mut |parent| {
            parents.ask(root, parent)
        }) {
            Pinned::Member => run.push(manifest),
            Pinned::Through(parent) => through.push((manifest, parent)),
            Pinned::Unpinned(reason) => {
                unpinned.push(format!("{}: {reason}", manifest.display()));
            }
        }
    }
    // The crate a path dependency is checked through is run whether or not
    // the range moved it: a range that changed only the dependency changed
    // what that crate resolves, and "checked through" has to be true.
    for (_, parent) in &through {
        run.push(parent.clone());
    }
    run.sort();
    run.dedup();
    let mut checked = 0_usize;
    let mut refused = false;
    for manifest in run {
        checked += 1;
        // `--locked`: THE LOCK IS READ, NEVER WRITTEN. Everything above keeps
        // a crate cargo would resolve afresh from reaching this line, and this
        // is the layer that holds if that reasoning is ever wrong: a lock that
        // is missing or out of step with its manifest is cargo's refusal --
        // an empty stdout, so could-not-look below -- instead of a file
        // written into the tree under scan.
        let output = Command::new("cargo")
            .args(["deny", "--locked", "--config"])
            .arg(&config)
            .arg("--manifest-path")
            .arg(&manifest)
            .args(["--all-features", "check"])
            .current_dir(root)
            .output()
            .map_err(|error| Fatal::new(format!("could not run cargo deny: {error}")))?;
        if output.status.success() {
            continue;
        }
        if output.status.code() == Some(127) || output.status.code().is_none() {
            return Ok(Section::CouldNotLook(String::from(
                "cargo deny could not run (is cargo-deny installed?)",
            )));
        }
        // EXIT 1 IS TWO DIFFERENT FACTS. cargo-deny's code is a bitmask over
        // which check refused -- 1 advisories, 2 bans, 4 licenses, 8 sources --
        // so a matched RUSTSEC advisory and a run that never started share the
        // 1. What separates them is the stream: a run that reached its checks
        // prints the per-check summary (`advisories FAILED`, `bans ok`) on
        // STDOUT whatever the verdict, and one that could not -- an
        // unparseable lock, a manifest it could not read, an advisory database
        // it could not fetch -- leaves stdout empty and puts `[ERROR]` on
        // stderr. Reading the code alone reports a database nobody could
        // download as a vulnerability in this tree.
        let said = String::from_utf8_lossy(&output.stdout);
        if said.trim().is_empty() {
            return Ok(Section::CouldNotLook(format!(
                "cargo-deny reached no check on {}, so nothing here was judged: {}",
                manifest.display(),
                first_said(&String::from_utf8_lossy(&output.stderr))
            )));
        }
        refused = true;
        // HEADLINES ONLY, and the exit code decides. Grepping for `warning[`
        // once reported cargo-deny's own informational warnings as failures,
        // and keeping every indented detail line printed four lines of ASCII
        // art per unused allow-list entry. The four classes dropped describe
        // deny.toml rather than a dependency.
        for line in String::from_utf8_lossy(&output.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&output.stderr).lines())
        {
            let headline = line.starts_with("error[") || line.starts_with("warning[");
            let config_noise = [
                "license-not-encountered",
                "unmatched-organization",
                "unmatched-source",
                "advisory-not-detected",
            ]
            .iter()
            .any(|class| line.contains(class));
            if headline && !config_noise {
                println!("   {}: {line}", manifest.display());
            }
        }
        println!("   FAILED: cargo-deny: {}", manifest.display());
    }
    // Printed after the runs, so the line is only ever shown beside a check
    // of its parent that happened: a parent cargo-deny could not read returned
    // above, and took this claim with it.
    for (manifest, parent) in &through {
        println!(
            "   {}: checked through {}",
            manifest.display(),
            parent.display()
        );
    }
    // Counted as checked: the versions that ship were judged, by the run
    // through the lock that pins them. The count still says what a sweep
    // covered, and a crate counted before this split is counted after it.
    checked += through.len();
    println!("   {checked} crate(s) checked");
    if refused {
        // The section has one verdict, and a refusal outranks could-not-look,
        // so the crates nobody looked at are named here rather than lost.
        for reason in &unpinned {
            eprintln!("   NOT CHECKED: {reason}");
        }
        return Ok(Section::Failed);
    }
    if !unpinned.is_empty() {
        return Ok(Section::CouldNotLook(unpinned.join("; ")));
    }
    if checked == 0 {
        return Ok(Section::Nothing(String::from(match scope {
            Scope::Whole => "a deny.toml and no crate to hold to it",
            Scope::Changed(..) => "no crate manifest or lock moved in this range",
        })));
    }
    Ok(Section::Clean)
}

/// What the locks here say about a crate root with no Cargo.lock beside it.
#[derive(Debug, PartialEq, Eq)]
enum Pinned {
    /// A member of a workspace whose root holds a lock. cargo resolves it
    /// through that lock and writes nothing, and it is run on its own as
    /// before: cargo-deny pointed at a workspace root that is also a package
    /// roots its graph at that package alone, so a member's own run is the
    /// only one whose graph is rooted at the member.
    Member,
    /// A path dependency, and not a member, of the crate at this manifest,
    /// whose lock pins its versions. Not run alone: the versions that ship
    /// are judged by that crate's run.
    Through(PathBuf),
    /// No lock here pins it, so there is no set of versions anybody builds to
    /// judge; the reason says why, and the crate is not checked.
    Unpinned(String),
}

/// One package a lock pins with no `source` -- a workspace member or a path
/// dependency -- as `cargo metadata` names it.
#[derive(Clone)]
struct PathPackage {
    manifest: PathBuf,
    member: bool,
}

/// What the crate at a manifest answered, or why it could not answer.
type Answer = std::result::Result<Vec<PathPackage>, String>;

/// The crates here with a lock beside them, and what each lock pins.
///
/// Both halves are lazy and asked at most once a run: a tree whose every
/// crate has its own lock never runs `cargo metadata` at all, and one with
/// many lockless members asks each parent once rather than once per member.
#[derive(Default)]
struct Parents {
    candidates: Option<Vec<PathBuf>>,
    answers: std::collections::BTreeMap<PathBuf, Answer>,
}

impl Parents {
    /// Every `Cargo.toml` beside a `Cargo.lock`, over the whole tree whatever
    /// the scope: in a range, the crate that pins a moved path dependency is
    /// the one that has to answer for it, and it need not have moved.
    fn candidates(&mut self, root: &Path) -> Result<Vec<PathBuf>> {
        if let Some(found) = &self.candidates {
            return Ok(found.clone());
        }
        let found: Vec<PathBuf> = find_named(root, "Cargo.lock")?
            .into_iter()
            .map(|lock| lock.with_file_name("Cargo.toml"))
            .filter(|manifest| manifest.is_file())
            .collect();
        self.candidates = Some(found.clone());
        Ok(found)
    }

    fn ask(&mut self, root: &Path, parent: &Path) -> Answer {
        self.answers
            .entry(parent.to_path_buf())
            .or_insert_with(|| path_packages(root, parent))
            .clone()
    }
}

/// Which lock, if any, pins the crate root at `manifest`.
///
/// `ask` is `cargo metadata` of one parent. Parents are asked nearest
/// enclosing first, because a member sits under its workspace root and a
/// vendored crate under the crate that vendors it, so the usual answer costs
/// one question; the rest are asked only while nothing has answered.
///
/// WHY `cargo metadata` AND NOT THE LOCK'S OWN TEXT. A Cargo.lock lists a path
/// package by name and version with no `source`, and so does it list every
/// workspace member: the lock alone cannot tell the vendored crate, which must
/// not be run alone, from a member, which must, and a name and version are
/// not a path, so a second crate of the same name would be answered for by
/// the first. `cargo metadata` names each package by its manifest path and
/// lists the workspace's members, which is cargo's own answer to both. It is
/// asked `--locked`, so it reads the lock it is asked about and never writes
/// one either.
///
/// A parent that could not answer is named in the reason when no other one
/// claims the crate: "nothing pins it" would otherwise be said on the
/// strength of a question that was never answered.
fn pinned_by(
    manifest: &Path,
    parents: &[PathBuf],
    ask: &mut impl FnMut(&Path) -> Answer,
) -> Pinned {
    let wanted = canonical(manifest);
    let mut order: Vec<&PathBuf> = parents
        .iter()
        .filter(|parent| parent.as_path() != manifest)
        .collect();
    order.sort_by_key(|parent| {
        let directory = parent.parent().unwrap_or(parent);
        (
            !manifest.starts_with(directory),
            std::cmp::Reverse(directory.components().count()),
            (*parent).clone(),
        )
    });
    let mut unanswered: Vec<String> = Vec::new();
    for parent in order {
        match ask(parent) {
            Ok(packages) => {
                if let Some(package) = packages.iter().find(|package| package.manifest == wanted) {
                    return if package.member {
                        Pinned::Member
                    } else {
                        Pinned::Through(parent.clone())
                    };
                }
            }
            Err(error) => unanswered.push(format!("{}: {error}", parent.display())),
        }
    }
    let reason = "no Cargo.lock: cargo-deny would resolve versions nobody builds";
    if unanswered.is_empty() {
        return Pinned::Unpinned(String::from(reason));
    }
    Pinned::Unpinned(format!(
        "{reason}, and a lock that may pin it could not be read ({})",
        unanswered.join("; ")
    ))
}

/// The packages the lock beside `parent` pins with no `source`, by manifest.
///
/// `--locked` rather than `--frozen`: offline, a cold cache -- the normal
/// state of a scheduled CI sweep -- fails on every crate not yet downloaded,
/// and the downloads are the ones cargo-deny makes next for the same graph.
/// `--all-features` because cargo-deny is run with it, and an optional path
/// dependency is pinned by the lock whether or not a default build turns it
/// on.
fn path_packages(root: &Path, parent: &Path) -> Answer {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
            "--manifest-path",
        ])
        .arg(parent)
        .current_dir(root)
        .output()
        .map_err(|error| format!("could not run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            first_said(&String::from_utf8_lossy(&output.stderr))
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata printed no metadata: {error}"))?;
    let members: BTreeSet<&str> = metadata
        .get("workspace_members")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let Some(packages) = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
    else {
        return Err(String::from("cargo metadata listed no packages"));
    };
    Ok(packages
        .iter()
        .filter(|package| package.get("source").is_none_or(serde_json::Value::is_null))
        .filter_map(|package| {
            let manifest = package.get("manifest_path")?.as_str()?;
            let id = package.get("id")?.as_str()?;
            Some(PathPackage {
                manifest: canonical(Path::new(manifest)),
                member: members.contains(id),
            })
        })
        .collect())
}

/// One spelling of a path, so a manifest the walk found and the same one
/// cargo names compare equal. A path that will not resolve is kept as given.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// cargo-vet's floor: the stdout-versus-stderr split below was measured by
/// running cargo-vet 0.10.2 against a store it could not open and a tree with
/// an unvetted dependency.
const VET_FLOOR: Floor = Floor {
    tool: "cargo-vet",
    program: "cargo",
    args: &["vet", "--version"],
    oldest: Version(0, 10, 2),
};

/// cargo-deny's floor: the exit-bitmask and empty-stdout reading in `deny` was
/// measured against cargo-deny 0.20.2, and the four config-only
/// headline classes it drops were read off that release's output.
const DENY_FLOOR: Floor = Floor {
    tool: "cargo-deny",
    program: "cargo",
    args: &["deny", "--version"],
    oldest: Version(0, 20, 2),
};

/// cargo-vet's could-not-look, which shares exit 255 with its finding.
///
/// cargo-vet answers 255 for two facts. Dependencies carrying no audit are a
/// finding, and print "Vetting Failed!" on STDOUT with stderr empty. A run
/// that could not start -- a store that does not parse, a `Cargo.lock` that
/// `--locked` refuses, a `cargo metadata` that failed -- prints its diagnostic
/// on STDERR with stdout empty. The exit code confuses them and the stream
/// does not.
///
/// THE TEST IS THE STREAM, NOT THE WORDING. Matching the sentence cargo-vet
/// prints when it fails would make this section turn a finding into could-not-
/// look the first time upstream rewords it, and a discriminator that decays
/// silently on somebody else's release is worse than the exit code it
/// replaces. Anything on stdout means the tool got far enough to report on the
/// tree, whatever it called the result; a non-zero exit that reported nothing
/// judged no dependency, and that is the third verdict.
fn vet_could_not_look(code: i32, stdout: &str, stderr: &str) -> Option<String> {
    if code == 0 || !stdout.trim().is_empty() {
        return None;
    }
    Some(format!(
        "cargo-vet exited without reporting on a single dependency, so nothing \
         here was vetted: {}",
        first_said(stderr)
    ))
}

/// The first thing a tool said, so a could-not-look names something.
///
/// "The scanner was inconclusive" with no subject is a red nobody can act on,
/// which is why every could-not-look names its subject.
fn first_said(text: &str) -> &str {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("it printed nothing at all")
}

/// osv-scanner's floor: exits 127 and 128 below were measured against
/// osv-scanner 2.5.1, the release the flags `osv` passes were run on.
const OSV_FLOOR: Floor = Floor {
    tool: "osv-scanner",
    program: "osv-scanner",
    args: &["--version"],
    oldest: Version(2, 5, 1),
};

/// osv-scanner's could-not-look, which its own exit code names.
///
/// `0` is clean and `1` is a vulnerability; every higher code is the scanner
/// declining to answer. `127` covers a path it could not resolve, a lockfile
/// it could not parse, a config it could not read and a query it could not
/// send. `128` is "no package sources found", which is NOT a clean tree: this
/// section hands osv-scanner lockfiles by name, so inputs that yielded no
/// package mean the named files were never read.
fn osv_could_not_look(code: i32, _stdout: &str, stderr: &str) -> Option<String> {
    if matches!(code, 0 | 1) {
        return None;
    }
    Some(format!(
        "osv-scanner exited {code} without a verdict, so no lockfile here was \
         checked: {}",
        first_said(stderr)
    ))
}

/// zizmor's floor: the `failed to parse input:` line and the 11-14 severity
/// codes below were measured against zizmor 1.30.0.
const ZIZMOR_FLOOR: Floor = Floor {
    tool: "zizmor",
    program: "zizmor",
    args: &["--version"],
    oldest: Version(1, 30, 0),
};

/// zizmor's could-not-look, which hides in two places and one of them is zero.
///
/// The verdict codes are `11` through `14`, one per severity present, so any
/// other non-zero code is a run that audited nothing.
///
/// THE ZERO IS THE DANGEROUS ONE. Handed a workflow it cannot parse ALONGSIDE
/// workflows it can, zizmor skips the bad one, audits the rest, and exits 0
/// with "No findings to report. Good job!" on stdout. The only witness is a
/// `failed to parse input:` line on stderr. Its SARIF reports
/// `executionSuccessful: true` in exactly that case, so the structured output
/// is worse than useless here. This section hands zizmor a LIST of workflow
/// files, which is precisely the shape that triggers it.
fn zizmor_could_not_look(code: i32, _stdout: &str, stderr: &str) -> Option<String> {
    const SKIPPED: &str = "failed to parse input:";
    let skipped = stderr.matches(SKIPPED).count();
    if skipped > 0 {
        return Some(format!(
            "zizmor could not parse {skipped} of the workflow(s) it was handed \
             and audited the rest, so those were never read"
        ));
    }
    if matches!(code, 0 | 11..=14) {
        return None;
    }
    Some(format!(
        "zizmor exited {code} without auditing anything: {}",
        first_said(stderr)
    ))
}

fn vet(root: &Path, scope: &Scope) -> Result<Section> {
    // Conditional on the store existing: a vet store carries an exemption for
    // every dependency present the day it was created, and creating one
    // automatically in every member would produce stores nobody owns.
    // `cargo vet init` is how a crate opts in.
    if !root.join("supply-chain").is_dir() {
        return Ok(Section::Nothing(String::from(
            "no supply-chain/ store here (cargo vet init to opt in)",
        )));
    }
    // The store answers one question -- has anyone looked at these dependencies
    // -- and the answer can only change when the resolved set does. That is a
    // `Cargo.lock` moving; a manifest edit that did not relock changed nothing
    // vet reads.
    if let Scope::Changed(paths, _) = scope
        && selected(root, paths, &["Cargo.lock"]).is_empty()
    {
        return Ok(Section::Nothing(String::from(
            "no Cargo.lock moved in this range",
        )));
    }
    if let Some(reason) = ready(&VET_FLOOR) {
        return Ok(Section::CouldNotLook(reason));
    }
    tool_read(root, "cargo", &["vet", "--locked"], vet_could_not_look)
}

/// Who is first party here, as the policy declares it.
fn first_party_of<'a>(policy: &'a Policy, root: &Path) -> references::FirstParty<'a> {
    references::FirstParty {
        owner: policy
            .declared_owner(root)
            .map_err(|error| error.to_string()),
        host: policy
            .supply_chain
            .forge_host
            .as_deref()
            .unwrap_or(references::DEFAULT_FORGE_HOST),
    }
}

/// The npm locks that may say what a manifest in `directory` resolved, nearest
/// first: its own, then each directory up to `root`, where a workspace keeps
/// the one lock for every member.
fn npm_locks(directory: &Path, root: &Path) -> Vec<String> {
    directory
        .ancestors()
        .take_while(|ancestor| ancestor.starts_with(root))
        .flat_map(|ancestor| ["bun.lock", "package-lock.json"].map(|name| ancestor.join(name)))
        .filter_map(|lock| std::fs::read_to_string(lock).ok())
        .collect()
}

/// The first-party git pins section: every git source a Python lock or an npm
/// manifest names, checked against its own remote.
///
/// Registries cannot vouch for a git source, and no scanner here reads one, so
/// this section does. A source under the owner the policy declares is asked of
/// its remote (`git ls-remote`): the locked commit must be what some ref there
/// points at, and a tag the lock names must point at that commit. Everything
/// else that no index holds -- a git source under anybody else, a direct URL, a
/// path outside the tree -- is refused by name, because skipping it would be a
/// pass nobody earned.
fn git_pins(root: &Path, scope: &Scope, policy: &Policy) -> Result<Section> {
    let (python, npm) = match scope {
        Scope::Whole => (
            find_named(root, "uv.lock")?,
            find_named(root, "package.json")?,
        ),
        // A directory, not a file: `uv export` is run with the working
        // directory set to the manifest's own, and `pyproject.toml` moving is a
        // dependency change whether or not the lock moved with it.
        //
        // A directory with no `uv.lock` is left out, as the whole-tree walk
        // leaves it out by finding no lock there: `uv export` in it would
        // resolve and write one, which is a file in the tree under scan and a
        // set of versions nobody pinned. Said, so a moved `pyproject.toml`
        // is not silently unread.
        Scope::Changed(paths, _) => (
            directories_of(&selected(root, paths, &["uv.lock", "pyproject.toml"]))
                .into_iter()
                .map(|directory| directory.join("uv.lock"))
                .filter(|lock| {
                    let locked = lock.is_file();
                    if !locked {
                        println!(
                            "   {}: no uv.lock beside it, so there is no pinned set to read",
                            lock.with_file_name("pyproject.toml").display()
                        );
                    }
                    locked
                })
                .collect(),
            selected(root, paths, &["package.json"]),
        ),
    };
    if python.is_empty() && npm.is_empty() {
        return Ok(Section::Nothing(String::from(match scope {
            Scope::Whole => "no Python or npm manifests here",
            Scope::Changed(..) => "no Python or npm manifest moved in this range",
        })));
    }
    let mut refused = false;
    let mut unrun: Option<String> = None;
    let mut checked = 0_usize;
    // Asked only where a git source needs it: `owner_from` is a command, and a
    // repository with no git dependency has no reason to run it.
    let mut first_party: Option<references::FirstParty<'_>> = None;
    let mut remotes = std::collections::BTreeMap::new();
    for lock in python {
        let directory = lock.parent().unwrap_or(root);
        checked += 1;
        if let Some(reason) = on_path("uv") {
            return Ok(Section::CouldNotLook(format!(
                "{reason}, so the Python manifests were not exported"
            )));
        }
        // `--frozen`: the pinned set is read as it is and nothing is written.
        // Without it `uv export` relocks a `uv.lock` that is out of step with
        // its `pyproject.toml` and rewrites the file in the tree under scan.
        // Whether a lock is in step with its manifest is uv's question
        // (`uv lock --check`), not the scan's.
        let exported = Command::new("uv")
            .args([
                "export",
                "--frozen",
                "--no-hashes",
                "--no-dev",
                "--format",
                "requirements-txt",
            ])
            .current_dir(directory)
            .output()
            .map_err(|error| Fatal::new(format!("could not run uv export: {error}")))?;
        if !exported.status.success() {
            println!(
                "   FAILED: git pins: uv export failed in {}",
                directory.display()
            );
            println!(
                "   {}",
                first_said(&String::from_utf8_lossy(&exported.stderr))
            );
            refused = true;
            continue;
        }
        let at = directory.display().to_string();
        let sorted = references::sort(
            &String::from_utf8_lossy(&exported.stdout),
            directory,
            root,
            std::fs::read_to_string(&lock).ok().as_deref(),
        );
        for said in &sorted.refused {
            println!("   FAILED: git pins (pypi): {at}: {said}");
            refused = true;
        }
        for pin in &sorted.git {
            let deciding = first_party.get_or_insert_with(|| first_party_of(policy, root));
            match references::check(pin, deciding, directory, &mut remotes) {
                references::Checked::Holds(said) => println!("   first party: {said}"),
                references::Checked::Refused(said) => {
                    println!("   FAILED: git pins (pypi): {at}: {said}");
                    refused = true;
                }
                references::Checked::Unread(said) => unrun = unrun.or(Some(said)),
            }
        }
    }
    for manifest in npm {
        let directory = manifest.parent().unwrap_or(root);
        checked += 1;
        let at = directory.display().to_string();
        let sorted = std::fs::read_to_string(&manifest)
            .map(|text| references::sort_npm(&text, &npm_locks(directory, root)))
            .unwrap_or_default();
        for said in &sorted.refused {
            println!("   FAILED: git pins (npm): {at}: {said}");
            refused = true;
        }
        for pin in &sorted.git {
            let deciding = first_party.get_or_insert_with(|| first_party_of(policy, root));
            match references::check(pin, deciding, directory, &mut remotes) {
                references::Checked::Holds(said) => println!("   first party: {said}"),
                references::Checked::Refused(said) => {
                    println!("   FAILED: git pins (npm): {at}: {said}");
                    refused = true;
                }
                references::Checked::Unread(said) => unrun = unrun.or(Some(said)),
            }
        }
    }
    println!("   {checked} Python/npm manifest(s) checked");
    // A finding outranks an unrun check, which is this crate's own ranking: a
    // refusal is something somebody looked at and objected to. The unrun check
    // is printed either way, so the red that does appear says what was still
    // not asked.
    if let Some(ref reason) = unrun {
        println!("   {reason}");
    }
    if refused {
        return Ok(Section::Failed);
    }
    if let Some(reason) = unrun {
        return Ok(Section::CouldNotLook(reason));
    }
    Ok(Section::Clean)
}

/// The gitleaks release this binary is tested against.
///
/// Pinned here, unlike the other scanners, because gitleaks' verdict is
/// the rule list compiled into it: two machines on two versions are two gates
/// over the same commit. The others answer from databases that move under
/// any version, so a pin would buy them nothing. The README's install line
/// and docs/REFERENCE.md name this version too, and a unit test below holds
/// the three together.
const GITLEAKS_VERSION: &str = "8.30.1";

/// The gitleaks configuration run where the repository has none of its own.
const GITLEAKS_DEFAULT: &str = include_str!("../policy/gitleaks.default.toml");

/// The exit code gitleaks is told to answer when it found something.
///
/// gitleaks answers `1` for "leaks found" and also for a partial scan whose
/// git subprocess failed half way, so its default leaves a refusal and a scan
/// that did not finish spelled alike. `--exit-code` moves the finding to a
/// code of its own; `2` is a Go runtime panic and `126` an unknown flag, so
/// neither is used.
const GITLEAKS_FOUND: i32 = 3;

/// Stands in for the gitleaks section in a policy that does not inherit
/// [`SECRETS_SET`]. Said out loud, for the reason every section says why it
/// read nothing.
fn gitleaks_not_asked(_root: &Path, _scope: &Scope) -> Result<Section> {
    Ok(Section::Nothing(format!(
        "the policy does not inherit the `{SECRETS_SET}` set, which is what asks for this"
    )))
}

/// gitleaks over the commits in scope: each pushed range, or every commit
/// under `--all` and for a branch the remote does not have. Every commit is
/// git's `--all` with [`NOTES`] excluded, as gitleaks' own default would read
/// them otherwise; `--full-history` is the half of that default kept.
///
/// Commits and not the working tree, because the working tree holds ignored
/// files -- a populated `.env` among them -- that no commit carries, and a
/// push refused for a file that never leaves the machine is the false positive
/// this scanner was adopted to stop producing.
fn gitleaks(root: &Path, scope: &Scope) -> Result<Section> {
    if let Some(reason) = on_path("gitleaks") {
        return Ok(Section::CouldNotLook(reason));
    }
    if let Some(reason) = gitleaks_version_mismatch() {
        return Ok(Section::CouldNotLook(reason));
    }
    let passes: Vec<(String, Option<String>)> = match scope {
        Scope::Whole => vec![(
            String::from("every commit"),
            Some(format!(
                "--log-opts=--full-history --exclude={NOTES}* --all"
            )),
        )],
        Scope::Changed(_, ranges) => ranges
            .iter()
            .map(|(from, to)| {
                let opts = format!("{from}..{to}");
                (opts.clone(), Some(format!("--log-opts={opts}")))
            })
            .collect(),
    };
    if passes.is_empty() {
        return Ok(Section::Nothing(String::from(
            "no commit arrives in this range",
        )));
    }
    gitleaks_passes(root, passes)
}

/// `gitleaks git` once per pass, each pass being what to print for it and the
/// one argument that says what it reads: `--log-opts`, a range or every commit,
/// or `--staged`. The caller has already checked the version.
fn gitleaks_passes(root: &Path, passes: Vec<(String, Option<String>)>) -> Result<Section> {
    // `--config` named explicitly, as zizmor's is: it outranks the
    // GITLEAKS_CONFIG variables gitleaks otherwise reads, so a variable left
    // in one shell cannot make that machine's gate differ from every other.
    let own = root.join(".gitleaks.toml");
    let (config, _kept): (PathBuf, Option<tempfile_guard::TempFile>) = if own.is_file() {
        (own, None)
    } else {
        let written = tempfile_guard::TempFile::containing(GITLEAKS_DEFAULT)?;
        (written.path.clone(), Some(written))
    };
    let mut worst = Section::Clean;
    for (label, selector) in passes {
        let mut args: Vec<String> = vec![
            String::from("git"),
            String::from("--no-banner"),
            String::from("--no-color"),
            String::from("--redact"),
            String::from("--verbose"),
            format!("--exit-code={GITLEAKS_FOUND}"),
            String::from("--config"),
            config.display().to_string(),
        ];
        println!("   {label}");
        args.extend(selector);
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        let answer = tool_read(root, "gitleaks", &borrowed, gitleaks_could_not_look)?;
        if matches!(answer, Section::Failed) {
            println!(
                "   remove the secret from the commit, or put an accepted finding's \
                 fingerprint in .gitleaksignore"
            );
        }
        // The same ranking `verdict` applies across sections: a finding is
        // what the reader acts on first, and every answer was printed.
        worst = match (worst, answer) {
            (Section::Failed, _) | (_, Section::Failed) => Section::Failed,
            (reason @ Section::CouldNotLook(_), _) | (_, reason @ Section::CouldNotLook(_)) => {
                reason
            }
            _ => Section::Clean,
        };
    }
    Ok(worst)
}

/// Why the gitleaks on PATH is not the pinned one, or `None` when it is.
fn gitleaks_version_mismatch() -> Option<String> {
    let install = format!(
        "install {GITLEAKS_VERSION} (mise: \"aqua:gitleaks/gitleaks\" = \"{GITLEAKS_VERSION}\")"
    );
    let output = match Command::new("gitleaks").arg("version").output() {
        Ok(output) => output,
        Err(error) => return Some(format!("could not run gitleaks version: {error}")),
    };
    let said = String::from_utf8_lossy(&output.stdout);
    let said = said.trim();
    if !output.status.success() {
        return Some(format!(
            "`gitleaks version` did not answer, so which rule list would run is unknown; \
             {install}"
        ));
    }
    if said.strip_prefix('v').unwrap_or(said) == GITLEAKS_VERSION {
        return None;
    }
    Some(format!(
        "gitleaks on PATH says {said:?} and this uphold is pinned to {GITLEAKS_VERSION}; \
         another version is another rule list, so this was not checked. {install}"
    ))
}

/// gitleaks' could-not-look, which its own exit code names once the finding
/// has been moved off `1`: anything but `0` and [`GITLEAKS_FOUND`] is a scan
/// that did not finish, the partial scan included.
///
/// And a `0` that logged an error. gitleaks 8.30.1 treats any line git writes
/// to stderr as a failed diff, logs `ERR error="stderr is not empty"`, scans
/// nothing, says `no leaks found` and exits 0 -- so a warning from whatever
/// `git` is on PATH turned the staged scan into a pass over a diff nobody read.
fn gitleaks_could_not_look(code: i32, _stdout: &str, stderr: &str) -> Option<String> {
    if code == 0 {
        return gitleaks_logged_an_error(stderr).map(|line| {
            format!("gitleaks exited 0 but logged an error, so what it read is unknown: {line}")
        });
    }
    if code == GITLEAKS_FOUND {
        return None;
    }
    Some(format!(
        "gitleaks exited {code} without a verdict, so the range was not fully read: {}",
        first_said(stderr)
    ))
}

/// The first line gitleaks logged at `ERR`, which under `--no-color` is the
/// second word of its line: `9:52PM ERR [git] ...`.
fn gitleaks_logged_an_error(stderr: &str) -> Option<&str> {
    stderr
        .lines()
        .map(str::trim)
        .find(|line| line.split_whitespace().nth(1) == Some("ERR"))
}

/// A file that exists for one child process and is removed on the way out.
///
/// Hand-rolled rather than a crate, because this is the only place the binary
/// needs one and the contract is short: named, filled, handed to one command,
/// gone. The part of it a crate would have done unasked is that the name lives
/// in a temporary directory everyone on the machine can write to, so that part
/// is spelled out in `TempFile::containing`.
mod tempfile_guard {
    use std::io::{ErrorKind, Write as _};
    use std::path::{Path, PathBuf};

    use crate::error::{Fatal, Result};

    /// How many names are drawn before a taken one stops reading as bad luck
    /// and starts reading as somebody else writing into the directory.
    const ATTEMPTS: usize = 16;

    pub(super) struct TempFile {
        pub path: PathBuf,
    }

    impl TempFile {
        /// A new file in the temporary directory holding `text`.
        ///
        /// The name was the process id and a counter, which anyone on the
        /// machine can work out, and the file was filled with `fs::write`,
        /// which opens whatever already sits at the path: a link planted there
        /// first was followed, and its target truncated and overwritten with a
        /// scanner's configuration, at whatever mode the umask left -- usually
        /// world-readable. Now the file is created with `create_new`, which
        /// refuses any path that exists, a dangling link included, and on unix
        /// it is created readable by its owner alone. That refusal is what
        /// keeps a planted file from being adopted; the clock in the name only
        /// makes a planted one rarer, and a name that is taken is a reason to
        /// draw another, a bounded number of times, and never to open it.
        pub(super) fn containing(text: &str) -> Result<Self> {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let directory = std::env::temp_dir();
            let names = std::iter::repeat_with(|| {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_nanos());
                directory.join(format!(
                    "uphold-supply-{}-{stamp}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ))
            });
            Self::first_free(&directory, names, text)
        }

        /// The first of `names` that did not exist, created and filled.
        ///
        /// Apart from `containing` so a test can choose the names, and so
        /// plant something on them first.
        pub(super) fn first_free(
            directory: &Path,
            names: impl IntoIterator<Item = PathBuf>,
            text: &str,
        ) -> Result<Self> {
            for path in names.into_iter().take(ATTEMPTS) {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                match options.open(&path) {
                    Ok(mut file) => {
                        // Owned before it is filled, so a write that fails
                        // still removes the file on the way out.
                        let made = Self { path };
                        file.write_all(text.as_bytes())
                            .map_err(|error| Fatal::at(&made.path, error))?;
                        return Ok(made);
                    }
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(Fatal::at(&path, error)),
                }
            }
            Err(Fatal::at(
                directory,
                format!(
                    "{ATTEMPTS} temporary file names in a row were already taken, so something \
                     else is writing here and none of them was opened. Point TMPDIR at a \
                     directory only you can write to"
                ),
            ))
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DENY_FLOOR, Floor, GITLEAKS_DEFAULT, GITLEAKS_FOUND, GITLEAKS_VERSION, OSV_FLOOR, PRUNE,
        Scope, VET_FLOOR, Version, ZIZMOR_FLOOR, against_floor, deny_roots, find_named,
        find_workflow_dirs, gitleaks_could_not_look, interesting, parse_version, unscanned_ci,
    };

    /// Every floor, for the tests that hold them all to one rule.
    const FLOORS: [&Floor; 4] = [&OSV_FLOOR, &ZIZMOR_FLOOR, &DENY_FLOOR, &VET_FLOOR];

    /// What each scanner printed for its version command on the host the
    /// readers were measured on, byte for byte, paired with the floor it
    /// answers. osv-scanner's is the multi-line one: its own version first,
    /// then the osv-scalibr library's, which is not the tool's.
    const REAL_ANSWERS: [(&Floor, &str, Version); 4] = [
        (
            &OSV_FLOOR,
            "osv-scanner version: 2.5.1\nosv-scalibr version: 0.5.2\ncommit: n/a\nbuilt at: n/a\n",
            Version(2, 5, 1),
        ),
        (&ZIZMOR_FLOOR, "zizmor 1.30.0\n", Version(1, 30, 0)),
        (&DENY_FLOOR, "cargo-deny 0.20.2\n", Version(0, 20, 2)),
        (&VET_FLOOR, "cargo-vet 0.10.2\n", Version(0, 10, 2)),
    ];

    #[test]
    fn each_scanners_real_version_answer_parses_to_its_own_release() {
        for (floor, said, want) in REAL_ANSWERS {
            assert_eq!(parse_version(said), Some(want), "{}: {said:?}", floor.tool);
            // And the release the readers were measured on is not refused.
            assert_eq!(against_floor(floor, said), None, "{}", floor.tool);
        }
    }

    /// The floors ARE the versions in the fixtures above: a floor raised
    /// without re-measuring the reader, or a reader re-measured without
    /// raising its floor, fails here rather than on somebody's push.
    #[test]
    fn each_floor_is_the_release_its_reader_was_measured_against() {
        for (floor, _, measured) in REAL_ANSWERS {
            assert_eq!(floor.oldest, measured, "{}", floor.tool);
        }
    }

    #[test]
    fn versions_compare_as_numbers_not_as_text() {
        assert!(parse_version("zizmor 1.100.0") > parse_version("zizmor 1.30.0"));
        assert_eq!(parse_version("v2.5.1"), Some(Version(2, 5, 1)));
        assert_eq!(parse_version("zizmor 1.30.0-rc1"), Some(Version(1, 30, 0)));
        assert_eq!(
            parse_version("zizmor 1.30.0+local"),
            Some(Version(1, 30, 0))
        );
        // Newer on every axis passes.
        for said in ["zizmor 1.30.1", "zizmor 1.31.0", "zizmor 2.0.0"] {
            assert_eq!(against_floor(&ZIZMOR_FLOOR, said), None, "{said}");
        }
    }

    /// Older than the floor is could-not-look, and the reason names the tool,
    /// the version found and the floor -- the three facts a reader needs to
    /// know what to install.
    #[test]
    fn a_release_below_the_floor_is_refused_naming_the_tool_what_was_found_and_the_floor() {
        for (floor, said) in [
            (&ZIZMOR_FLOOR, "zizmor 1.29.9"),
            (
                &OSV_FLOOR,
                "osv-scanner version: 1.9.2\nosv-scalibr version: 9.9.9",
            ),
            (&DENY_FLOOR, "cargo-deny 0.19.0"),
            (&VET_FLOOR, "cargo-vet 0.10.1"),
        ] {
            let reason = against_floor(floor, said).unwrap_or_default();
            let found = parse_version(said).unwrap().to_string();
            assert!(reason.contains(floor.tool), "{reason}");
            assert!(reason.contains(&found), "{reason}");
            assert!(reason.contains(&floor.oldest.to_string()), "{reason}");
            assert!(reason.contains("was not checked"), "{reason}");
        }
    }

    /// A version nobody can read is not a pass: the reader downstream would be
    /// matching text of a shape nobody knows.
    #[test]
    fn a_version_answer_this_cannot_read_is_refused_rather_than_trusted() {
        for said in [
            "",
            "zizmor",
            "3.2",
            "zizmor 1.x.0",
            "zizmor 1.30.0.1",
            "cargo-deny dev",
        ] {
            for floor in FLOORS {
                let reason = against_floor(floor, said).unwrap_or_default();
                assert!(reason.contains("printed no version"), "{said:?}: {reason}");
                assert!(reason.contains(&floor.oldest.to_string()), "{reason}");
            }
        }
    }

    #[test]
    fn the_documentation_names_every_scanner_floor() {
        for floor in FLOORS {
            let row = format!("| {} | `{}` |", floor.tool, floor.oldest);
            assert!(
                include_str!("../docs/REFERENCE.md").contains(&row),
                "docs/REFERENCE.md does not carry `{row}`, so a consumer reading it installs \
                 a {} this binary may refuse",
                floor.tool
            );
        }
    }

    /// The CI recipe installs every scanner a section reads, and the gitleaks
    /// this binary is pinned to: a recipe missing one is a scheduled job that
    /// exits 2 every week.
    #[test]
    fn the_ci_recipe_installs_every_scanner() {
        let reference = include_str!("../docs/REFERENCE.md");
        let start = reference.find("### A scheduled sweep in CI").unwrap_or(0);
        let recipe = reference
            .get(start..)
            .and_then(|rest| rest.split("```yaml").next())
            .unwrap_or_default();
        for floor in FLOORS {
            assert!(
                recipe.contains(&format!("{}\" = ", floor.tool)),
                "the CI recipe in docs/REFERENCE.md installs no {}",
                floor.tool
            );
        }
        let gitleaks = format!("\"aqua:gitleaks/gitleaks\" = \"{GITLEAKS_VERSION}\"");
        assert!(recipe.contains(&gitleaks), "{recipe}");
    }

    #[test]
    fn the_documentation_names_the_pinned_gitleaks() {
        let line = format!("\"aqua:gitleaks/gitleaks\" = \"{GITLEAKS_VERSION}\"");
        assert!(
            include_str!("../README.md").contains(&line),
            "README.md does not carry `{line}`, so a consumer following it installs a \
             gitleaks this binary refuses"
        );
        let named = format!("`{GITLEAKS_VERSION}`");
        assert!(
            include_str!("../docs/REFERENCE.md").contains(&named),
            "docs/REFERENCE.md does not name {named} as the pinned gitleaks"
        );
    }

    #[test]
    fn the_default_gitleaks_config_extends_upstream_and_declares_no_rule() {
        assert!(GITLEAKS_DEFAULT.contains("useDefault = true"));
        assert!(!GITLEAKS_DEFAULT.contains("[[rules]]"));
    }

    #[test]
    fn gitleaks_exit_1_is_a_scan_that_did_not_finish() {
        assert!(gitleaks_could_not_look(0, "", "").is_none());
        assert!(gitleaks_could_not_look(GITLEAKS_FOUND, "", "").is_none());
        assert!(gitleaks_could_not_look(1, "", "partial scan completed").is_some());
        assert!(gitleaks_could_not_look(126, "", "unknown flag").is_some());
    }

    #[test]
    fn gitleaks_exit_0_that_logged_an_error_is_not_a_pass() {
        // What gitleaks 8.30.1 printed, `--no-color`, for `git --staged` when
        // the git on PATH wrote one line to stderr: it exited 0.
        let stderr = "9:52PM ERR [git] noise on stderr\n\
                      9:52PM ERR error=\"stderr is not empty\"\n\
                      9:52PM INF 0 commits scanned.\n\
                      9:52PM INF no leaks found\n";
        let reason = gitleaks_could_not_look(0, "", stderr).unwrap();
        assert!(reason.contains("[git] noise on stderr"), "{reason}");
        assert!(gitleaks_could_not_look(0, "", "9:52PM INF no leaks found\n").is_none());
        // `ERR` inside a message is not the level.
        assert!(gitleaks_could_not_look(0, "", "9:52PM INF path ERR.txt\n").is_none());
    }

    /// Paths under the fixture, as strings, so a failure names what was found.
    fn relative(root: &std::path::Path, found: &[std::path::PathBuf]) -> Vec<String> {
        found
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .unwrap_or(path)
                    .display()
                    .to_string()
            })
            .collect()
    }

    /// The prune list decides what the run reports on, not how fast it is.
    ///
    /// A `Cargo.toml` under `vendor/` or `upstream/` is somebody else's
    /// manifest, and scanning it makes every run report a backlog nobody in
    /// this tree can act on. The same five names were carried by all seven
    /// copies of the shell task this replaces. `deep/vendor` is here because
    /// the name is matched at every level: the equivalent osv-scanner argument
    /// had to be spelled as a glob for exactly that reason, and a filter that
    /// only pruned at the root would leave this test the one thing that noticed.
    #[test]
    fn the_prune_list_keeps_vendored_and_generated_trees_out_of_the_enumeration() {
        let root = crate::fixture::scratch("supply-prune");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\n").unwrap();
        for directory in ["member", "deep/vendor"].iter().chain(PRUNE.iter()) {
            std::fs::create_dir_all(root.join(directory)).unwrap();
            std::fs::write(root.join(directory).join("Cargo.toml"), "[package]\n").unwrap();
        }

        assert_eq!(
            relative(&root, &find_named(&root, "Cargo.toml").unwrap()),
            ["Cargo.toml", "member/Cargo.toml"]
        );
    }

    /// A workflow directory is found wherever it sits, and never inside a
    /// pruned tree.
    ///
    /// zizmor is handed every directory at once, so one missed submodule is a
    /// workflow nobody ever scanned -- and one vendored copy is a finding
    /// nobody can fix. Both halves are the same enumeration.
    #[test]
    fn workflow_directories_are_found_at_any_depth_and_not_inside_a_pruned_tree() {
        let root = crate::fixture::scratch("supply-workflows");
        for directory in [".github/workflows", "sub/.github/workflows"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::create_dir_all(root.join("vendor/.github/workflows")).unwrap();

        assert_eq!(
            relative(&root, &find_workflow_dirs(&root).unwrap()),
            [".github/workflows", "sub/.github/workflows"]
        );
    }

    /// CI configuration nothing scans is in scope, BECAUSE nothing scans it.
    ///
    /// Read as a list of what the five tools open, a pipeline definition
    /// belongs out of it. It is in for what the run prints when the range is
    /// empty: "nothing in this range that a scanner reads" is true of that
    /// file in a way the sentence does not mean and the reader would not hear.
    #[test]
    fn ci_configuration_no_scanner_reads_is_in_scope_so_the_run_can_say_so() {
        use std::path::Path;

        for path in [
            ".circleci/config.yml",
            ".circleci/scripts/deploy.sh",
            "sub/.circleci/config.yml",
            ".gitlab-ci.yml",
            "Jenkinsfile",
        ] {
            assert!(interesting(Path::new(path)), "{path}");
        }
        // A config file at a root is a config file for anything. Calling every
        // one of them unscanned CI would put the declaration on files no CI
        // runner ever reads, and a declaration nobody believes is noise.
        for path in ["deny.toml", "config.yml", "docs/config.yml", ".circleci"] {
            assert!(!interesting(Path::new(path)), "{path}");
        }
    }

    /// The declaration names every unscanned file, at any depth, and no
    /// vendored one.
    ///
    /// A missed submodule is a pipeline the run said nothing about, which is
    /// the silence the declaration exists to break; a vendored copy is a file
    /// nobody in this tree could scan even if a scanner existed.
    #[test]
    fn unscanned_ci_configuration_is_found_at_any_depth_and_not_inside_a_pruned_tree() {
        let root = crate::fixture::scratch("supply-unscanned-ci");
        for directory in [".circleci", "sub/.circleci", "vendor/.circleci"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
            std::fs::write(root.join(directory).join("config.yml"), "jobs:\n").unwrap();
        }
        std::fs::write(root.join(".gitlab-ci.yml"), "stages:\n").unwrap();
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::write(root.join(".github/workflows/ci.yml"), "on: push\n").unwrap();

        let found = unscanned_ci(&root, &Scope::Whole).unwrap();
        assert_eq!(
            found
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<String>>(),
            [
                ".circleci/config.yml",
                ".gitlab-ci.yml",
                "sub/.circleci/config.yml"
            ]
        );
    }

    /// A directory that cannot be read poisons the enumeration.
    ///
    /// The failure this refuses is the one the whole crate exists to refuse: an
    /// unreadable directory that merely SHRINKS the result gives a scan that
    /// looked at part of the tree and reported on all of it -- a clean run over
    /// manifests nobody read. It has to be an error, so the section is COULD
    /// NOT LOOK and the run exits 2. The unscanned-CI walk is held to the same
    /// rule: a declaration that missed a file understates the gap.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_fails_the_enumeration_rather_than_shrinking_it() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = crate::fixture::scratch("supply-unreadable");
        std::fs::create_dir_all(root.join("open")).unwrap();
        std::fs::write(root.join("open/Cargo.toml"), "[package]\n").unwrap();
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root reads everything, so on a machine where the fixture is readable
        // there is nothing here to prove; say so rather than assert a false
        // negative.
        let unreadable = std::fs::read_dir(&locked).is_err();
        let named = find_named(&root, "Cargo.toml");
        let workflows = find_workflow_dirs(&root);
        let ci = unscanned_ci(&root, &Scope::Whole);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        if !unreadable {
            return;
        }
        let named = named.unwrap_err().to_string();
        assert!(
            named.contains("could not enumerate the tree looking for Cargo.toml"),
            "{named}"
        );
        assert!(named.contains("must not report on all of it"), "{named}");
        let workflows = workflows.unwrap_err().to_string();
        assert!(
            workflows.contains("could not enumerate workflow directories"),
            "{workflows}"
        );
        let ci = ci.unwrap_err().to_string();
        assert!(
            ci.contains("could not enumerate the tree looking for CI configuration"),
            "{ci}"
        );
        assert!(ci.contains("must not miss one"), "{ci}");
    }

    /// A manifest cargo reads as a crate but a line match does not: a trailing
    /// comment, trailing spaces, a spaced header, dotted keys, and the
    /// workspace spelled the same ways. The old filter dropped each, so
    /// cargo-deny silently never ran on them.
    #[test]
    fn a_crate_manifest_is_kept_however_valid_toml_spells_its_table() {
        let root = crate::fixture::scratch("supply-deny-roots");
        std::fs::create_dir_all(&root).unwrap();
        let spellings = [
            "[package] # note\nname = \"x\"\n",
            "[package]   \nname = \"x\"\n",
            "[ package ]\nname = \"x\"\n",
            "package.name = \"x\"\n",
            "[workspace] # note\nmembers = []\n",
            "workspace.members = []\n",
            "[package]\nname = \"x\"\n",
        ];
        let manifests: Vec<_> = spellings
            .iter()
            .enumerate()
            .map(|(index, text)| {
                let path = root.join(format!("{index}.toml"));
                std::fs::write(&path, text).unwrap();
                path
            })
            .collect();
        let (kept, unreadable) = deny_roots(manifests.clone());
        assert_eq!(kept, manifests);
        assert!(unreadable.is_empty(), "{unreadable:?}");
    }

    /// A fragment declaring neither table stays out, quietly: it is not a
    /// mistake, it is not a crate.
    #[test]
    fn a_manifest_with_neither_table_is_not_a_crate_root() {
        let root = crate::fixture::scratch("supply-deny-fragment");
        std::fs::create_dir_all(&root).unwrap();
        let fragment = root.join("fragment.toml");
        std::fs::write(&fragment, "[dependencies]\nserde = \"1\"\n").unwrap();
        let (kept, unreadable) = deny_roots(vec![fragment]);
        assert_eq!(kept, Vec::<std::path::PathBuf>::new());
        assert!(unreadable.is_empty(), "{unreadable:?}");
    }

    /// A manifest that is not TOML is named, not dropped: dropping it left the
    /// crate unjudged under a clean count.
    #[test]
    fn an_unparseable_manifest_is_reported_not_skipped() {
        let root = crate::fixture::scratch("supply-deny-broken");
        std::fs::create_dir_all(&root).unwrap();
        let broken = root.join("broken.toml");
        std::fs::write(&broken, "[package\nname = \"x\"\n").unwrap();
        let (kept, unreadable) = deny_roots(vec![broken.clone()]);
        assert_eq!(kept, Vec::<std::path::PathBuf>::new());
        assert_eq!(unreadable.len(), 1);
        assert!(
            unreadable[0].contains(&broken.display().to_string()),
            "{unreadable:?}"
        );
    }

    /// What `fs::write` did to a path somebody reached first: followed the
    /// link and overwrote its target, or truncated the file sitting there. A
    /// taken name is now passed over and the next one is used.
    #[cfg(unix)]
    #[test]
    fn a_temporary_file_never_opens_a_path_somebody_reached_first() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = crate::fixture::scratch("supply-tempfile");
        std::fs::create_dir_all(&root).unwrap();
        let planted = root.join("planted");
        std::fs::write(&planted, "planted\n").unwrap();
        let victim = root.join("victim");
        std::fs::write(&victim, "victim\n").unwrap();
        let linked = root.join("linked");
        std::os::unix::fs::symlink(&victim, &linked).unwrap();
        // A link to nothing is a path that exists as far as `create_new` is
        // concerned, and following it would create the file it points at.
        let dangling = root.join("dangling");
        let nowhere = root.join("nowhere");
        std::os::unix::fs::symlink(&nowhere, &dangling).unwrap();
        let free = root.join("free");

        let made = super::tempfile_guard::TempFile::first_free(
            &root,
            [planted.clone(), linked, dangling, free.clone()],
            "scanner configuration\n",
        )
        .unwrap();
        assert_eq!(made.path, free);
        assert_eq!(std::fs::read_to_string(&planted).unwrap(), "planted\n");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        assert!(!nowhere.exists(), "a dangling link was followed");
        assert_eq!(
            std::fs::read_to_string(&free).unwrap(),
            "scanner configuration\n"
        );
        let bits = std::fs::metadata(&free).unwrap().permissions().mode();
        assert_eq!(bits & 0o777, 0o600, "mode {bits:o}");
        drop(made);
        assert!(!free.exists(), "the file outlived the guard");
    }

    /// Every name taken is somebody writing into the directory, and is said
    /// so rather than drawn from forever or settled by opening one of them.
    #[test]
    fn a_temporary_directory_with_every_name_taken_is_refused() {
        let root = crate::fixture::scratch("supply-tempfile-taken");
        std::fs::create_dir_all(&root).unwrap();
        let taken = root.join("taken");
        std::fs::write(&taken, "taken\n").unwrap();
        let error = super::tempfile_guard::TempFile::first_free(
            &root,
            std::iter::repeat(taken.clone()),
            "scanner configuration\n",
        )
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("already taken"), "{error}");
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "taken\n");
    }

    /// The path the scanners are actually handed, made the way they get it.
    #[test]
    fn a_temporary_file_holds_what_it_was_given_and_goes_with_its_guard() {
        let made = super::tempfile_guard::TempFile::containing("a config\n").unwrap();
        let path = made.path.clone();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a config\n");
        drop(made);
        assert!(!path.exists(), "the file outlived the guard");
    }

    // ── which lock pins a crate with none of its own ──────────────────

    fn package(manifest: &str, member: bool) -> super::PathPackage {
        super::PathPackage {
            manifest: std::path::PathBuf::from(manifest),
            member,
        }
    }

    fn parents(manifests: &[&str]) -> Vec<std::path::PathBuf> {
        manifests.iter().map(std::path::PathBuf::from).collect()
    }

    /// The lock enclosing the crate is asked first, and the answer stops the
    /// questions: a superproject with many crates and one lockless member
    /// must not run `cargo metadata` on every crate in it.
    #[test]
    fn the_nearest_enclosing_lock_is_asked_first_and_the_first_answer_ends_the_search() {
        let mut asked: Vec<std::path::PathBuf> = Vec::new();
        let pinned = super::pinned_by(
            std::path::Path::new("/t/app/third_party/vendored/Cargo.toml"),
            &parents(&["/t/Cargo.toml", "/t/aside/Cargo.toml", "/t/app/Cargo.toml"]),
            &mut |parent| {
                asked.push(parent.to_path_buf());
                Ok(vec![package(
                    "/t/app/third_party/vendored/Cargo.toml",
                    false,
                )])
            },
        );
        assert_eq!(
            pinned,
            super::Pinned::Through(std::path::PathBuf::from("/t/app/Cargo.toml"))
        );
        assert_eq!(asked, parents(&["/t/app/Cargo.toml"]));
    }

    /// A member is run on its own; a path dependency that is not a member is
    /// checked through the crate whose lock pins it.
    ///
    /// The lock's own text cannot make this split -- both are listed with no
    /// `source` -- and the wrong answer either way is a gap: a member checked
    /// only through a root that is also a package is never the root of a
    /// graph, and a path dependency run alone resolves afresh.
    #[test]
    fn a_workspace_member_is_run_and_a_path_dependency_is_checked_through_its_parent() {
        let mut ask = |_: &std::path::Path| {
            Ok(vec![
                package("/t/Cargo.toml", true),
                package("/t/member/Cargo.toml", true),
                package("/t/vendored/Cargo.toml", false),
            ])
        };
        let roots = parents(&["/t/Cargo.toml"]);
        assert_eq!(
            super::pinned_by(
                std::path::Path::new("/t/member/Cargo.toml"),
                &roots,
                &mut ask
            ),
            super::Pinned::Member
        );
        assert_eq!(
            super::pinned_by(
                std::path::Path::new("/t/vendored/Cargo.toml"),
                &roots,
                &mut ask
            ),
            super::Pinned::Through(std::path::PathBuf::from("/t/Cargo.toml"))
        );
    }

    /// Nothing pinning the crate and a lock that could not be asked are
    /// different reasons, and the second names the lock and what cargo said.
    #[test]
    fn an_unpinned_crate_names_every_lock_that_could_not_answer() {
        let manifest = std::path::Path::new("/t/standalone/Cargo.toml");
        let unpinned = super::pinned_by(manifest, &parents(&["/t/Cargo.toml"]), &mut |_| {
            Ok(vec![package("/t/Cargo.toml", true)])
        });
        assert_eq!(
            unpinned,
            super::Pinned::Unpinned(String::from(
                "no Cargo.lock: cargo-deny would resolve versions nobody builds"
            ))
        );
        let unanswered = super::pinned_by(
            manifest,
            &parents(&["/t/Cargo.toml", "/t/other/Cargo.toml"]),
            &mut |parent| {
                if parent.starts_with("/t/other") {
                    Ok(Vec::new())
                } else {
                    Err(String::from("cargo metadata failed: the lock is stale"))
                }
            },
        );
        let reason = match unanswered {
            super::Pinned::Unpinned(reason) => reason,
            other => format!("not unpinned: {other:?}"),
        };
        assert!(reason.starts_with("no Cargo.lock:"), "{reason}");
        assert!(
            reason.contains("/t/Cargo.toml: cargo metadata failed: the lock is stale"),
            "{reason}"
        );
        assert!(!reason.contains("/t/other"), "{reason}");
    }
}
