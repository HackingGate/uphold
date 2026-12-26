//! `uphold` -- one binary for the catalog and the rules that enforce it.
//!
//! Subcommands arrive as the tiers fold in. `scan` is the content-policy engine
//! that used to be a Python script shelling out to `rg`.

#![expect(
    clippy::redundant_pub_crate,
    reason = "Conflicts with the unreachable_pub lint, which is denied crate-wide"
)]
// A unit test asserts on the outcome. A panic in the fixture that sets one up
// IS the failure report, and there is no caller above it to hand a Result to --
// so the panic bans that hold for the binary are lifted for `cfg(test)` only,
// and only here, rather than per module.
#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        reason = "a test's fixtures report by panicking"
    )
)]

// Defined BEFORE the modules, which is not style: a `macro_rules!` is in scope
// for what follows it in source order, modules included, and one written after
// this list would shadow the prelude's in `main.rs` alone while every other file
// went on panicking.
//
// Shadowing rather than a helper function beside them. `println!` unwraps its
// write and panics -- exit 101, on a closed pipe, out of a binary whose whole
// contract is three exit codes -- and a helper is a rule that 114 call sites
// have to remember and that the next line of code can silently break. What
// cannot be forgotten is the spelling everybody already types. See `out`, which
// is where the two failures are told apart.
/// `println!` that reports rather than panics when the write fails.
macro_rules! println {
    () => { $crate::out::line($crate::out::Stream::Out, "") };
    ($($argument:tt)*) => {
        $crate::out::line($crate::out::Stream::Out, &format!($($argument)*))
    };
}

/// `print!` that reports rather than panics when the write fails.
macro_rules! print {
    ($($argument:tt)*) => {
        $crate::out::text($crate::out::Stream::Out, &format!($($argument)*))
    };
}

/// `eprintln!` that reports rather than panics when the write fails.
macro_rules! eprintln {
    () => { $crate::out::line($crate::out::Stream::Err, "") };
    ($($argument:tt)*) => {
        $crate::out::line($crate::out::Stream::Err, &format!($($argument)*))
    };
}

/// `eprint!` that reports rather than panics when the write fails.
///
/// Nothing in this crate spells it today, and it is here so that the day
/// something does, it is this one. The expectation below is what says so out
/// loud: the first use turns the attribute into an unfulfilled expectation and
/// the build stops, pointing at a line whose fix is to delete it.
#[expect(
    unused_macros,
    reason = "the prelude's eprint! panics; this one exists so a first use does not reach it"
)]
macro_rules! eprint {
    ($($argument:tt)*) => {
        $crate::out::text($crate::out::Stream::Err, &format!($($argument)*))
    };
}

mod anchors;
mod audit;
mod catalog;
mod check;
mod cli;
mod commands;
mod comments;
mod config;
mod engine;
mod error;
mod evidence;
#[cfg(test)]
mod fixture;
mod git;
mod guard;
mod hook;
mod hooks;
mod init;
mod install;
mod invocation;
mod junit;
mod markdown;
mod out;
mod pins;
mod policy;
mod probe;
mod prose;
mod remote_policy;
mod report;
mod runner;
mod scan;
mod schema;
mod selection;
mod shell;
mod shim;
mod sources;
mod supply;
mod text;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::error::{Exit, Fatal, Result, verdict};

/// The policy file, newest name first.
///
/// `rg-policy.toml` is still read because a repository's policy file is not
/// this tool's to rename on its behalf: the file is checked in, referenced in
/// documentation, and a hard cut would break every consumer on the day the
/// binary shipped rather than on the day they chose.
const POLICY_NAMES: [&str; 2] = ["principles.toml", "rg-policy.toml"];

/// Whether this directory is where a repository begins.
///
/// `.git` is a directory in an ordinary clone and a FILE in a linked worktree
/// and in a submodule, so the question is whether the name is there at all and
/// never what kind of thing it is. `symlink_metadata` rather than
/// `Path::exists` because a `.git` that cannot be followed is still a boundary:
/// reading it as absent would resume the climb into the enclosing superproject,
/// which is the one thing the boundary exists to stop.
fn is_repository_root(directory: &Path) -> bool {
    directory.join(".git").symlink_metadata().is_ok()
}

/// `uphold init`, at the root of the repository it writes into.
///
/// The root and not somewhere under it: a policy written into a subdirectory
/// is found only from there, and one written above the repository belongs to
/// whatever encloses it.
fn init_command(arguments: &cli::Init) -> Result<Exit> {
    let runner = if arguments.lefthook {
        init::Runner::Lefthook
    } else {
        init::Runner::PreCommit
    };
    let root = std::env::current_dir()?;
    if !is_repository_root(&root) {
        return Err(Fatal::new(format!(
            "{} is not the root of a git repository. Run `uphold init` where `.git` is, so \
             the policy it writes is the one every hook in this repository finds",
            root.display()
        )));
    }
    init::run(&root, &arguments.owner, &arguments.visibility, runner)
}

/// Walk up from the working directory until a policy file appears, stopping at
/// the repository boundary.
///
/// The stop is the whole of the difference between a policy and somebody else's
/// policy. Without it, a repository with no policy of its own kept climbing,
/// loaded the enclosing superproject's, and adopted the SUPERPROJECT'S
/// directory as root -- so the run scanned another tree and the report named
/// files that are not in the repository the command was run in, under this
/// repository's name. Nine repositories in the workspace this was found in have
/// no policy and sit inside superprojects that do, so every one of them was
/// being reported on by proxy.
fn discover(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut candidate = start.to_path_buf();
    loop {
        for name in POLICY_NAMES {
            let policy = candidate.join("policy").join(name);
            if policy.is_file() {
                return Some((candidate.clone(), policy));
            }
        }
        // Asked AFTER the lookup: a repository root carrying its own policy is
        // the ordinary case, and it has to be found rather than stopped at.
        if is_repository_root(&candidate) || !candidate.pop() {
            return None;
        }
    }
}

/// The policy of exactly this directory, without walking up.
fn policy_in(directory: &Path) -> Option<(PathBuf, PathBuf)> {
    POLICY_NAMES
        .iter()
        .map(|name| directory.join("policy").join(name))
        .find(|policy| policy.is_file())
        .map(|policy| (directory.to_path_buf(), policy))
}

/// The refusal every entry point shares when no policy is within reach.
///
/// It says "in this repository" because that is now the whole of what was
/// looked at. The alternative is not a pass and never was: a repository with no
/// policy has nothing to check against, and borrowing a parent's was a report
/// about a different tree.
fn no_policy_here(working: &Path) -> Fatal {
    Fatal::new(format!(
        "no policy in this repository (looked for policy/{} from {} up to the \
         repository root). A repository's policy is its own -- an enclosing \
         superproject's is not borrowed, because a report naming files outside \
         this repository is a report about something else",
        POLICY_NAMES.join(" or policy/"),
        working.display()
    ))
}

/// The root that an explicitly named policy file is the policy for.
///
/// `--policy PATH` used to take the file's grandparent and check nothing, which
/// is the root only when the file really is at `<root>/policy/<name>.toml`:
/// `uphold scan --policy principles.toml` made the root the repository's
/// PARENT, and a policy one directory below `/` made it `/`. The default
/// include of `["."]` then walks whatever that came out as. So the layout
/// `discover` looks for is asserted here rather than assumed, and a root that
/// cannot be established is exit 2 -- scanning the wrong tree and reporting on
/// it is worse than saying the layout was not understood.
fn root_of(policy: &Path) -> Result<PathBuf> {
    let directory = policy.parent();
    let inside_policy_directory = directory
        .and_then(Path::file_name)
        .is_some_and(|name| name == "policy");
    match directory.and_then(Path::parent) {
        Some(root) if inside_policy_directory => Ok(root.to_path_buf()),
        _ => Err(Fatal::at(
            policy,
            "a policy file says which tree it is about by where it sits, and this one \
             is not at <root>/policy/<name>.toml, so there is no root to scan. Move it \
             under a `policy` directory, or drop --policy and let `uphold scan` find \
             the one belonging to the repository you are standing in",
        )),
    }
}

/// The text of an argument that has to be text to mean anything.
///
/// argv on Unix is arbitrary bytes: a file named in latin-1 is a perfectly good
/// argument, and `std::env::args()` PANICS on one -- exit 101, which is not one
/// of the three codes this tool promises, out of a binary designed to stand in
/// front of `git`, `gh` and `npm` and be handed exactly such paths. So argv is
/// read as `OsString` and only the names that are compared against literals
/// here -- an option, a subcommand, a rule-set name, the command a shim stands
/// in front of -- are converted, each with this. A name that is not UTF-8 names
/// nothing this binary has, and saying so is exit 2.
fn text_of(argument: &OsStr) -> Result<&str> {
    argument.to_str().ok_or_else(|| {
        Fatal::new(format!(
            "the argument {:?} is not valid UTF-8, and an option name, a subcommand \
             name and a command name are all read as text",
            argument.to_string_lossy()
        ))
    })
}

fn run() -> Result<Exit> {
    // argv[0] first. Invoked through a link named for a command it shims, the
    // binary IS that shim -- which is what ends `install.sh` and the
    // sibling-checkout coupling: there is nothing to install but a link, and
    // nothing to find but this binary.
    let mut argv = std::env::args_os();
    let program = argv.next().unwrap_or_default();
    let arguments: Vec<OsString> = argv.collect();
    if let Some(name) = Path::new(&program)
        .file_name()
        .filter(|name| !name.is_empty() && name.to_str() != Some("uphold"))
    {
        return shim_command(text_of(name)?, &arguments, shim::Invoked::AsTheCommand);
    }

    let parsed =
        cli::parse::<cli::Cli>(std::iter::once(OsString::from("uphold")).chain(arguments))?;
    let cli::Parsed::Run(parsed) = parsed else {
        return Ok(Exit::Clean);
    };
    // The url `package.repository` holds, for the OSCAL export's property
    // namespace. Asked of the binary because the binary is where that value
    // is compiled in; a second copy read off `Cargo.toml` is a copy that
    // drifts, and it can only be read in a checkout of this repository.
    if parsed.upstream {
        println!("{}", env!("CARGO_PKG_REPOSITORY"));
        return Ok(Exit::Clean);
    }
    let Some(command) = parsed.command else {
        print!("{}", cli::help());
        return Ok(Exit::Clean);
    };
    match command {
        cli::Command::Init(given) => init_command(&given),
        cli::Command::Scan(given) => scan_command(given),
        cli::Command::Guard(given) => guard_command(given),
        cli::Command::Audit(_) => audit_command(),
        cli::Command::Schema => {
            print!("{}", schema::document()?);
            Ok(Exit::Clean)
        }
        cli::Command::Check(given) => check_command(
            given.coverage,
            given.json,
            given.probe,
            given.base.as_deref(),
        ),
        cli::Command::Hooks(given) => hooks_command(&given),
        cli::Command::SupplyChain(given) => supply_chain_command(given),
        cli::Command::Probe(given) => probe_command(&given),
        cli::Command::Rules(given) => match given {
            cli::Rules {
                set: Some(name),
                json,
                ..
            } => {
                if json {
                    set_json_command(Some(&name))
                } else {
                    rules_command(&name)
                }
            }
            cli::Rules { sets: true, .. } => set_json_command(None),
            cli::Rules { json, .. } => effective_rules_command(json),
        },
        cli::Command::Hook(given) => hook_command(&given),
        cli::Command::Shim(given) => shim_or_links(&given.argv),
    }
}

/// `uphold hooks --install` or `uphold hooks --identity DIR...`.
fn hooks_command(arguments: &cli::Hooks) -> Result<Exit> {
    let working = std::env::current_dir()?;
    if arguments.install {
        let mode = if arguments.check {
            hooks::Mode::Check
        } else {
            hooks::Mode::Write
        };
        let directory = arguments.dir.as_deref().unwrap_or(hooks::DEFAULT_DIRECTORY);
        let (root, _) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
        return hooks::install(&root, arguments.runner.as_deref(), directory, mode);
    }
    // The waivers belong to the repository the operator is standing in, not
    // to any repository being compared: a fleet-wide exemption written inside
    // one of the repositories it exempts is a repository excusing itself.
    let root = discover(&working).map_or(working, |(root, _)| root);
    hooks::identity(&root, &arguments.identity)
}

/// `uphold supply-chain`, over the pushed range, a named range, the whole
/// tree, or the staged diff.
fn supply_chain_command(arguments: cli::SupplyChain) -> Result<Exit> {
    let working = std::env::current_dir()?;
    // The root, not the policy: the scanners read manifests and workflows, and
    // a superproject that only tracks submodules is still where its own
    // workflows live.
    let (root, policy) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    // Loaded for two facts: whether it inherits the set that asks for
    // gitleaks, and who owns this repository, which decides the first-party
    // git dependencies. A policy that will not load is exit 2 here as it is
    // everywhere else: which sections apply cannot be known without it.
    let loaded = config::load(&root, &policy)?;
    let secrets = loaded
        .inherited_sets
        .iter()
        .any(|set| set == supply::SECRETS_SET);
    if arguments.staged {
        return supply::run_staged(&root, secrets);
    }
    let scope = if arguments.all {
        supply::Scope::Whole
    } else if let Some(base) = arguments.base {
        supply::scope_for_ranges(&root, &[(base, String::from("HEAD"))])?
    } else {
        // The same reader the pre-push guard uses, and the same third answer:
        // a run that cannot see what is being pushed has not established
        // anything about it, and scanning the working tree instead would
        // report on a range nobody asked about.
        let push = runner::push(&root, None, None)?;
        if push.source == runner::Source::Absent {
            // The two ways this is reached by mistake, named: the range id
            // pinned at a stage with no push, and a CI step that meant the
            // sweep.
            return Err(Fatal::new(
                "no push to scan: this was not run from a pre-push hook, and no range \
                 was named. Pass --base REV to scan what one range changed, or --all \
                 to scan every manifest in the tree. As a hook, `uphold-supply-chain` \
                 belongs at pre-push; at manual, in CI or on a schedule the sweep is \
                 `uphold-supply-chain-all`",
            ));
        }
        supply::scope_for_push(&root, &push.refs)?
    };
    supply::run(&root, &scope, secrets, &loaded)
}

/// `uphold probe`.
fn probe_command(arguments: &cli::Probe) -> Result<Exit> {
    // One run's answer, overriding whatever the file declares -- which is how
    // a suite proves a timeout is a FAILURE rather than a silent pass. The
    // parser refuses zero, for the reason the file refuses it.
    let working = std::env::current_dir()?;
    let (root, _) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    probe::run(&root, arguments.runner.as_deref(), arguments.timeout)
}

/// `uphold hook <harness>`.
fn hook_command(arguments: &cli::Hook) -> Result<Exit> {
    // Before the harness is looked up or the event read, as every seam judges
    // it: a value that cannot be honoured is exit 2 while nothing has been
    // decided. A directory only, since a harness calls this once per
    // publishing call and one file would keep only the last.
    let evidence = junit::directory_requested(arguments.junit.as_deref(), "uphold hook")?;
    let working = std::env::current_dir()?;
    // Not `ok_or_else(no_policy_here)`, which is what every other seam here
    // does. A tool call is made from wherever the session was started, and
    // that is frequently a workspace superproject, a scratch directory, or a
    // checkout with no policy of its own -- so could-not-look is the ORDINARY
    // case at this seam rather than the edge, and refusing on it would block
    // routine work everywhere and get the hook switched off within a day.
    // What still runs without a policy, and what does not, is `hook::run`'s to
    // do and to report.
    hook::run(&arguments.harness, discover(&working).as_ref(), evidence)
}

/// Reconcile the declaration against the rules this repository resolves to.
///
/// The loader runs first and its answer is what the reconcile reads, which is
/// the whole point of moving this in: `uphold_check.py` re-implemented
/// `config::load` to answer the same question and was free to disagree with it.
/// `--coverage` is a different report and takes nothing else.
fn check_command(coverage: bool, json: bool, probe: bool, base: Option<&Path>) -> Result<Exit> {
    let working = std::env::current_dir()?;
    let (root, policy_path) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    let probe_revision = probe.then(|| probe::snapshot(&root));
    let policy = config::load(&root, &policy_path)?;
    // The base is read the way the tree is: its own policy, its own hook
    // configuration. What it enforced is a fact about that checkout, so it is
    // established there and not inferred from this one.
    let base = match base {
        None => None,
        Some(dir) => {
            // In that directory and nowhere above it. `discover` walks up, and
            // a base path that does not hold a policy would then find this
            // tree's own: the head compared with itself, which always passes.
            let (base_root, base_policy_path) = policy_in(dir).ok_or_else(|| {
                Fatal::new(format!(
                    "--base {}: no policy there (looked for policy/{}). The base is a \
                     checkout of the commit this tree is compared against",
                    dir.display(),
                    POLICY_NAMES.join(" or policy/")
                ))
            })?;
            let base_policy = config::load(&base_root, &base_policy_path)?;
            Some((base_root, base_policy))
        }
    };
    check::run(
        &root,
        &policy,
        coverage,
        json,
        probe_revision,
        base.as_ref()
            .map(|(base_root, base_policy)| (base_root.as_path(), base_policy)),
    )
}

fn scan_command(arguments: cli::Scan) -> Result<Exit> {
    // A path keeps its bytes: a policy file whose name is not UTF-8 opens
    // exactly as well as one whose name is.
    let explicit_policy = arguments.policy;
    let text_source = arguments.text;

    let working = std::env::current_dir()?;
    let found = match &explicit_policy {
        Some(path) => {
            let policy = path
                .canonicalize()
                .map_err(|error| Fatal::at(path, error))?;
            let root = root_of(&policy)?;
            Some((root, policy))
        }
        None => discover(&working),
    };

    if let Some(source) = text_source {
        return text::check(found.as_ref(), &source);
    }

    let Some((root, policy_path)) = found else {
        return Err(no_policy_here(&working));
    };

    let policy = config::load(&root, &policy_path)?;
    let scanner = scan::Scan::new(&root, &policy)?;
    let failures = scanner.run()?;
    for failure in &failures {
        failure.print();
    }

    let skipped = scanner.not_text();
    if !skipped.is_empty() {
        // SAID ALOUD, ALWAYS. The point of skipping a declared artifact is that
        // content rules do not apply to it; the point of counting it is that
        // "we did not check these" and "these were clean" must never look the
        // same in this output.
        println!(
            "{} path(s) skipped: declared not text in .gitattributes",
            skipped.len()
        );
        for path in skipped {
            println!("  {path}");
        }
    }

    // The other half of that distinction, and the one nobody declared. A path
    // a rule selected and could not open was dropped from the list on the way
    // in, so the rule searched what was left, found nothing there, and the run
    // said `policy checks passed` over a tree it had not finished reading.
    // Named here, one line each, and exit 2 -- the same shape `audit
    // --for-publication` uses for a forge surface it could not list.
    let unreadable = scanner.unreadable();
    if !unreadable.is_empty() {
        eprintln!(
            "{} path(s) could not be read, so this run searched part of the tree and not the \
             rest -- which is not the same as finding nothing:",
            unreadable.len()
        );
        for note in &unreadable {
            eprintln!("  {note}");
        }
    }

    // A violation outranks an unreadable path: something was found, and exit 1
    // is the answer to "is this tree publishable" that the reader has to act on
    // first. The unreadable list is printed either way, so nothing is hidden by
    // the ranking -- only the exit code is decided by it. The ranking itself is
    // `error::verdict`, which `audit` and `check` also ask, because three
    // transcriptions of one decision is three places for it to drift.
    let exit = verdict(failures.len(), unreadable.len());
    if exit == Exit::Clean {
        println!("policy checks passed");
    }
    Ok(exit)
}

/// `--repo`'s value: exactly `OWNER/NAME`, each half a name a forge path can
/// hold, since it is put into one. Anything else is a destination nobody can
/// ask about, and exit 2 rather than a guess.
fn named_repository(named: &str) -> Result<String> {
    match named.split_once('/') {
        Some((owner, name)) if shim::name_segment(owner) && shim::name_segment(name) => {
            Ok(named.to_owned())
        }
        _ => Err(Fatal::new(format!(
            "--repo {named:?} is not OWNER/NAME, so where the text is going is unknown"
        ))),
    }
}

fn guard_command(arguments: cli::Guard) -> Result<Exit> {
    let cli::Guard {
        stage,
        message,
        remote: remote_name,
        remote_url,
        text: text_source,
        repo,
        junit: junit_flag,
    } = arguments;

    // Judged before a policy is read, so a value that names no usable file is
    // exit 2 whatever else is wrong with the run.
    let evidence = junit::requested(junit_flag.as_deref())?;
    let repo = repo.map(|named| named_repository(&named)).transpose()?;

    let working = std::env::current_dir()?;
    let (root, policy_path) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    let policy = config::load(&root, &policy_path)?;

    if let Some(source) = text_source {
        // Text that never becomes a file, and never had a stage: a
        // pull-request body, a release note, a branch name. Only the guards
        // that can judge text run, because handing one that reads the index a
        // body and reporting a pass is a check that did not happen.
        let text = if source == "-" {
            use std::io::Read;
            let mut buffer = String::new();
            std::io::stdin().read_to_string(&mut buffer)?;
            buffer
        } else {
            std::fs::read_to_string(&source)
                .map_err(|error| Fatal::at(Path::new(&source), error))?
        };
        // Everything this seam judges text by, from the one place that knows
        // what that is -- the guards, and the prose rules standing in front of
        // a command. A rule that refuses a sentence shape in a pull-request
        // body has nothing different to say about a release note piped in here,
        // and a seam that consulted one and not the other would be the same
        // rule with two answers.
        //
        // Every rule's answer goes into the record, and the report below and
        // the exit are read back off it, so the file a caller asked for and
        // the refusals on stderr cannot disagree. Opened before the first rule
        // is asked, as a stage's is.
        let mut record = junit::Record::new(evidence, junit::Run::Text);
        record.open()?;
        // Named, the destination is judged as the shim judges `gh --repo`:
        // through the hook's scope answers, the one place a destination
        // handed over outright is asked about. Unnamed, every rule is in scope.
        let mut scoping = repo
            .clone()
            .map(|target| hook::table::Scoping::named(target, &policy.shims, &root));
        let judged = text::judged(
            &invocation::Invocation::text(
                text::Seam::Guard,
                &source,
                invocation::Observed::Present(&text),
                &[],
            ),
            &root,
            &policy,
            repo.as_deref(),
            &mut |rule| {
                scoping
                    .as_mut()
                    .map_or(Ok(true), |scoping| scoping.holds(rule))
            },
            &mut record.ledger,
        );
        let verdicts = match judged {
            Ok(verdicts) => verdicts,
            Err(error) => return record.finish(Err(error)),
        };
        record.write(false)?;
        // Both arms become a refusal, because that is the word this command
        // reports in: a finding reached through `--text` and one reached
        // through a guard are the same verdict on the same text.
        let refusals: Vec<guard::Refusal> = verdicts
            .into_iter()
            .map(|verdict| match verdict {
                text::Verdict::Guard(refusal) => refusal,
                text::Verdict::Rule(failure) => guard::Refusal {
                    report: failure.report(),
                    id: failure.label,
                },
            })
            .collect();
        for refusal in &refusals {
            eprintln!("guard refused: {}", guard::refused_by(&policy, refusal));
            eprintln!("{}", refusal.report.trim_end());
        }
        let exit = verdict(text::refusals(&record.ledger), 0);
        if exit == Exit::Clean {
            println!("text checks passed");
        }
        return Ok(exit);
    }

    // The parser requires `--stage` wherever `--text` is absent; this is the
    // same rule read back, not a second one.
    let stage = stage.ok_or_else(|| Fatal::new("guard needs --stage, or --text"))?;

    // git feeds a pre-push hook its ref lines on stdin. pre-commit and prek
    // consume that stdin themselves and re-publish it as environment, so this
    // asks both channels rather than only the one git documents -- see
    // `runner`, where the difference is the whole module.
    let push = if stage == guard::Stage::PrePush {
        runner::push(&root, remote_name, remote_url)?
    } else {
        runner::Push {
            refs: String::new(),
            remote_name,
            remote_url,
            source: runner::Source::Absent,
        }
    };

    // Opened last before the first rule is asked: after the policy loaded and
    // the push was read, because a run that stops before its loop has judged
    // nothing and leaves no file, and before the loop, because a file that
    // cannot be written must stop the run while it has judged nothing too.
    let evidence = evidence
        .as_ref()
        .map(|place| junit::Sink::open(place, &junit::Run::Stage(stage.as_str().to_owned())))
        .transpose()?;

    guard::run(
        &root,
        &policy,
        guard::RunRequest {
            stage,
            message_file: message.as_deref(),
            push_refs: &push.refs,
            push_source: push.source,
            remote_name: push.remote_name.as_deref(),
            remote_url: push.remote_url.as_deref(),
            evidence,
        },
    )
}

fn audit_command() -> Result<Exit> {
    // No default mode, so the parser requires `--for-publication`: `audit` on
    // its own would have to pick a question, and the one it would pick is the
    // one this tool exists because nothing asks.
    let working = std::env::current_dir()?;
    let (root, policy_path) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    let policy = config::load(&root, &policy_path)?;
    audit::for_publication(&root, &policy)
}

/// What one bundled set refuses, so nobody has to read the docs -- or the
/// source -- to learn what a name they are about to inherit means.
fn rules_command(name: &str) -> Result<Exit> {
    let set = config::bundled_set(name)?;
    println!("{name}: {} rule(s)", set.rules.len());
    if set.stages.is_empty() {
        println!("  installs no git hook");
    } else {
        println!("  may install at: {}", set.stages.join(", "));
    }
    if let Some(declared) = &set.private_owners {
        println!(
            "  reads private owners from {}{}",
            declared.source,
            if declared.optional {
                " (absent is a notice, not a refusal)"
            } else {
                ""
            }
        );
    }
    for rule in set.rules {
        let check = rule.kind();
        println!("  {}  ({check})", rule.id);
        let message = rule.message();
        if let Some(first) = message.lines().find(|line| !line.trim().is_empty()) {
            println!("      {}", first.trim());
        }
    }
    Ok(Exit::Clean)
}

/// What a bundled set IS, field for field, for a reader who has to compare two
/// versions of this binary.
///
/// The human form above is a summary, and a summary cannot answer the question
/// this one exists for: a set ships compiled in, so a pattern that changed
/// between two releases changes what is refused in every inheriting repository
/// with NO DIFF IN ANY OF THEM. `diff <(uphold-a rules --sets --json)
/// <(uphold-b rules --sets --json)` is that diff, and `policy/base/sets.lock.json`
/// is the same document committed here so the change is reviewable in the one
/// repository that can review it.
///
/// Serialized from the rule struct itself rather than field by field. A writer
/// naming the fields it knows about is a list that drifts from the schema, and
/// a field missing from THIS output is a behaviour change that diffs to
/// nothing -- which is the exact failure the output exists to catch.
fn set_json_command(only: Option<&str>) -> Result<Exit> {
    let sets = match only {
        Some(name) => vec![config::bundled_set(name)?],
        None => config::bundled_sets()?,
    };
    let document: Vec<serde_json::Value> = sets
        .iter()
        .map(|set| {
            let rules: Vec<serde_json::Value> = set
                .rules
                .iter()
                .map(|rule| pruned(serde_json::to_value(rule).unwrap_or(serde_json::Value::Null)))
                .collect();
            let mut document = serde_json::json!({
                "set": set.name,
                "stages": set.stages,
                "commands": set.commands,
                "rules": rules,
            });
            // The default owner source, where the set ships one. Under the
            // field names a policy file writes, so the lock's diff is the
            // line a consumer would otherwise have had to write.
            if let (Some(declared), Some(object)) = (&set.private_owners, document.as_object_mut())
            {
                object.insert(
                    "private_owners_file".to_owned(),
                    serde_json::Value::String(declared.source.to_string()),
                );
                object.insert(
                    "private_owners_optional".to_owned(),
                    serde_json::Value::Bool(declared.optional),
                );
            }
            document
        })
        .collect();
    let text = serde_json::to_string_pretty(&document)
        .map_err(|error| Fatal::new(format!("could not render the set document: {error}")))?;
    println!("{text}");
    Ok(Exit::Clean)
}

/// Drop what an absent field serializes to, so the document says what the file
/// says.
///
/// A `null` and an empty list are how "the author did not write this" arrives
/// here, and printing them would make every rule carry thirty lines of things
/// it is not. Lossless in the direction that matters: nothing in the schema
/// distinguishes an absent list from an empty one -- `Rule::validate` refuses
/// a written parameter its check does not read, so an explicit `[]` is not a
/// state a loaded rule can be in.
fn pruned(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(fields) => serde_json::Value::Object(
            fields
                .into_iter()
                .filter(|(_, field)| match field {
                    serde_json::Value::Null => false,
                    serde_json::Value::Array(items) => !items.is_empty(),
                    _ => true,
                })
                .map(|(name, field)| (name, pruned(field)))
                .collect(),
        ),
        other => other,
    }
}

/// One entry of `uphold rules --effective --json`.
///
/// A struct rather than `serde_json::json!`, because a `json!` object sorts its
/// keys and the field order is part of what a reader diffs.
#[derive(serde::Serialize)]
struct EffectiveRule<'rule> {
    id: &'rule str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<&'rule remote_policy::Remote>,
    git_hooks: &'rule [String],
    /// `git_hooks` alone cannot answer where a hookless rule runs, and a caller
    /// that has to guess guesses the scan -- which is how a claim on a rule
    /// whose only place is `command.before` reconciled green in a repository
    /// where nothing runs it. The loader knows; it says so here.
    seams: Vec<&'static str>,
    /// `"pinned"` where the rule's selection reaches the content this
    /// repository pins. Only there, for the reason `overridden` gives: the
    /// entry of every rule that reads only its own repository is what it was
    /// before the field existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    reach: Option<config::Reach>,
    /// Which fields of an inherited rule an override changed. Only where one
    /// did, so the entry of every rule no override touches is what it was
    /// before the field existed.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    overridden: &'rule [&'static str],
    /// The rule's `files.baseline`, as written: a path from the repository
    /// root. Only where one is set. A caller that has to decide which copy of
    /// a baseline to trust -- a review gate that reads the rules from a base
    /// and the tree from a head -- asks here rather than reading the policy
    /// files a second time.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<&'rule str>,
}

/// Every rule this repository actually resolves to, after inheritance.
///
/// It exists so that nothing else has to re-implement `config::load`. What a
/// repository runs is the bundled sets it names, plus the extra policy files
/// `inherit.paths` merges, minus `inherit.disabled_rules`, with its own rules
/// shadowing an inherited id -- five interacting fields, and every second
/// reader of them is a reader free to disagree with the engine about which
/// rules run. The reconciler in `uphold_check.py` is that second reader today,
/// and this is what ends it: one loader answers, and everything else asks.
///
/// `--json` because the caller is a program. The human form is the same answer
/// for a person standing in a repository asking what it is holding itself to.
fn effective_rules_command(as_json: bool) -> Result<Exit> {
    let working = std::env::current_dir()?;
    let (root, policy_path) = discover(&working).ok_or_else(|| no_policy_here(&working))?;
    let policy = config::load(&root, &policy_path)?;

    if !as_json {
        println!("{} rule(s) in effect", policy.rules.len());
        for rule in &policy.rules {
            let hooks = rule.hooks();
            let at = if hooks.is_empty() {
                // Which seam, where there is no hook to name. "no git hook" was
                // true of a content rule and of a checker standing in front of
                // `gh` alike, and those are not the same place.
                match rule.seams().as_slice() {
                    [] => String::from("nothing runs it"),
                    seams => seams.join(", "),
                }
            } else {
                hooks.join(", ")
            };
            // Which parts of an inherited rule this policy changed, so a
            // reworded message or a widened selection reads as local rather
            // than as the set's.
            let reach = if rule.reach() == config::Reach::Pinned {
                "  [reach: pinned]"
            } else {
                ""
            };
            if rule.overridden.is_empty() {
                println!("  {}  ({at}){reach}", rule.id);
            } else {
                println!(
                    "  {}  ({at}){reach}  [override: {}]",
                    rule.id,
                    rule.overridden.join(", ")
                );
            }
            if let config::Origin::Remote(remote) = &rule.origin {
                println!("    source: {}", remote.label());
            }
        }
        return Ok(Exit::Clean);
    }

    let document: Vec<EffectiveRule<'_>> = policy
        .rules
        .iter()
        .map(|rule| EffectiveRule {
            id: &rule.id,
            remote: match &rule.origin {
                config::Origin::Remote(remote) => Some(remote),
                _ => None,
            },
            git_hooks: rule.hooks(),
            seams: rule.seams(),
            reach: (rule.reach() == config::Reach::Pinned).then_some(config::Reach::Pinned),
            overridden: &rule.overridden,
            baseline: rule.files().baseline.as_deref(),
        })
        .collect();
    let text = serde_json::to_string_pretty(&document)
        .map_err(|error| Fatal::new(format!("could not render the effective rules: {error}")))?;
    println!("{text}");
    Ok(Exit::Clean)
}

/// `uphold shim` answers two questions, and the first word says which.
///
/// A command name is what follows it in every other case, and no command is
/// called `--install`. Keeping the links under the same word rather than under a
/// subcommand of its own is not tidiness: what a link IS -- this binary reached
/// through a name that is not its own -- is the whole of the shim, and a reader
/// looking for where the seam comes from looks where the seam is documented.
fn shim_or_links(rest: &[OsString]) -> Result<Exit> {
    let needs_command = || {
        Fatal::new(
            "shim needs a command, or a mode\n\nFor more information, try 'uphold shim --help'.",
        )
    };
    let (first, after) = rest.split_first().ok_or_else(needs_command)?;
    // `--as-editor` is the shim re-entering itself as the command's own editor,
    // and it is a word here rather than a variable in the environment for the
    // reason `shim::Invoked::AsEditor` gives: an environment reaches every
    // descendant, and the descendants of this pass include the `git` that IS
    // this binary under a link.
    if first == shim::EDITOR_FLAG {
        let (name, shimmed) = after.split_first().ok_or_else(needs_command)?;
        return shim_command(text_of(name)?, shimmed, shim::Invoked::AsEditor);
    }
    let word = text_of(first)?;
    let modes = cli::shim_modes();
    // `--hook=bash` names the mode as surely as `--hook bash` does.
    let mode = word.split_once('=').map_or(word, |(name, _)| name);
    match word {
        "--help" | "-h" => links_command(rest),
        _ if modes.iter().any(|known| known == mode) => links_command(rest),
        // No command is spelt with a leading dash, so an option here is a
        // mistyped mode rather than a command to stand in front of. Read as a
        // command it becomes `no shim declares the command "--dir"`, which names
        // the wrong problem: the mode is what the reader meant and the order is
        // what they got wrong.
        other if other.starts_with('-') => Err(Fatal::new(format!(
            "{other:?} is not one of the shim modes, and no command is called that. The mode \
             comes first:\n\n  uphold shim {} [--dir PATH]\n\nFor more information, try \
             'uphold shim --help'.",
            modes.join("|")
        ))),
        _ => shim_command(word, after, shim::Invoked::ByName),
    }
}

/// The links on PATH: made, taken back, reported on, or handed to a shell.
fn links_command(rest: &[OsString]) -> Result<Exit> {
    let arguments = cli::parse::<cli::ShimModes>(
        std::iter::once(OsString::from("uphold shim")).chain(rest.iter().cloned()),
    )?;
    let cli::Parsed::Run(arguments) = arguments else {
        return Ok(Exit::Clean);
    };
    let directory = install::directory(
        arguments.dir.as_deref(),
        std::env::var_os("HOME"),
        &std::env::current_dir()?,
    )?;
    if arguments.install {
        return install::install(&directory, &link_names(arguments.names)?);
    }
    // The rest read the directory and take no names: what is linked there is
    // what is there, and a repository standing somewhere else has no say in it.
    if !arguments.names.is_empty() {
        return Err(Fatal::new(
            "only --install takes command names; the other modes read the links directory",
        ));
    }
    if let Some(shell) = &arguments.hook {
        return install::hook(shell, &directory);
    }
    if arguments.uninstall {
        install::uninstall(&directory)
    } else if arguments.status {
        install::status(&directory)
    } else {
        install::shell_path(&directory)
    }
}

/// The commands to stand in front of: the ones named, or the ones this
/// repository declares.
///
/// Defaulting to the policy is the only evidence there is about which commands
/// matter, and it is deliberately not a claim that they are all of them -- the
/// links are machine-wide and the next repository declares its own. Running this
/// again in that tree adds what is missing and leaves the rest, which is why
/// nothing here removes a link it did not ask for.
fn link_names(from_argv: Vec<String>) -> Result<Vec<String>> {
    let mut names = from_argv;
    if names.is_empty() {
        let working = std::env::current_dir()?;
        let (root, policy_path) = discover(&working).ok_or_else(|| {
            Fatal::new(format!(
                "nothing here says which commands to stand in front of, so name them, or \
                 run this inside a repository that declares them:\n\n  uphold shim --install \
                 git gh\n\n{}",
                no_policy_here(&working)
            ))
        })?;
        let policy = config::load(&root, &policy_path)?;
        names = policy
            .shims
            .iter()
            .map(|shim| shim.command.clone())
            .collect();
        if names.is_empty() {
            return Err(Fatal::new(format!(
                "{} declares no `[[shim]]`, so this repository stands in front of no \
                 command. Name the commands to link if you want them anyway",
                policy_path.display()
            )));
        }
    }
    // A name is a file name in one directory. `--install ../../bin/git` would
    // write a link outside the directory this command is reporting on, which is
    // both a surprise and a link `--uninstall` would never find again.
    for name in &names {
        if Path::new(name)
            .file_name()
            .is_none_or(|file| file != name.as_str())
        {
            return Err(Fatal::new(format!(
                "{name:?} is not a command name. A link is made in the shims directory \
                 under the command's own name, and a name carrying a path separator would \
                 put it somewhere else"
            )));
        }
    }
    // One link per name however many times it was written -- `dedup` alone drops
    // only neighbours, and the report would say `linked` and then `already` for
    // one file.
    let mut seen = std::collections::BTreeSet::new();
    names.retain(|name| seen.insert(name.clone()));
    Ok(names)
}

fn shim_command(name: &str, argv: &[OsString], invoked: shim::Invoked) -> Result<Exit> {
    // Asked before the working directory, before the policy, before anything.
    // This invocation is uphold's own probe reaching its own shim -- the shim
    // asks the forge a question by running `gh`, PATH answers with this binary,
    // and judging that probe means making it again. Run the real command and
    // say so; see `shim::INNER` for the run that ended at a load average of
    // three thousand. Or it is this process's own hand-off coming back, through
    // a shim of somebody else's that resolved the name to the link; see
    // `shim::HANDED` for the one that fork-bombed under load.
    //
    // Not asked on the editor pass: argv there is an editor's -- one file
    // path -- so handing it to the real command would give `gh` a path where a
    // subcommand goes, and the editor re-entry is installed by a pass that had
    // no marker on it in the first place.
    if invoked != shim::Invoked::AsEditor
        && let Some(exit) = shim::inner_passthrough(name, argv, || shim_checks_nothing(name, argv))?
    {
        return Ok(exit);
    }
    // Judged next, and before anything this invocation decides or runs: a
    // value the shim cannot honour is exit 2 with the wrapped command not run,
    // as every other exit 2 here is. The variable and not a flag, because the
    // argv is the wrapped command's and the shim owns none of it.
    let place = junit::directory_requested(None, "uphold shim")?;
    let mut record = junit::Record::new(
        place.map(junit::Place::Directory),
        junit::Run::Shim(name.to_owned()),
    );
    // Written on every way out: by the hand-off, before the process becomes
    // the real command, and here for every run that returns instead.
    let judged = shim_judged(name, argv, invoked, &mut record);
    record.finish(judged)
}

/// Whether the shim is sure it would check nothing in this invocation, read
/// the way [`shim_judged`] reads it: under the policy in reach of the working
/// directory, or the no-policy table where there is none. A reading that
/// could not find the subcommand is not sure, and neither is any question
/// that could not be answered -- no working directory, a policy that does not
/// load, an alias that cannot be asked about -- because the answer decides
/// whether a pass that skips the checks says so.
fn shim_checks_nothing(name: &str, argv: &[OsString]) -> bool {
    let answer = || -> Result<shim::Checks> {
        let working = std::env::current_dir()?;
        match discover(&working) {
            Some((root, policy_path)) => {
                let policy = config::load(&root, &policy_path)?;
                shim::checks(&root, &policy, name, argv, shim::Aliases::Expanded)
            }
            None => shim::without_policy(&working, name)?
                .map_or(Ok(shim::Checks::Unchecked), |policy| {
                    shim::checks(&working, &policy, name, argv, shim::Aliases::Unread)
                }),
        }
    };
    matches!(answer(), Ok(shim::Checks::Unchecked))
}

/// [`shim_command`] once the evidence it writes is settled.
fn shim_judged(
    name: &str,
    argv: &[OsString],
    invoked: shim::Invoked,
    record: &mut junit::Record,
) -> Result<Exit> {
    let working = std::env::current_dir()?;
    // No policy where the command was typed means no repository here declares
    // anything to stand in front of it. Run as the command, that is almost
    // always the command running: the link is on PATH for the whole machine --
    // `/tmp`, somebody else's checkout, a shell that never enters a
    // participating repository -- and refusing there protects nothing, breaks
    // `git` everywhere, and gets the link removed, which is how the seam is
    // lost in the repositories that DID declare it. Asked for by name, it is
    // still an error, because the caller asked this repository for a shim it
    // does not have.
    //
    // The one exception is judged by where it publishes rather than by where it
    // was typed: a `gh` verb that publishes text to a destination the forge
    // calls public is checked for private names against the user-level owner
    // list, and refused with exit 2 where that list is missing. A leak from a
    // home directory is as permanent as one from a checkout. Every other `gh`
    // invocation -- one that publishes nothing, or publishes to a private
    // destination -- runs exactly as before, with nothing printed; see
    // `shim::run_without_policy`.
    //
    // A policy that exists and cannot be read is a different answer and still
    // fatal both ways: `config::load` below says so, because a declaration that
    // could not be read might have been the one standing in front of this
    // command.
    let Some((root, policy_path)) = discover(&working) else {
        return match invoked {
            shim::Invoked::AsTheCommand => shim::run_without_policy(&working, name, argv, record),
            shim::Invoked::ByName => Err(no_policy_here(&working)),
            // Re-entered as an editor with no policy to read. The no-policy
            // reading of `gh` installs this editor itself, for a body bound for
            // a public destination, so for that command the pass is answered by
            // the same policy that opened it. Anything else is a body written
            // for publication and nothing to check it against. Not
            // `exec_through`: the argv here is an editor's, so running the real
            // command with it would hand `gh` a file path where a subcommand
            // goes. The editor variable was installed by a pass that HAD a
            // policy, so arriving here means the two disagree about where the
            // repository is -- and the honest answer to that is exit 2.
            shim::Invoked::AsEditor => shim::without_policy(&working, name)?.map_or_else(
                || {
                    Err(Fatal::new(format!(
                        "{name}: re-entered as this command's editor from {}, where no \
                         policy was found. Nothing was checked, so nothing should be published",
                        working.display()
                    )))
                },
                |policy| shim::run(&working, &policy, name, argv, invoked, record),
            ),
        };
    };
    // Asked BEFORE the policy is read, and only here. `UPHOLD_ALLOW=all` already
    // means "run this unchecked" wherever a policy loads: every rule reports
    // itself bypassed and the command runs. The one state where the two answers
    // differed was a policy file that cannot be parsed -- there the shim refused
    // every invocation of the command it stands in front of, including the `git
    // checkout` that would put the file back.
    //
    // The refusal is right and the trap was real: the tool that stops an
    // unchecked change reaching a forge also stopped the repair of the
    // declaration that says what checking means, and the ways out were to know
    // the real binary's path or to take the link off PATH. Neither is something
    // to learn while holding a broken tree.
    //
    // It is still not a pass. Nothing is checked here and nothing pretends to
    // be: the line below says so on stderr, every time, so a bypass that became
    // habit is visible in a shell history and in a CI log -- and the record
    // says so too, as a suite of no rules that carries `allowed=all`, so "ran
    // unchecked" is a document and not an absence.
    if guard::bypassed_entirely() {
        eprintln!(
            "uphold shim: {name} ran unchecked, by UPHOLD_ALLOW=all. Nothing here looked at \
             what it publishes."
        );
        record.allowed_all();
        return shim::exec_through(name, argv, record);
    }
    // Asked before the policy is read, because a policy written for a newer
    // uphold is one this binary cannot read: where the repository pins another
    // version than this one and PATH holds that version, it judges the command.
    // Only for a command run through its link. Asked for by name, this binary
    // is the one that was asked; as an editor, the pass that installed it is
    // the one to answer.
    if invoked == shim::Invoked::AsTheCommand
        && let Some(pinned) = shim::pinned_elsewhere(&root, &policy_path, name)
    {
        return shim::exec_pinned(&pinned, name, argv, record);
    }
    // A policy that exists and cannot be read is fatal, and the refusal names
    // the way out. Without that line the reader is holding a broken declaration
    // and a command that will not run until they know something the tool never
    // told them.
    let policy = config::load(&root, &policy_path).map_err(|error| {
        Fatal::new(format!(
            "{error}\n\nNothing checked what `{name}` would publish, so it did not run. To \
             run it anyway -- to repair the file above, for instance -- say so for this one \
             invocation:\n\n  UPHOLD_ALLOW=all {name} ..."
        ))
    })?;
    // The shimmed command's arguments stay bytes all the way to the exec. On
    // Unix an argument is an arbitrary byte string -- `git add` on a file named
    // in latin-1 is an ordinary thing to type, and this binary is installed in
    // front of `git` exactly where that happens. `shim::run` reads a lossy copy
    // to decide what the invocation is, and hands these to the exec, so the
    // command that runs is the command that was typed. Where the shim has
    // something to CHECK, it refuses the untranslatable argument itself, in the
    // words of what it could not read.
    shim::run(&root, &policy, name, argv, invoked, record)
}

fn main() {
    let run = run();
    if let Err(error) = &run {
        eprintln!("policy check error: {error}");
    }
    let exit = Exit::of(&run);
    // A verdict nobody received is not a verdict. Where a write failed for a
    // reason that is not a reader closing a pipe -- a full disk under a
    // redirected report, a file this process may no longer write -- the findings
    // are not wherever they were sent, and exiting on the run's own code would
    // report a clean tree to a caller holding half a file. A reader that went
    // away is the other case and is not this one: see `out`.
    if let Some(problem) = out::unwritten() {
        eprintln!(
            "policy check error: part of this report could not be written ({problem}), so what \
             was printed is not what this run found"
        );
        std::process::exit(Exit::Broken.code());
    }
    std::process::exit(exit.code());
}

#[cfg(test)]
mod tests {
    use super::{discover, root_of};
    use std::path::{Path, PathBuf};

    /// One directory per case. The suite runs in parallel threads of a single
    /// process, so a path keyed on the process id alone is the SAME path for
    /// every case, and one case reads the tree another just built.
    fn workspace() -> PathBuf {
        let root = crate::fixture::scratch("discover");
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_policy(directory: &Path) -> PathBuf {
        std::fs::create_dir_all(directory.join("policy")).unwrap();
        let path = directory.join("policy/principles.toml");
        std::fs::write(&path, "allowed_scripts = [\"Latin\"]\n").unwrap();
        path
    }

    /// The live bug: nine repositories with no policy of their own, each inside
    /// a superproject that has one.
    ///
    /// The old walk climbed past the inner repository's own root, loaded the
    /// superproject's policy and adopted the SUPERPROJECT'S directory as root,
    /// so the report named files outside the repository the command was run in.
    #[test]
    fn a_repository_with_no_policy_does_not_borrow_the_superprojects() {
        let superproject = workspace();
        write_policy(&superproject);
        let inner = superproject.join("inner");
        std::fs::create_dir_all(inner.join("src")).unwrap();
        std::fs::create_dir_all(inner.join(".git")).unwrap();

        assert!(discover(&inner).is_none(), "borrowed the superproject");
        assert!(
            discover(&inner.join("src")).is_none(),
            "climbed out of the repository from a subdirectory"
        );
        // And the superproject itself still finds its own, from any depth: the
        // stop is a boundary, not a ban on walking up.
        assert_eq!(
            discover(&superproject).map(|(root, _)| root),
            Some(superproject.clone())
        );
    }

    /// A `.git` FILE is the boundary too -- that is what a linked worktree and
    /// a submodule have where a clone has a directory.
    #[test]
    fn a_git_file_stops_the_walk_the_way_a_git_directory_does() {
        let superproject = workspace();
        write_policy(&superproject);
        let inner = superproject.join("submodule");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join(".git"), "gitdir: ../.git/modules/submodule\n").unwrap();

        assert!(discover(&inner).is_none());
    }

    /// The boundary is where the walk STOPS, not where it refuses to look: a
    /// repository root carrying its own policy is the ordinary case.
    #[test]
    fn a_repository_root_with_its_own_policy_is_still_found() {
        let superproject = workspace();
        write_policy(&superproject);
        let inner = superproject.join("inner");
        std::fs::create_dir_all(inner.join(".git")).unwrap();
        let policy = write_policy(&inner);
        std::fs::create_dir_all(inner.join("src")).unwrap();

        assert_eq!(
            discover(&inner.join("src")),
            Some((inner.clone(), policy)),
            "a repository's own policy is what it is checked against"
        );
    }

    /// `--policy` derived the root by taking the file's grandparent and
    /// checking nothing, so `--policy principles.toml` rooted the scan at the
    /// repository's PARENT and a policy one directory below `/` rooted it at
    /// `/`. The default include of `["."]` then walked that.
    #[test]
    fn an_explicit_policy_off_the_layout_has_no_root_to_scan() {
        for off_layout in [
            "principles.toml",
            "/principles.toml",
            "/srv/example/rules/principles.toml",
        ] {
            let error = root_of(Path::new(off_layout))
                .expect_err("a root derived from a layout that is not there is the wrong tree");
            assert!(
                error.to_string().contains("<root>/policy/<name>.toml"),
                "{off_layout}: {error}"
            );
        }
    }

    #[test]
    fn an_explicit_policy_in_the_layout_roots_at_the_repository() {
        assert_eq!(
            root_of(Path::new("/srv/example/policy/principles.toml")).unwrap(),
            Path::new("/srv/example")
        );
    }
}
