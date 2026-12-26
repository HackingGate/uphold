//! Reconcile `policy/upheld.toml` against the rules this repository runs.
//!
//! A claim is that a named rule is what enforces a named principle HERE:
//!
//! ```toml
//! [[enforce]]
//! principle = "explicit-unknown"
//! rule = "catalog-tests"
//! ```
//!
//! It is falsifiable from this repository's own configuration -- the rule is
//! resolved and its seam is installed, or it is not -- and that is the only
//! thing checked. When it is false, the principle stopped being enforced while
//! the declaration went on saying it was.
//!
//! This lived in `uphold_check.py`, where answering it meant re-implementing
//! `config::load`: the bundled sets, `inherit.paths`, `inherit.disabled_rules`,
//! and a repository's own rule shadowing an inherited id. Five interacting
//! fields, read twice, by two programs free to disagree -- and they did, about
//! the seam a hookless rule runs at, which credited a checker standing in front
//! of `gh` to the file scan and reconciled a claim on it green in a repository
//! where nothing ran it. The loader answers now, and this asks.
//!
//! What stayed in Python is what never reads the policy: `--explain`,
//! `--list`, `--review`. Those read the catalog and render prose, so they
//! cannot disagree with the engine about which rules run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::catalog;
use crate::config::{Adopt, Decide, Policy};
use crate::error::{Exit, Fatal, Result, verdict};

const DECLARATION: &str = "policy/upheld.toml";

/// Rule ids a bundled set shipped and then removed, each with where its job
/// went. A claim naming one is still refused -- nothing here supplies it, so
/// the claim is false -- but the refusal says what to claim instead, because
/// the consumer who wrote it did so against an uphold that did supply it.
const REMOVED: &[(&str, &str)] = &[
    ("no-committed-secret-material", GITLEAKS_OWNS),
    ("no-committed-auth-key-values", GITLEAKS_OWNS),
    ("no-committed-auth-key-values-in-config", GITLEAKS_OWNS),
];

const GITLEAKS_OWNS: &str = "it was removed from the `credentials` set after its deprecation \
     in v1.20.0, and gitleaks owns secret shapes now: claim \"uphold-supply-chain\" or \
     \"uphold-supply-chain-staged\" and install that hook instead";

/// `owner/name` -- the form a consumer's runner configuration writes down.
///
/// From `package.repository` at COMPILE time. The Python read the manifest off
/// disk beside itself, which works only in a checkout of this repository and is
/// a second copy of a value cargo already holds. This one cannot drift from the
/// crate it is compiled into.
pub(crate) fn upstream_slug() -> Option<(&'static str, &'static str)> {
    slug_of(env!("CARGO_PKG_REPOSITORY"))
}

/// The parse, taking the url as an argument so it can be asked about one.
///
/// Split out because a mutation run said so: the whole function read a
/// compile-time constant, so every mutation of the emptiness test survived --
/// there was no input a test could hand it, and therefore no test. What the
/// test now pins is the answer for a url that names no owner or no repository,
/// which is the case that decides whether a consumer's configuration is read as
/// pinning this repository at all.
fn slug_of(url: &str) -> Option<(&str, &str)> {
    let url = url.trim_end_matches('/').trim_end_matches(".git");
    let (rest, name) = url.rsplit_once('/')?;
    let owner = rest.rsplit('/').next()?;
    (!owner.is_empty() && !name.is_empty()).then_some((owner, name))
}

/// Is this url NOT identifiably somebody else's?
///
/// The question is deliberately that way round. lefthook takes any git url, and
/// most cannot answer "does this name us" at all: a consumer may clone from a
/// filesystem path, a mirror, or a bare directory whose name says nothing.
/// `scripts/consumer_check.sh` clones to a neutral `$WORK/hooks` on purpose, so
/// the url it writes carries neither the owner nor the repository name.
/// Demanding the slug there demands evidence the format does not carry, and
/// answering "no seam here supplies it" is answering exit 1 -- the claim is
/// FALSE -- about a repository whose only fault is cloning from a path.
///
/// So a remote is rejected only when it spells a forge `owner/name` and that
/// pair is not ours. Anything without a host is a path, and a path is
/// unidentifiable rather than foreign.
///
/// The load-bearing half is elsewhere and untouched: the remote and
/// `hooks/lefthook.yml` must appear in the SAME entry, so a fork pinning its own
/// config, or an unrelated project pulling a file that happens to share the
/// conventional name, is still not credited with running every guard here.
fn names_this_repository(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let Some((owner, name)) = upstream_slug() else {
        return false;
    };
    // A host, in either spelling git accepts: `scheme://host/owner/name` and
    // `user@host:owner/name`. Without one there is no owner to compare.
    let after_host = if let Some((_, rest)) = trimmed.split_once("://") {
        rest.split_once('/').map(|(_, path)| path)
    } else if let Some((_, rest)) = trimmed.split_once('@') {
        rest.split_once(':').map(|(_, path)| path)
    } else {
        return true;
    };
    let Some(path) = after_host else {
        return true;
    };
    let mut segments = path.rsplit('/');
    let (Some(last), Some(before)) = (segments.next(), segments.next()) else {
        // A host and one segment names no owner, so it identifies nobody.
        return true;
    };
    before == owner && last == name
}

/// One `[[enforce]]` entry, as written.
#[derive(Debug, Deserialize)]
struct Claim {
    principle: Option<String>,
    rule: Option<String>,
    /// Refused rather than ignored. `tier` said which namespace `rule` resolved
    /// in, back when the seams were separate repositories. Ignoring a leftover
    /// one silently reinterprets the claim; failing it as a false claim sends
    /// the author looking for a rule that is present.
    #[serde(default)]
    tier: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Declaration {
    #[serde(default)]
    enforce: Vec<Claim>,
}

/// Which seams of `uphold` this repository installs.
///
/// Two answers and not one. A repository-wide "uphold runs here" let every rule
/// in the policy resolve against it, so one that pinned `uphold-scan` and no
/// guard id reconciled a claim on a `pre-push` guard whose stage nothing
/// installed. What is returned is what was installed: the file scan, and the
/// set of git stages some pinned id actually runs.
///
/// Both runners are read and unioned rather than the first one winning. A
/// repository may drive the fast stages from pre-commit and the slow ones from
/// lefthook, and either file alone understates it.
#[derive(Debug, Default)]
pub(crate) struct Installed {
    pub scan: bool,
    pub stages: BTreeSet<String>,
    /// How it was established, so a reconcile that passes does not pass for a
    /// reason the reader cannot see.
    pub how: Vec<String>,
    /// Seams that could not be read. Never counted as absent: a rule missing
    /// from what could be read is not a missing rule, which is exit 2 and not
    /// exit 1. See the `explicit-unknown` record.
    pub unreadable: Vec<String>,
    /// The `local` tier: every hook id installed here from any repository, plus
    /// every lefthook command name, each with the stages it runs at. A claim
    /// may name a formatter, a linter, or a hook this repository wrote, and
    /// those are rules that fire here. The stages are kept for the reason
    /// `stages` is: a hook moved from `pre-commit` to `manual` still exists,
    /// and fires only when someone runs it. [`UNDECLARED`] stands for a
    /// declaration that names no stage, which runs at the runner's default.
    pub local: LocalHooks,
    /// Whether a harness configuration tracked here runs `uphold hook`.
    pub hook: Harness,
    /// Whether a hook here runs the rules over a commit message (`scan --text`
    /// or `guard --text`), which is the `text` seam.
    pub text: bool,
    /// Hooks pinned at a stage where what they read cannot exist. See
    /// `misplaced_range_ids`.
    pub misplaced: Vec<String>,
}

impl Installed {
    fn nothing(&self) -> bool {
        !self.scan && self.stages.is_empty()
    }
}

/// The published ids, and which stage each one installs.
///
/// Read off this binary's own manifest at compile time rather than listed here.
/// A list here would be a literal describing a constant there, which is the
/// shape of the defect `_rule_stages` carries a paragraph about: the list was
/// short by one id and a claim on the rule it named reported enforcing nothing.
const MANIFEST: &str = include_str!("../.pre-commit-hooks.yaml");

#[derive(Debug, Deserialize)]
struct PublishedHook {
    id: String,
    #[serde(default)]
    entry: String,
    #[serde(default)]
    stages: Vec<String>,
}

/// `(ids that run the scan, stage -> the id that installs it)`.
fn published() -> Result<(BTreeSet<String>, BTreeMap<String, String>)> {
    let hooks: Vec<PublishedHook> = serde_saphyr::from_str(MANIFEST)
        .map_err(|error| Fatal::yaml(Path::new(".pre-commit-hooks.yaml"), &error))?;

    let mut scans = BTreeSet::new();
    let mut guards = BTreeMap::new();
    for hook in hooks {
        let entry = hook.entry.split_whitespace().collect::<Vec<_>>();
        match entry.as_slice() {
            // `uphold scan` over the tree. `--text` reads a message on stdin
            // and establishes nothing about the tree, so it is not the scan
            // seam a content rule runs at.
            [_, "scan", rest @ ..] if !rest.contains(&"--text") => {
                scans.insert(hook.id);
            }
            [_, "guard", ..] => {
                for stage in hook.stages {
                    guards.entry(stage).or_insert_with(|| hook.id.clone());
                }
            }
            _ => {}
        }
    }
    Ok((scans, guards))
}

/// The published ids that run the rules over a commit message: `uphold scan
/// --text` at commit-msg. The `text` seam a prose rule reaches, read off the
/// manifest for the reason [`published`] is.
fn published_text() -> Result<BTreeSet<String>> {
    let hooks: Vec<PublishedHook> = serde_saphyr::from_str(MANIFEST)
        .map_err(|error| Fatal::yaml(Path::new(".pre-commit-hooks.yaml"), &error))?;
    Ok(hooks
        .into_iter()
        .filter(|hook| {
            let words: Vec<&str> = hook.entry.split_whitespace().collect();
            matches!(words.as_slice(), [_, "scan" | "guard", rest @ ..] if rest.contains(&"--text"))
        })
        .map(|hook| hook.id)
        .collect())
}

#[derive(Debug, Deserialize)]
struct PreCommitConfig {
    #[serde(default)]
    repos: Option<Vec<PreCommitRepo>>,
    /// The stages a hook without its own `stages:` runs at.
    #[serde(default)]
    default_stages: Option<Vec<String>>,
}

/// A local hook declared with no stage: it runs at the runner's default, which
/// no file here states. Kept apart from every named stage so a hook moved from
/// the default to `manual` reads as a seam lost, not as one renamed.
const UNDECLARED: &str = "";

/// Each local hook id or lefthook command, and the stages it runs at.
type LocalHooks = BTreeMap<String, BTreeSet<String>>;

/// The local seam, and its prefix where it names stages.
const LOCAL_SEAM: &str = "a hook installed here";
const LOCAL_AT: &str = "a hook installed here at ";

/// pre-commit's legacy stage names, read as the git hook each one is.
fn stage_name(stage: &str) -> String {
    match stage {
        "commit" => "pre-commit",
        "push" => "pre-push",
        "merge-commit" => "pre-merge-commit",
        other => other,
    }
    .to_owned()
}

/// Union one runner's local hooks into another's, stage by stage.
fn merge_local(into: &mut LocalHooks, from: LocalHooks) {
    for (name, stages) in from {
        into.entry(name).or_default().extend(stages);
    }
}

/// The seams a local hook supplies: one naming its stages, and the bare one
/// where some declaration names none.
fn local_seams(stages: &BTreeSet<String>) -> Vec<String> {
    let named: Vec<&str> = stages
        .iter()
        .map(String::as_str)
        .filter(|stage| *stage != UNDECLARED)
        .collect();
    let mut seams = Vec::new();
    if !named.is_empty() {
        seams.push(format!("{LOCAL_AT}{}", named.join(", ")));
    }
    if stages.is_empty() || stages.contains(UNDECLARED) {
        seams.push(String::from(LOCAL_SEAM));
    }
    seams
}

#[derive(Debug, Deserialize)]
struct PreCommitRepo {
    // No `repo:` field. Which repository an id came from is deliberately not
    // consulted -- see `pinned_ids`. `repo: local` entries are read the same
    // way as any other, because a local hook is a rule that fires here and a
    // claim may name it.
    #[serde(default)]
    hooks: Vec<PinnedHook>,
}

#[derive(Debug, Deserialize)]
struct PinnedHook {
    #[serde(default)]
    id: String,
    /// The consumer's own `stages:`, where it overrides the manifest's.
    #[serde(default)]
    stages: Option<Vec<String>>,
}

/// The ids that read a pushed range, and the stage names under which one
/// exists. pre-commit still accepts `push` for `pre-push`.
const RANGE_IDS: &[&str] = &["uphold-supply-chain"];
const RANGE_STAGES: &[&str] = &["pre-push", "push"];

/// A range id pinned at a stage where no push range exists.
///
/// `uphold-supply-chain` reads the refs git hands a pre-push hook, and at any
/// other stage there are none, so every run there is exit 2 with the no-range
/// refusal. One consumer pinned it at `manual` for a weekly sweep and the job
/// was red for weeks with nothing surfacing it beyond a scheduled run nobody
/// read. Asked here, at the commit, because this is the reader that opens the
/// file the mistake is written in.
fn misplaced_range_ids(repos: &[PreCommitRepo]) -> Vec<String> {
    let mut found = Vec::new();
    for hook in repos.iter().flat_map(|entry| entry.hooks.iter()) {
        if !RANGE_IDS.contains(&hook.id.as_str()) {
            continue;
        }
        let Some(stages) = &hook.stages else {
            continue;
        };
        let without: Vec<&str> = stages
            .iter()
            .map(String::as_str)
            .filter(|stage| !RANGE_STAGES.contains(stage))
            .collect();
        if !without.is_empty() {
            found.push(format!(
                ".pre-commit-config.yaml runs `{}` at {}, where no push range exists, so \
                 every run there exits 2. The range id belongs at pre-push; the sweep for CI \
                 or a schedule is `uphold-supply-chain-all`",
                hook.id,
                without.join(", ")
            ));
        }
    }
    found
}

/// Every hook id a pre-commit config installs, from any repository.
///
/// By ID and not by repository url, which is the whole of what
/// `published_seams` is for. The predicate this replaced was a repository name,
/// and a consumer does not necessarily write one a matcher would recognise:
/// `scripts/consumer_check.sh` clones this repository to a temporary directory
/// and pins it by PATH, so the last segment of its `repo:` is `hooks`. Scoping
/// on the url told that consumer the seam supplying every guard was absent.
///
/// An id is specific enough on its own. `uphold-guard-push` is this binary's
/// name for this binary's stage, and the manifest is where the list comes from
/// so a new id cannot be published there and forgotten here.
///
/// The same set answers the `local` tier: a claim may name a formatter, a
/// linter, or a hook this repository wrote, and those are rules that fire here.
fn pinned_ids(root: &Path) -> Result<Option<(LocalHooks, Vec<String>)>> {
    let path = root.join(".pre-commit-config.yaml");
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| Fatal::at(&path, error))?;
    let config: PreCommitConfig =
        serde_saphyr::from_str(&text).map_err(|error| Fatal::yaml(&path, &error))?;
    let Some(repos) = config.repos else {
        return Err(Fatal::at(
            &path,
            "has no top-level `repos:` key, so which hooks it installs cannot be read. \
             Reporting no hooks would be an empty answer where the honest one is \
             could-not-look",
        ));
    };
    let misplaced = misplaced_range_ids(&repos);
    let default_stages = config.default_stages;
    let mut every = LocalHooks::new();
    for entry in repos {
        for hook in entry.hooks {
            // A range-only hook at no push stage cannot supply a claim. Filter
            // this declaration only: another declaration may install the same
            // id at a valid stage, or another runner may supply it independently.
            if RANGE_IDS.contains(&hook.id.as_str())
                && hook.stages.as_ref().is_some_and(|stages| {
                    !stages
                        .iter()
                        .any(|stage| RANGE_STAGES.contains(&stage.as_str()))
                })
            {
                continue;
            }
            let stages: BTreeSet<String> = hook
                .stages
                .as_ref()
                .or(default_stages.as_ref())
                .map_or_else(
                    || BTreeSet::from([String::from(UNDECLARED)]),
                    |stages| stages.iter().map(|stage| stage_name(stage)).collect(),
                );
            every.entry(hook.id).or_default().extend(stages);
        }
    }
    Ok(Some((every, misplaced)))
}

#[derive(Debug, Deserialize)]
struct LefthookConfig {
    #[serde(default)]
    remotes: Vec<LefthookRemote>,
    #[serde(flatten)]
    stages: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct LefthookRemote {
    #[serde(default)]
    git_url: String,
    #[serde(default)]
    configs: Vec<String>,
}

/// The git stages a lefthook config drives the binary at, directly.
///
/// Parsed rather than line-scanned. The Python read this with a regex over
/// indentation and a stack of enclosing keys, which accepted `configs:` -- the
/// key under `remotes:` that README.md tells every consumer to write -- as a
/// command name, so a claim naming a rule called `configs` reconciled green
/// against a file defining no such thing. A parser cannot make that mistake.
fn lefthook_seams(root: &Path, guards: &BTreeMap<String, String>) -> Result<Installed> {
    let mut found = Installed::default();
    let path = root.join("lefthook.yml");
    if !path.is_file() {
        return Ok(found);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| Fatal::at(&path, error))?;
    let config: LefthookConfig =
        serde_saphyr::from_str(&text).map_err(|error| Fatal::yaml(&path, &error))?;

    let mut direct = false;
    for (key, body) in &config.stages {
        // A git hook's stage is its own key. A NAMED GROUP's stage is written
        // in the command, because lefthook has no `manual` hook for a key to
        // be -- the sweep is `lefthook run <group>`, and reading only the keys
        // git knows left that seam unreachable in every lefthook consumer while
        // the command under it said `--stage manual` in plain sight. Every
        // other top-level key -- `remotes`, `colors` -- carries no `run:` at
        // all, so reaching them finds nothing rather than finding a stage.
        let hook_stage = guards.contains_key(key.as_str()).then(|| key.clone());
        for run in runs_in(body) {
            let words: Vec<&str> = run.split_whitespace().collect();
            // The subcommand, and the word before it. Matched on the
            // SUBCOMMAND and not the executable: this repository runs its own
            // binary out of the tree with `cargo run -- scan`, a consumer runs
            // `uphold scan` from PATH, and a third by absolute path. All three
            // are the same seam, and a pattern anchored on the program name
            // recognised only the middle one.
            let Some((before, subcommand)) = words.windows(2).find_map(|pair| match pair {
                [before, word @ ("scan" | "guard")] => Some((*before, *word)),
                _ => None,
            }) else {
                continue;
            };
            if !(before.ends_with("uphold") || before == "--") {
                continue;
            }
            direct = true;
            if words.contains(&"--text") {
                found.text = true;
            } else if subcommand == "scan" {
                found.scan = true;
            } else if subcommand == "guard" {
                // What the binary was TOLD, ahead of where it was written: the
                // stage is an argument, and the argument is what decides which
                // rules the run consults.
                let named = words
                    .iter()
                    .position(|word| *word == "--stage")
                    .and_then(|at| words.get(at + 1))
                    .map(|word| (*word).to_owned())
                    .filter(|word| guards.contains_key(word.as_str()));
                if let Some(stage) = named.or_else(|| hook_stage.clone()) {
                    found.stages.insert(stage);
                }
            }
        }
    }
    if direct {
        found.how.push(String::from("lefthook.yml runs the binary"));
    }

    let commands = lefthook_commands(&config, guards);
    if !commands.is_empty() {
        found.how.push(format!(
            "lefthook.yml defines {} command(s)",
            commands.len()
        ));
    }
    found.local = commands;

    // BOTH halves, in the SAME entry. Checked separately, either alone was
    // enough: a remote whose url merely resembled this repository, or one
    // pulling a file that happens to be called `hooks/lefthook.yml` out of
    // somebody else's. Either match granted every stage this manifest
    // publishes, because the branch it feeds assumes the remote IS this
    // repository's config -- so a fork, a mirror, or an unrelated project
    // following the same conventional filename was credited with running every
    // guard here.
    if config.remotes.iter().any(|remote| {
        names_this_repository(&remote.git_url)
            && remote
                .configs
                .iter()
                .any(|named| named.trim() == "hooks/lefthook.yml")
    }) {
        // The remote config is this repository's `hooks/lefthook.yml`, which
        // wires every stage the manifest publishes. Including it is the one
        // form that needs no per-stage reading.
        found.scan = true;
        // That file runs `scan --text` at commit-msg.
        found.text = true;
        found.stages.extend(guards.keys().cloned());
        found.how.push(String::from(
            "lefthook.yml includes this repository as a remote",
        ));
    }
    Ok(found)
}

/// The command names a lefthook config defines, and nothing else.
///
/// A command is a key under a stage's `commands:` mapping. The Python matched
/// on indentation with a stack of enclosing keys, which accepted `configs:` --
/// the key under `remotes:` that README.md tells every consumer to write
/// verbatim -- as a command named `configs`, so a claim naming that rule
/// reconciled green against a file that defines no such thing. Reading the
/// mapping cannot make that mistake, because `configs` is not under a stage.
fn lefthook_commands(config: &LefthookConfig, guards: &BTreeMap<String, String>) -> LocalHooks {
    let mut names = LocalHooks::new();
    for (stage, body) in &config.stages {
        if !guards.contains_key(stage.as_str()) {
            continue;
        }
        let Some(commands) = body.get("commands").and_then(|value| value.as_object()) else {
            continue;
        };
        for key in commands.keys() {
            names.entry(key.clone()).or_default().insert(stage.clone());
        }
    }
    names
}

/// Every `run:` string under a lefthook stage, at any nesting.
fn runs_in(value: &serde_json::Value) -> Vec<String> {
    let mut found = Vec::new();
    match value {
        serde_json::Value::Object(mapping) => {
            for (key, nested) in mapping {
                if key == "run" {
                    if let Some(text) = nested.as_str() {
                        found.push(text.to_owned());
                    }
                } else {
                    found.extend(runs_in(nested));
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                found.extend(runs_in(item));
            }
        }
        _ => {}
    }
    found
}

pub(crate) fn installed(root: &Path) -> Result<Installed> {
    let (scans, guards) = published()?;
    let texts = published_text()?;
    let mut found = Installed::default();

    match pinned_ids(root) {
        Ok(Some((ids, misplaced))) => {
            found.misplaced = misplaced;
            found.scan = ids.keys().any(|id| scans.contains(id));
            found.text = ids.keys().any(|id| texts.contains(id));
            for (stage, hook) in &guards {
                if ids.contains_key(hook) {
                    found.stages.insert(stage.clone());
                }
            }
            let mut named: Vec<String> = ids
                .keys()
                .filter(|id| scans.contains(*id) || guards.values().any(|hook| hook == *id))
                .cloned()
                .collect();
            named.sort_unstable();
            merge_local(&mut found.local, ids);
            if !named.is_empty() {
                found
                    .how
                    .push(format!(".pre-commit-config.yaml pins {}", named.join(", ")));
            }
        }
        Ok(None) => {}
        // Present and unreadable is not absent. A config this cannot parse is
        // exactly where the missing seam might be.
        Err(error) => found.unreadable.push(error.to_string()),
    }

    match lefthook_seams(root, &guards) {
        Ok(lefthook) => {
            found.scan = found.scan || lefthook.scan;
            found.text = found.text || lefthook.text;
            found.stages.extend(lefthook.stages);
            found.how.extend(lefthook.how);
            merge_local(&mut found.local, lefthook.local);
        }
        Err(error) => found.unreadable.push(error.to_string()),
    }

    for name in HARNESS_SETTINGS {
        match harness_hook(root, name) {
            Ok(Harness { any: false, .. }) => {}
            Ok(harness) => {
                found.hook.any = true;
                found.hook.shell |= harness.shell;
                found.how.push(format!("{name} runs `uphold hook`"));
            }
            Err(error) => found.unreadable.push(error.to_string()),
        }
    }

    if found.nothing() && found.how.is_empty() {
        found.how.push(String::from(
            "no runner configuration here runs `uphold scan` or `uphold guard`",
        ));
    }
    Ok(found)
}

/// The harness settings a repository tracks, which register `uphold hook`
/// for every session started in it.
///
/// `.claude/settings.json` and not `settings.local.json`: the local file is
/// untracked by the harness's own convention, so it says what one machine does
/// and not what this repository asks of every checkout.
const HARNESS_SETTINGS: &[&str] = &[
    ".claude/settings.json",
    ".codex/hooks.json",
    ".codex/config.toml",
];

/// What harness settings run `uphold hook` on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Harness {
    /// On some call.
    pub any: bool,
    /// On the harness's shell calls, which a matcher for one server's tools
    /// does not reach.
    pub shell: bool,
}

/// Whether a harness's matcher sends its shell tool, `Bash`, to the hook.
///
/// None, empty and `*` match every tool. One made of name characters and `|`
/// is a list of exact names, and any other is a regular expression: the
/// reading Claude Code documents, which is why `mcp__github` matches nothing.
fn matches_the_shell(matcher: Option<&str>) -> bool {
    const SHELL: &str = "Bash";
    match matcher {
        None | Some("" | "*") => true,
        Some(names)
            if names
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '|')) =>
        {
            names.split('|').any(|name| name == SHELL)
        }
        Some(pattern) => regex::Regex::new(pattern).is_ok_and(|regex| regex.is_match(SHELL)),
    }
}

/// Whether a repository's harness settings file runs `uphold hook`, and
/// whether on its shell calls.
///
/// Every string under `hooks` is looked at rather than one path into it:
/// the harness nests a command under an event, a matcher and a list. JSON and
/// TOML are decoded into the same value so both use one command matcher.
/// The caller reads every source even after finding a hook, because one valid
/// source must not hide an unreadable later source.
fn harness_hook(root: &Path, name: &str) -> Result<Harness> {
    fn runs_hook(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(text) => text.split([';', '&', '|']).any(|command| {
                let mut words = command.split_whitespace();
                words
                    .next()
                    .is_some_and(|program| program.rsplit('/').next() == Some("uphold"))
                    && words.next() == Some("hook")
            }),
            serde_json::Value::Array(items) => items.iter().any(runs_hook),
            serde_json::Value::Object(fields) => fields.values().any(runs_hook),
            _ => false,
        }
    }
    let path = root.join(name);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Harness::default());
        }
        Err(error) => return Err(Fatal::at(&path, error)),
    };
    let document: serde_json::Value = if path.extension().is_some_and(|ext| ext == "toml") {
        toml::from_str(&text).map_err(|error| Fatal::at(&path, error))?
    } else {
        serde_json::from_str(&text).map_err(|error| Fatal::at(&path, error))?
    };
    Ok(Harness {
        any: document.get("hooks").is_some_and(runs_hook),
        shell: document
            .pointer("/hooks/PreToolUse")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|groups| {
                groups.iter().any(|group| {
                    matches_the_shell(group.get("matcher").and_then(serde_json::Value::as_str))
                        && runs_hook(group)
                })
            }),
    })
}

/// Which seams supply each resolved rule, and what could not be established.
///
/// `Rule::seams` is the loader's answer to where a rule runs; this asks whether
/// that place is installed here, by the standard every seam is held to: what
/// this repository's own configuration declares. A pinned hook id counts
/// without asking whether `pre-commit install` was run, and a `[[shim]]` table
/// for the command a rule names counts without asking whether the link is on
/// PATH. Neither is written in any file this reads, and holding one seam to a
/// stricter standard than the others made every shim-only rule unclaimable.
/// The hook counts where a tracked harness settings file runs `uphold hook`.
pub(crate) fn suppliers(policy: &Policy, installed: &Installed) -> Supply {
    let mut supplied: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unestablished: Vec<String> = Vec::new();

    for (name, stages) in &installed.local {
        supplied
            .entry(name.clone())
            .or_default()
            .extend(local_seams(stages));
    }

    for rule in &policy.rules {
        let mut by: Vec<String> = Vec::new();
        for seam in rule.seams() {
            match seam {
                "scan" if installed.scan => by.push(String::from("uphold scan")),
                "scan" => unestablished.push(format!("{} (file scan)", rule.id)),
                "guard" => {
                    let live: Vec<&str> = rule
                        .hooks()
                        .iter()
                        .filter(|hook| installed.stages.contains(*hook))
                        .map(String::as_str)
                        .collect();
                    if live.is_empty() {
                        unestablished.push(format!("{} ({})", rule.id, rule.hooks().join(", ")));
                    } else {
                        by.push(format!("{GUARD_SEAM}{}", live.join(", ")));
                    }
                }
                "shim" => {
                    let declared: Vec<&str> = rule
                        .command
                        .iter()
                        .flat_map(|where_| where_.before.iter())
                        .filter_map(|line| line.split_whitespace().next())
                        .filter(|name| {
                            policy
                                .shims
                                .iter()
                                .any(|shim| shim.command == *name && shim.feeds(rule))
                        })
                        .collect::<BTreeSet<&str>>()
                        .into_iter()
                        .collect();
                    if declared.is_empty() {
                        unestablished.push(format!(
                            "{} (stands in front of a command, and no `[[shim]]` hands it a \
                             subject)",
                            rule.id
                        ));
                    } else {
                        by.push(format!("the `{}` shim", declared.join("`, `")));
                    }
                }
                "text" if installed.text => by.push(String::from("uphold scan --text")),
                "text" => unestablished.push(format!("{} (--text over a commit message)", rule.id)),
                "hook" => {
                    let shell = rule.judges_shell_commands() && asked_about_shell(policy, rule);
                    if (installed.hook.any && rule.judges_tool_calls())
                        || (installed.hook.shell && shell)
                    {
                        by.push(String::from("uphold hook"));
                    } else if rule.judges_tool_calls() {
                        unestablished.push(format!("{} (harness hook)", rule.id));
                    } else if shell {
                        unestablished.push(format!("{} (harness hook on `Bash`)", rule.id));
                    }
                }
                // `guard-text` among them: `Installed::text` is one answer for
                // both `--text` commands, so crediting it would say `guard
                // --text` runs where only `scan --text` does.
                _ => {}
            }
        }
        if !by.is_empty() {
            supplied.entry(rule.id.clone()).or_default().extend(by);
        }
    }
    Supply {
        supplied,
        unestablished,
    }
}

/// Whether the hook asks `rule` about some command it names. It asks only where
/// no destination has to be read first: see `shim::applies_everywhere`.
fn asked_about_shell(policy: &Policy, rule: &crate::config::Rule) -> bool {
    rule.command
        .iter()
        .flat_map(|where_| where_.before.iter())
        .filter_map(|line| line.split_whitespace().next())
        .any(|name| {
            let shim = policy.shims.iter().find(|shim| shim.command == name);
            crate::shim::applies_everywhere(rule, shim)
        })
}

pub(crate) struct Supply {
    pub supplied: BTreeMap<String, Vec<String>>,
    pub unestablished: Vec<String>,
}

/// The versioned machine contract, independent of the human report's wording.
#[derive(Debug, Serialize)]
pub(crate) struct Report {
    schema_version: u8,
    pub(crate) verdict: Verdict,
    pub(crate) claims: Vec<EvaluatedClaim>,
    violations: Vec<String>,
    unavailable: Vec<String>,
    notes: Vec<String>,
    /// The policy's `[decide]`, as written, so the review of what a
    /// repository rules by is this one report.
    decide: Decide,
    #[serde(skip)]
    misplaced_count: usize,
    /// How many of `violations`, at the end, are refusals of `[decide]`.
    #[serde(skip)]
    decide_count: usize,
    #[serde(skip)]
    fatal: Option<String>,
}

/// The machine report names the same outcome that determines the process status.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Clean,
    Violations,
    CouldNotLook,
}

impl Verdict {
    const fn exit(self) -> Exit {
        match self {
            Self::Clean => Exit::Clean,
            Self::Violations => Exit::Violations,
            Self::CouldNotLook => Exit::Broken,
        }
    }
}

/// A declaration entry retains its individual result and supplying seams, so a
/// refused or incomplete report can still identify the claims that held.
#[derive(Debug, Serialize)]
pub(crate) struct EvaluatedClaim {
    pub(crate) principle: String,
    pub(crate) rule: String,
    status: ClaimStatus,
    suppliers: Vec<Supplier>,
    /// Independent observations; these never change the installation verdict.
    behavior: Vec<crate::probe::Evidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ClaimStatus {
    Reconciled,
    Refused,
    Unavailable,
}

#[derive(Debug, Serialize)]
struct Supplier {
    component: &'static str,
    seam: String,
}

/// `uphold check`, its JSON form, and the separate coverage report.
pub(crate) fn run(
    root: &Path,
    policy: &Policy,
    coverage: bool,
    json: bool,
    probe_revision: Option<Result<String>>,
    base: Option<(&Path, &Policy)>,
) -> Result<Exit> {
    let path = root.join(DECLARATION);
    if !path.is_file() {
        return Err(Fatal::new(format!(
            "{DECLARATION} not found under {}. Create one with: \
             uphold_check.py --init > {DECLARATION}",
            root.display()
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|error| Fatal::at(&path, error))?;
    let declaration: Declaration =
        toml::from_str(&text).map_err(|error| Fatal::at(&path, error))?;
    let installed = installed(root)?;
    let supply = suppliers(policy, &installed);
    if coverage {
        return report_coverage(policy, &declaration, &installed, &supply);
    }
    let mut report = evaluate(&path, &declaration, &installed, &supply)?;
    if let Some((base_root, base_policy)) = base {
        kept_from_base(&mut report, base_root, base_policy);
    }
    decided(&mut report, root, &policy.decide)?;
    let measured = probe_revision
        .map(|revision| revision.and_then(|revision| crate::probe::measure(root, &revision)));
    for claim in &mut report.claims {
        let (outcome, detail) = match &measured {
            None => ("not_requested", "no behavioral probe requested".to_owned()),
            Some(Err(error)) => ("unread", error.to_string()),
            Some(Ok(_)) => (
                "no_matching_probe",
                "no qualifying probe ran for this rule".to_owned(),
            ),
        };
        if let Some(Ok(evidence)) = &measured {
            claim.behavior.extend(
                evidence
                    .iter()
                    .filter(|item| item.rule == claim.rule)
                    .cloned(),
            );
        }
        // A wrapper hook's probe cannot certify the engine's separate rule,
        // even when both happen to use the same identifier.
        if claim.behavior.is_empty()
            || claim
                .suppliers
                .iter()
                .any(|supplier| supplier.component == "uphold")
        {
            claim.behavior.push(crate::probe::Evidence::unmeasured(
                &claim.rule,
                outcome,
                detail,
            ));
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|error| Fatal::new(error.to_string()))?
        );
        Ok(report.verdict.exit())
    } else {
        report_human(&report)
    }
}

fn validate_claim<'a>(path: &Path, index: usize, claim: &'a Claim) -> Result<(&'a str, &'a str)> {
    let at = format!("enforce[{index}]");
    if claim.tier.is_some() {
        return Err(Fatal::at(
            path,
            format!(
                "{at} carries a `tier`. The field is gone: a rule id resolves across \
             every seam at once, so a claim naming one no longer has to say which. \
             Drop the line."
            ),
        ));
    }
    let (Some(principle), Some(rule)) = (claim.principle.as_deref(), claim.rule.as_deref()) else {
        return Err(Fatal::at(
            path,
            format!("{at}: `principle` and `rule` are both required"),
        ));
    };
    if principle.trim().is_empty() || rule.trim().is_empty() {
        return Err(Fatal::at(
            path,
            format!("{at}: `principle` and `rule` must not be blank"),
        ));
    }
    Ok((principle, rule))
}

fn assess_claim(
    index: usize,
    principle: &str,
    rule: &str,
    supplied: bool,
    unreadable: &[String],
) -> Result<(ClaimStatus, Option<String>)> {
    let at = format!("enforce[{index}]");
    let Some(record) = catalog::get(principle)? else {
        return Ok((
            ClaimStatus::Refused,
            Some(format!(
                "{at}: {}",
                catalog::unknown(principle, catalog::ids()?.len())
            )),
        ));
    };
    if record.deprecated() {
        return Ok((
            ClaimStatus::Refused,
            Some(format!(
                "{at}: {principle:?} is deprecated; the catalog keeps it for redirects only"
            )),
        ));
    }
    if record.refuses_automation() {
        return Ok((
            ClaimStatus::Refused,
            Some(format!(
                "{at}: the {principle:?} record says enforcement.automatable = \"no\"; \
             no rule can be claimed to enforce it"
            )),
        ));
    }
    if supplied {
        return Ok((ClaimStatus::Reconciled, None));
    }
    // A rule absent from an unreadable configuration is unknown, not false.
    if !unreadable.is_empty() {
        return Ok((
            ClaimStatus::Unavailable,
            Some(format!(
                "{at}: no rule {rule:?} in what could be read, and {} \
             could not be read; cannot tell whether the claim holds",
                unreadable.join("; ")
            )),
        ));
    }
    let mut failure = format!("{at}: {principle:?} claims {rule:?}, which no seam here supplies");
    if let Some((_, went)) = REMOVED.iter().find(|(id, _)| *id == rule) {
        failure.push_str("; ");
        failure.push_str(went);
    }
    Ok((ClaimStatus::Refused, Some(failure)))
}

fn evaluate(
    path: &Path,
    declaration: &Declaration,
    installed: &Installed,
    supply: &Supply,
) -> Result<Report> {
    // Invalid declarations are pre-evaluation failures: neither renderer emits a report.
    let claims = declaration
        .enforce
        .iter()
        .enumerate()
        .map(|(index, claim)| validate_claim(path, index, claim))
        .collect::<Result<Vec<_>>>()?;
    let mut report = Report {
        schema_version: 1,
        verdict: Verdict::Clean,
        claims: Vec::new(),
        violations: installed.misplaced.clone(),
        unavailable: installed.unreadable.clone(),
        notes: installed.how.clone(),
        decide: Decide::default(),
        misplaced_count: installed.misplaced.len(),
        decide_count: 0,
        fatal: None,
    };
    for (index, (principle, rule)) in claims.into_iter().enumerate() {
        let by = supply.supplied.get(rule);
        let (status, diagnostic) =
            assess_claim(index, principle, rule, by.is_some(), &installed.unreadable)?;
        // Reconciled, and said where: a hook that runs at no git stage fires
        // only when someone runs it, which the claim's reader should not have
        // to infer from a stage name.
        if status == ClaimStatus::Reconciled
            && by.is_some_and(|seams| seams.iter().all(|seam| seam.starts_with(LOCAL_SEAM)))
            && installed.local.get(rule).is_some_and(|stages| {
                !stages.is_empty() && stages.iter().all(|stage| stage == "manual")
            })
        {
            report.notes.push(format!(
                "{rule} runs only at manual, which no git hook runs: {principle:?} is \
                 enforced when someone runs it"
            ));
        }
        if let Some(diagnostic) = diagnostic {
            if status == ClaimStatus::Unavailable {
                if report.fatal.is_none() {
                    report.fatal = Some(diagnostic.clone());
                }
                report.unavailable.push(diagnostic);
            } else {
                report.violations.push(diagnostic);
            }
        }
        report.claims.push(EvaluatedClaim {
            principle: principle.to_owned(),
            rule: rule.to_owned(),
            status,
            behavior: Vec::new(),
            suppliers: if status == ClaimStatus::Reconciled {
                by.into_iter()
                    .flatten()
                    .map(|seam| Supplier {
                        component: if seam.starts_with(LOCAL_SEAM) {
                            "local"
                        } else {
                            "uphold"
                        },
                        seam: seam.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
        });
    }
    settle(&mut report);
    Ok(report)
}

const GUARD_SEAM: &str = "uphold guard at ";

/// One seam per stage. A guard's seam names every stage its rule fires at,
/// `uphold guard at pre-commit, pre-push`, and two claims may split those
/// stages between them; compared whole, the split would read as a seam lost.
/// A local hook's seam, `a hook installed here at pre-commit, pre-push`, is
/// split the same way.
fn single_seams(seam: &str) -> Vec<String> {
    for prefix in [GUARD_SEAM, LOCAL_AT] {
        if let Some(stages) = seam.strip_prefix(prefix) {
            return stages
                .split(", ")
                .map(|stage| format!("{prefix}{stage}"))
                .collect();
        }
    }
    vec![seam.to_owned()]
}

/// What each principle is enforced by, over the claims that reconciled.
fn enforced_by(report: &Report) -> BTreeMap<&str, BTreeSet<String>> {
    let mut by: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for claim in &report.claims {
        if claim.status == ClaimStatus::Reconciled {
            by.entry(claim.principle.as_str()).or_default().extend(
                claim
                    .suppliers
                    .iter()
                    .flat_map(|supplier| single_seams(&supplier.seam)),
            );
        }
    }
    by
}

/// `--base`: refuse a claim the base enforced and this tree no longer does.
///
/// The rules a change is judged by come from its base, so a change cannot
/// loosen them. The claims are different: each is a statement about the tree,
/// and the reconcile above already verified this tree's against this tree. So
/// a change may say a principle is now enforced by another rule -- a renamed
/// hook, a moved check -- and be believed exactly as far as the reconcile
/// believes it. What it may not do is stop enforcing one. Every principle that
/// reconciled at the base must reconcile here, at every seam it was enforced
/// at there; a principle moved from a pre-push guard to the manual stage is a
/// weaker claim and is refused like a dropped one.
///
/// Compared by principle and seam and never by rule id: the rule id is the
/// part a rename changes. A base that cannot be evaluated is "could not look",
/// never "nothing to keep".
fn kept_from_base(report: &mut Report, base_root: &Path, base_policy: &Policy) {
    let base = match base_report(base_root, base_policy) {
        Ok(Some(base)) => base,
        Ok(None) => {
            report.notes.push(format!(
                "the base at {} declares no claims, so there is nothing to keep",
                base_root.display()
            ));
            return;
        }
        Err(error) => {
            // Fatal, not one more unavailable line: a refusal found here would
            // otherwise outrank it and exit 1, and a caller reading 1 takes the
            // comparison as done.
            let unknown = format!(
                "the base at {} could not be evaluated, so what it enforced is unknown: {error}",
                base_root.display()
            );
            report.unavailable.push(unknown.clone());
            if report.fatal.is_none() {
                report.fatal = Some(unknown);
            }
            settle(report);
            return;
        }
    };
    let here = enforced_by(report);
    let mut refused = Vec::new();
    for (principle, seams) in enforced_by(&base) {
        let Some(kept) = here.get(principle) else {
            refused.push(format!(
                "{principle:?} was enforced at the base by {}; no claim here keeps it. \
                 A change may move a claim to another rule, not drop it",
                seams
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            continue;
        };
        for seam in seams.difference(kept) {
            refused.push(format!(
                "{principle:?} was enforced at the base by {seam}, and nothing here enforces it there"
            ));
        }
    }
    if refused.is_empty() {
        report.notes.push(format!(
            "every principle the base at {} enforced is still enforced here, at the same seams",
            base_root.display()
        ));
    }
    report.violations.extend(refused);
    settle(report);
}

/// The base's own reconcile, or `None` when it declares nothing.
fn base_report(root: &Path, policy: &Policy) -> Result<Option<Report>> {
    let path = root.join(DECLARATION);
    // Absent is "declares nothing". Anything else at that path -- a directory,
    // a dangling link -- is read and fails as unreadable, never as absent.
    if path.symlink_metadata().is_err() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| Fatal::at(&path, error))?;
    let declaration: Declaration =
        toml::from_str(&text).map_err(|error| Fatal::at(&path, error))?;
    let installed = installed(root)?;
    let supply = suppliers(policy, &installed);
    let report = evaluate(&path, &declaration, &installed, &supply)?;
    // A base whose own reconcile could not look cannot say what it enforced.
    if let Some(fatal) = report.fatal {
        return Err(Fatal::new(fatal));
    }
    if !report.unavailable.is_empty() {
        return Err(Fatal::new(report.unavailable.join("; ")));
    }
    Ok(Some(report))
}

/// The verdict from what was found. An indeterminate claim stops the run;
/// otherwise a found violation outranks an unread runner configuration.
const fn settle(report: &mut Report) {
    let exit = if report.fatal.is_some() {
        Exit::Broken
    } else {
        verdict(report.violations.len(), report.unavailable.len())
    };
    report.verdict = match exit {
        Exit::Clean => Verdict::Clean,
        Exit::Violations => Verdict::Violations,
        Exit::Broken => Verdict::CouldNotLook,
    };
}

fn report_human(report: &Report) -> Result<Exit> {
    if let Some(fatal) = &report.fatal {
        return Err(Fatal::new(fatal.clone()));
    }
    if report.misplaced_count > 0 {
        eprintln!("hook configuration refused:");
        for misplaced in report.violations.iter().take(report.misplaced_count) {
            eprintln!("- {misplaced}");
        }
    }
    let claims_end = report.violations.len().saturating_sub(report.decide_count);
    if claims_end > report.misplaced_count {
        eprintln!("enforcement claims refused ({DECLARATION}):");
        for failure in report
            .violations
            .iter()
            .take(claims_end)
            .skip(report.misplaced_count)
        {
            eprintln!("- {failure}");
        }
    }
    if report.decide_count > 0 {
        eprintln!("design rulings refused ([decide]):");
        for failure in report.violations.iter().skip(claims_end) {
            eprintln!("- {failure}");
        }
    }
    if !report.violations.is_empty() {
        return Ok(Exit::Violations);
    }
    if !report.unavailable.is_empty() {
        return Err(Fatal::new(format!(
            "runner configuration could not be read: {}",
            report.unavailable.join("; ")
        )));
    }
    println!("reconciled {} enforcement claims:", report.claims.len());
    for claim in &report.claims {
        println!(
            "  {} <- {}  enforced by {}",
            claim.principle,
            claim.rule,
            claim
                .suppliers
                .iter()
                .map(|supplier| supplier.seam.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for claim in &report.claims {
        for evidence in &claim.behavior {
            let manager = evidence
                .manager
                .as_ref()
                .map_or(String::new(), |manager| format!(" ({manager})"));
            println!(
                "  behavior  {}{manager}: {} [{}] — {}",
                claim.rule, evidence.state, evidence.outcome, evidence.detail
            );
        }
    }
    for note in &report.notes {
        println!("  note  {note}");
    }
    if !report.decide.adopt.is_empty() {
        println!(
            "adopted {} record(s) for design rulings ([decide]):",
            report.decide.adopt.len()
        );
        for entry in &report.decide.adopt {
            match entry.why() {
                Some(why) => println!("  {}: {why}", entry.id()),
                None => println!("  {}", entry.id()),
            }
        }
        for order in &report.decide.order {
            println!(
                "  order  {} over {}: {}",
                order.prefer, order.over, order.why
            );
        }
    }
    if let Some(specification) = &report.decide.specification {
        match &specification.repository {
            Some(repository) => println!(
                "specification for design rulings ([decide.specification]): {} in {repository}, \
                 at its latest tag",
                specification.path
            ),
            None => println!(
                "specification for design rulings ([decide.specification]): {}",
                specification.path
            ),
        }
    }
    Ok(report.verdict.exit())
}

/// The record field an adoption's `why` repeats verbatim, if any: the
/// catalog's text in a second place, which drifts from it and says nothing
/// about why this repository adopted the record.
fn copied_field(entry: &Adopt, record: &catalog::Record) -> Option<&'static str> {
    let why = entry.why()?.trim();
    [("summary", &record.summary), ("claim", &record.claim)]
        .into_iter()
        .find(|(_, text)| text.trim() == why)
        .map(|(field, _)| field)
}

/// Hold `[decide]` to the catalog this binary carries, into `report`.
///
/// Every id must be a live record, no adoption's `why` may copy the record's
/// text, every adopted pair that one names in
/// `conflicts_with` must carry exactly one order, and every order must be over
/// such a pair. An adopted conflict with no order is two answers to one
/// question, which is the thing an order exists to remove; an order over
/// records that do not conflict, or that this repository does not adopt,
/// decides nothing and reads as though it did. A specification declared in
/// this repository must exist: a ruling told to read it and finding nothing
/// would rule as though none were declared.
fn decided(report: &mut Report, root: &Path, decide: &Decide) -> Result<()> {
    let mut failures = Vec::new();
    if let Some(specification) = &decide.specification
        && specification.repository.is_none()
        && !root.join(specification.path.trim()).exists()
    {
        failures.push(format!(
            "specification: {:?} does not exist in this repository. Name the file or \
             directory the specification lives in, or remove [decide.specification]",
            specification.path
        ));
    }
    let known = catalog::ids()?.len();
    let mut adopted: BTreeMap<&str, &catalog::Record> = BTreeMap::new();
    for entry in &decide.adopt {
        let id = entry.id();
        match catalog::get(id)? {
            None => failures.push(format!("adopt: {}", catalog::unknown(id, known))),
            Some(record) if record.deprecated() => failures.push(format!(
                "adopt: {id:?} is deprecated; the catalog keeps it for redirects only"
            )),
            Some(record) => {
                if let Some(copied) = copied_field(entry, record) {
                    failures.push(format!(
                        "adopt: {id:?} has a `why` that is the record's `{copied}`. The \
                         catalog already says what the record holds; `why` says why this \
                         repository adopts it"
                    ));
                }
                adopted.insert(id, record);
            }
        }
    }
    let conflicts: BTreeSet<(&str, &str)> = adopted
        .iter()
        .flat_map(|(id, record)| {
            record
                .conflicts_with
                .iter()
                .filter(|other| adopted.contains_key(other.as_str()))
                .map(move |other| pair(id, other))
        })
        .collect();
    let mut ordered: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (index, order) in decide.order.iter().enumerate() {
        let at = format!("order[{index}] ({} over {})", order.prefer, order.over);
        let unadopted: Vec<&str> = [order.prefer.as_str(), order.over.as_str()]
            .into_iter()
            .filter(|id| !adopted.contains_key(id))
            .collect();
        if !unadopted.is_empty() {
            failures.push(format!(
                "{at}: orders {}, which this repository does not adopt",
                unadopted.join(" and ")
            ));
            continue;
        }
        let key = pair(&order.prefer, &order.over);
        if !conflicts.contains(&key) {
            failures.push(format!(
                "{at}: the two records do not name each other in conflicts_with, so there \
                 is no conflict for an order to settle"
            ));
            continue;
        }
        if let Some(first) = ordered.insert(key, index) {
            failures.push(format!(
                "{at}: order[{first}] already orders this pair; one pair takes one order"
            ));
        }
    }
    for (left, right) in &conflicts {
        if !ordered.contains_key(&(*left, *right)) {
            failures.push(format!(
                "{left} and {right} are both adopted and conflict, and no [[decide.order]] \
                 says which this repository prefers. Add one with prefer, over and why"
            ));
        }
    }
    report.decide = decide.clone();
    report.decide_count = failures.len();
    report.violations.extend(failures);
    if report.fatal.is_none() {
        report.verdict = match verdict(report.violations.len(), report.unavailable.len()) {
            Exit::Clean => Verdict::Clean,
            Exit::Violations => Verdict::Violations,
            Exit::Broken => Verdict::CouldNotLook,
        };
    }
    Ok(())
}

/// A conflict's two ends in one order, since `conflicts_with` is symmetric.
fn pair<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

/// The denominator the reconcile cannot see: rules that run and claim nothing.
///
/// It reports and does not refuse. A mode that failed a build over an unclaimed
/// rule would be paid for in claims written to silence it, and deciding which
/// principle a rule serves is a judgment. Exit 2 only where something could not
/// be read, because a coverage number computed over a seam nobody could inspect
/// means less than it looks like it means.
fn report_coverage(
    policy: &Policy,
    declaration: &Declaration,
    installed: &Installed,
    supply: &Supply,
) -> Result<Exit> {
    let mut claims: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for claim in &declaration.enforce {
        if let (Some(principle), Some(rule)) = (claim.principle.as_deref(), claim.rule.as_deref()) {
            claims.entry(rule).or_default().push(principle);
        }
    }

    let mut lines: Vec<String> = Vec::new();

    // The engine's own rules, and how many of them a claim names.
    let mut carrying = 0_usize;
    let mut unclaimed: Vec<&str> = Vec::new();
    for rule in &policy.rules {
        if !supply.supplied.contains_key(&rule.id) {
            continue;
        }
        match claims.get(rule.id.as_str()) {
            Some(principles) => {
                carrying += 1;
                for principle in principles {
                    lines.push(format!("  {} -> {principle}", rule.id));
                }
            }
            None => unclaimed.push(&rule.id),
        }
    }
    let supplied = carrying + unclaimed.len();
    println!("uphold: {carrying} of {supplied} rules carry a principle");
    for line in &lines {
        println!("{line}");
    }
    for rule in &unclaimed {
        println!("  unclaimed  {rule}");
    }

    // The local tier: hooks and commands this repository installs, which a
    // claim may name and the engine does not own. `?` and not 0 where it could
    // not be read -- a hole reported as zero reads as coverage nobody measured.
    if installed.unreadable.is_empty() {
        let claimed_local = installed
            .local
            .keys()
            .filter(|name| claims.contains_key(name.as_str()))
            .count();
        println!(
            "local: {claimed_local} of {} rules carry a principle",
            installed.local.len()
        );
        for name in installed.local.keys() {
            if !claims.contains_key(name.as_str()) {
                println!("  unclaimed  {name}");
            }
        }
    } else {
        println!("local: 0 of ? rules carry a principle");
        for note in &installed.unreadable {
            println!("  could not look  {note}");
        }
    }

    for note in &installed.how {
        println!("  note  {note}");
    }

    // Claims naming a rule nothing here supplies. Reported, not refused --
    // `uphold check` is where that is a failure.
    let orphans: Vec<&str> = claims
        .keys()
        .filter(|rule| !supply.supplied.contains_key(**rule))
        .copied()
        .collect();
    if !orphans.is_empty() {
        println!(
            "  claimed but supplied by nothing here: {}",
            orphans.join(", ")
        );
    }
    if !supply.unestablished.is_empty() {
        println!(
            "  declared, but no runner configuration here installs the seam it fires at: {}",
            supply.unestablished.join(", ")
        );
    }

    // The one number a reader takes away, computed from what a seam SUPPLIES
    // and not from what the declaration says. Counting the claims instead
    // reported a record as claimed by a rule here two lines under the line
    // saying that rule is supplied by nothing.
    let claimable = catalog::claimable_ids()?;
    let held: BTreeSet<&str> = declaration
        .enforce
        .iter()
        .filter(|claim| {
            claim
                .rule
                .as_deref()
                .is_some_and(|rule| supply.supplied.contains_key(rule))
        })
        .filter_map(|claim| claim.principle.as_deref())
        .collect();
    let counted = claimable.iter().filter(|id| held.contains(**id)).count();
    println!(
        "records: {counted} of {} claimable records are claimed by a rule here",
        claimable.len()
    );

    // Nothing here refuses -- see the docstring -- so the only question left is
    // whether every seam could be read.
    Ok(verdict(0, installed.unreadable.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guard_seam_is_compared_one_stage_at_a_time() {
        assert_eq!(
            single_seams("uphold guard at pre-commit, pre-push"),
            ["uphold guard at pre-commit", "uphold guard at pre-push"]
        );
        assert_eq!(
            single_seams("a hook installed here"),
            ["a hook installed here"]
        );
        assert_eq!(
            single_seams("a hook installed here at pre-commit, pre-push"),
            [
                "a hook installed here at pre-commit",
                "a hook installed here at pre-push"
            ]
        );
    }

    #[test]
    fn a_url_naming_no_owner_or_no_repository_resolves_to_neither() {
        assert_eq!(
            slug_of("https://github.com/HackingGate/uphold.git"),
            Some(("HackingGate", "uphold"))
        );
        assert_eq!(
            slug_of("https://github.com/HackingGate/uphold/"),
            Some(("HackingGate", "uphold"))
        );
        // Half a slug is not a slug, and it takes BOTH of these to say so:
        // under `||` each of them resolves, and a consumer configuration would
        // be read as pinning a repository one half of whose name was never
        // established.
        assert_eq!(slug_of("/uphold"), None, "no owner");
        assert_eq!(slug_of("HackingGate/.git"), None, "no repository");
        // Nothing that could be a slug at all.
        assert_eq!(slug_of("uphold"), None);
    }

    #[test]
    fn a_text_scan_is_not_the_seam_a_content_rule_runs_at() {
        // `uphold scan --text` reads a message on stdin and establishes nothing
        // about the tree, so a repository that pins only that hook has not
        // installed the file scan -- and a claim on a content rule there is a
        // claim nothing supplies.
        let (scans, guards) = published().unwrap();
        assert!(scans.contains("uphold-scan"));
        assert!(!scans.contains("uphold-scan-text"));
        assert!(
            guards
                .values()
                .any(|hook| hook == "uphold-guard-commit-msg")
        );
    }

    #[test]
    fn a_lefthook_text_scan_is_not_the_file_scan_either() {
        // The same distinction as above, in the other reader, and it needs its
        // own test for the reason the two readers exist: `uphold scan --text`
        // judges a message on stdin and establishes nothing about the tree.
        // Counting it as the scan seam would reconcile a claim on a content
        // rule in a repository where no content rule runs.
        let root = crate::fixture::scratch("check-lefthook");
        drop(std::fs::remove_dir_all(&root));
        std::fs::create_dir_all(&root).unwrap();

        // The real stage table: `lefthook_seams` only reads a top-level key
        // git knows as a hook, and an empty table here would make this test
        // pass by looking at nothing.
        let (_, guards) = published().unwrap();
        std::fs::write(
            root.join("lefthook.yml"),
            "commit-msg:\n  commands:\n    message:\n      run: uphold scan --text {1}\n",
        )
        .unwrap();
        assert!(
            !lefthook_seams(&root, &guards).unwrap().scan,
            "a --text scan is not the file scan"
        );

        std::fs::write(
            root.join("lefthook.yml"),
            "pre-commit:\n  commands:\n    policy:\n      run: uphold scan\n",
        )
        .unwrap();
        let found = lefthook_seams(&root, &guards).unwrap();
        assert!(found.scan, "a plain scan is the file scan");
        // And the evidence line says how it was established. A reconcile that
        // passes should not pass for a reason the reader cannot see, so the
        // note counting the commands is part of the answer rather than
        // decoration -- inverted, it appears over a config that defines none
        // and disappears over one that does.
        let note = found.how.join(" ");
        assert!(note.contains("lefthook.yml defines 1 command(s)"), "{note}");

        std::fs::write(root.join("lefthook.yml"), "colors: false\n").unwrap();
        let bare = lefthook_seams(&root, &guards).unwrap();
        assert!(!bare.how.join(" ").contains("defines"), "{:?}", bare.how);
        drop(std::fs::remove_dir_all(&root));
    }

    #[test]
    fn a_run_line_nested_under_a_sequence_is_still_a_run_line() {
        // lefthook nests freely, and a `run:` under a list is a `run:`. Losing
        // the sequence arm would make a config read as declaring nothing --
        // which reconciles as "no seam here supplies it" over a repository
        // whose hooks are installed and running.
        let config: serde_json::Value = serde_saphyr::from_str(
            "commands:\n  - first:\n      run: uphold scan\n  - second:\n      run: uphold guard --stage pre-commit\n",
        )
        .unwrap();
        let runs = runs_in(&config);
        assert_eq!(runs.len(), 2, "{runs:?}");
        assert!(runs.iter().any(|run| run.contains("scan")), "{runs:?}");
        assert!(runs.iter().any(|run| run.contains("guard")), "{runs:?}");
    }

    #[test]
    fn the_note_names_every_published_id_this_tree_pins() {
        // A reconcile that passes should not pass for a reason the reader
        // cannot see, so the note lists what was found. Under `&&` it lists
        // only ids that are a scan AND a guard, which is none of them, and the
        // note disappears while the answer stays green.
        let root = crate::fixture::scratch("check-note");
        drop(std::fs::remove_dir_all(&root));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".pre-commit-config.yaml"),
            "repos:\n  - repo: https://github.com/HackingGate/uphold\n    rev: v1.1.1\n    hooks:\n      - id: uphold-scan\n      - id: uphold-guard-commit-msg\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v6.0.0\n    hooks:\n      - id: trailing-whitespace\n",
        )
        .unwrap();

        let found = installed(&root).unwrap();
        let note = found.how.join(" ");
        assert!(note.contains("uphold-scan"), "{note}");
        assert!(note.contains("uphold-guard-commit-msg"), "{note}");
        // And nothing else. The note is evidence about THIS binary's seams, so
        // a hook from anywhere else does not belong in it -- and naming
        // everything pinned would make the line say nothing, which is the
        // failure mode of a report that grows to cover its own uncertainty.
        assert!(!note.contains("trailing-whitespace"), "{note}");
        assert!(found.scan, "the scan hook is pinned here");
        // `local` is the other half and it IS everything pinned: a claim may
        // name a formatter or a linter, and those are rules that fire here.
        assert!(found.local.contains_key("trailing-whitespace"));
        // A tree that pins hooks -- any hooks -- has a runner configuration,
        // so it must not also be told there is none. Both halves decide that:
        // nothing of ours is installed AND nothing was found to say how.
        assert!(
            !found
                .how
                .iter()
                .any(|line| line.contains("no runner configuration here")),
            "{:?}",
            found.how
        );
        drop(std::fs::remove_dir_all(&root));

        // And the other side of it: a tree with no configuration at all hears
        // exactly that, which is the answer that keeps "nothing is installed"
        // apart from "everything passed".
        let bare = crate::fixture::scratch("check-bare");
        drop(std::fs::remove_dir_all(&bare));
        std::fs::create_dir_all(&bare).unwrap();
        let empty = installed(&bare).unwrap();
        assert!(empty.nothing());
        // And the case between the two, which is what makes this an AND: a
        // tree that runs hooks, none of them ours. Nothing of this binary's is
        // installed -- so `nothing()` is true -- and the report already says
        // what WAS found, so adding "no runner configuration here" on top of
        // it would contradict the line above it.
        std::fs::write(
            bare.join("lefthook.yml"),
            "pre-commit:\n  commands:\n    fmt:\n      run: cargo fmt --check\n",
        )
        .unwrap();
        let others = installed(&bare).unwrap();
        assert!(others.nothing(), "none of ours is installed");
        assert!(
            !others
                .how
                .iter()
                .any(|line| line.contains("no runner configuration here")),
            "{:?}",
            others.how
        );
        assert!(
            others.how.iter().any(|line| line.contains("defines")),
            "{:?}",
            others.how
        );
        assert!(
            empty
                .how
                .iter()
                .any(|line| line.contains("no runner configuration here")),
            "{:?}",
            empty.how
        );
        drop(std::fs::remove_dir_all(&bare));
    }

    #[test]
    fn a_content_rule_in_a_tree_that_runs_no_scan_is_not_supplied_by_one() {
        // The `UNKNOWN -> PASS` shape, at the seam that decides it. A
        // repository can declare every content rule in the catalog and install
        // no scan, and the honest answer is that nothing supplies them --
        // reported as unestablished rather than credited to a seam that is not
        // there.
        let mut rule = crate::config::Rule::synthetic(
            "no-shouting",
            crate::config::Check::Regexp {
                regexp: String::from("SHOUTING"),
            },
        );
        rule.files = Some(crate::config::Files::default());
        let policy = Policy {
            rules: vec![rule],
            ..Policy::default()
        };

        let absent = suppliers(&policy, &Installed::default());
        assert!(
            !absent.supplied.contains_key("no-shouting"),
            "{:?}",
            absent.supplied
        );
        assert!(
            absent
                .unestablished
                .iter()
                .any(|note| note.contains("no-shouting")),
            "{:?}",
            absent.unestablished
        );

        let present = suppliers(
            &policy,
            &Installed {
                scan: true,
                ..Installed::default()
            },
        );
        assert_eq!(
            present.supplied.get("no-shouting").map(Vec::as_slice),
            Some(["uphold scan".to_owned()].as_slice())
        );
    }

    #[test]
    fn nothing_installed_and_something_installed_are_different_answers() {
        // Every mutation of `Installed::nothing` survived a mutation run,
        // which is another way of saying nothing asked it anything. It decides
        // whether a reconcile says "no runner configuration here runs `uphold
        // scan` or `uphold guard`" -- the note a repository sees when its hooks
        // are not installed at all, which is the one state that looks exactly
        // like a clean reconcile from the outside.
        let mut installed = Installed::default();
        assert!(installed.nothing());

        installed.scan = true;
        assert!(!installed.nothing());

        let mut staged = Installed::default();
        staged.stages.insert(String::from("pre-push"));
        assert!(!staged.nothing());
    }
}
