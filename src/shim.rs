//! `uphold shim` -- the guard on the path a git hook cannot reach.
//!
//! A pull-request body is typed into a CLI and goes straight to a public API
//! without passing a single hook. So does an issue title, a release note, a
//! branch name, and a commit message written under `--no-verify` -- which is the
//! one path that exists precisely to skip `commit-msg`.
//!
//! The shim runs UNDER the command's own name, checks what the invocation is
//! about to publish, and execs through. Which is why this is a multicall
//! binary: `argv[0]` decides. That ends `install.sh` and the sibling-checkout
//! coupling, where a shim shelled into adjacent clones of two other
//! repositories to find its checkers.
//!
//! Where those links live, and what puts them within a shell's reach, is
//! `install`. This module is what happens once one is reached.
//!
//! ## Most of a spec was already data
//!
//! `SPEC_MATCH` and the `SPEC_*_FLAGS` were space-separated lists in a bash
//! file, so they are lists in a TOML table now and nothing was lost. Only two
//! functions carried logic, and reading all four specs confirms what became of
//! them:
//!
//! * `spec_target` is a forge API call in two specs and git-remote-URL parsing
//!   in the third. Both are built-in resolvers -- URL parsing is engine work
//!   anyway, and every spec that wanted it wrote the same thing.
//! * `spec_in_scope` is exactly `visibility == "public"` in the gh, glab and git
//!   specs. **npm is the exception**, and it is why `scope` is an enum rather
//!   than a boolean: npm asks whether the registry is the public one and
//!   whether `package.json` says `"private": true`. There is no repository, no
//!   owner and no visibility endpoint anywhere in that sentence, and bending a
//!   forge's question to fit is how a framework quietly becomes the shape of its
//!   first two examples.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::config::{Policy, Rule};
use crate::error::{Exit, Fatal, Result};
use crate::git;
use crate::invocation::Invocation;
use crate::junit::Record;
use crate::text::{Answer, Judgment, Verdict};

mod checker;
mod destination;
pub(crate) mod head_status;
mod yields;

pub(crate) use checker::pattern_finding;
use checker::{consult, pattern_refusal};
use destination::{CommandContext, effective_scope};
pub(crate) use destination::{
    applies_everywhere, command_standing, name_segment, named_standing, own_scope, ran_unchecked,
    runs,
};

/// Where an invocation is going, when that is a meaningful question at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Target {
    /// Ask the command itself which repository it is operating on.
    ForgeRepo,
    /// Parse it out of a git remote URL.
    GitRemote,
    /// The command has no notion of a destination.
    #[default]
    None,
}

/// Whether this invocation publishes to somewhere that matters.
#[derive(
    Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize, Default, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Scope {
    /// `visibility == "public"` on the target repository. `internal` is
    /// deliberately NOT counted: it is not public to the internet but is public
    /// to everyone with an account, which is not a distinction worth betting a
    /// private repository's name on.
    PublicTarget,
    /// The public package registry, and a package not marked private.
    PublicRegistry,
    /// Always in scope. The right default for a command with no destination:
    /// a spec that HAS a scope predicate says so, rather than inheriting a
    /// forge's idea of the question.
    #[default]
    Always,
    /// An escape hatch, for a command whose question is neither of the above.
    /// Exit 0 to be in scope.
    Command { command: String },
}

/// Whether one scope predicate holds, or could not be asked at all.
///
/// The third answer is the whole of this type. `PublicTarget` asks a forge, and
/// a forge that cannot be reached -- no `gh`, no credentials, a rate limit, a
/// repository with no `origin` -- answers nothing. That was folded into "does
/// not hold", which reads at every call site as "the policy decided these
/// checks do not apply here", and the caller then skips the checkers. One of
/// those checkers is [`crate::guard::target_refusal`], whose own contract is
/// exit `2` on a destination it could not resolve, so the fold turned a
/// documented refusal into a silent exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The predicate was asked and said yes.
    Holds,
    /// The predicate was asked and said no. A decision, not a gap.
    DoesNotHold,
    /// Nothing here could say, and the sentence explaining why.
    CouldNotTell(String),
}

/// What a shim does with a scope predicate that could not be asked.
///
/// `refuse` is the default and the reading the rest of this tool takes: an
/// unobserved property must not resolve to success. `run` is the older
/// behaviour, kept as an opt-in for a workspace whose forge is routinely
/// unreachable and who would rather have the command than the answer -- it
/// still says on stderr that no checker ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Unresolved {
    /// Refuse the invocation with exit 2, having published nothing.
    #[default]
    Refuse,
    /// Run the command, saying on stderr that this is not a pass.
    Run,
}

/// When an invocation that supplied no body opens an editor for one.
///
/// A closed value rather than a flag list or an expression, because the
/// question has three answers and the commands this tool stands in front of
/// give exactly those three. The answer decides two things that used to be
/// one: whether the shim stands in as the editor, and whether it SAYS the
/// editor is the checkpoint -- which it said for `gh pr merge --squash`, where
/// no editor ever opens and the forge composed the merge message unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Editor {
    /// An editor opens whenever no body flag was given -- `pr create`.
    #[default]
    WithoutBody,
    /// No editor opens, and a body nobody gave is no body -- `pr close`.
    Never,
    /// An editor is offered only from an interactive prompt, and offered
    /// whether or not a body flag was given -- `gh pr merge` asks "Edit commit
    /// message" with `--body` on the line. With no terminal to prompt on, or
    /// with a flag in `editor_unless`, none opens, and a body that was not
    /// given is composed by the forge.
    Interactive,
    /// No editor opens, and a body nobody gave is composed by the forge --
    /// `glab mr merge`, whose merge commit message GitLab writes from its own
    /// template when no message flag is given. Said, like the `interactive`
    /// case off a terminal, rather than passed over in silence.
    Forge,
}

/// What the flags of one invocation take away from its editor path.
///
/// One value rather than a bool per list, because the lists are not
/// independent: a flag in `inert_flags` withholds everything a flag in
/// `editor_unless` withholds, and more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Withheld {
    /// Nothing given closes it.
    #[default]
    Nothing,
    /// A flag in `editor_unless` skips the prompt, so no editor is offered and
    /// the forge composes a body nobody gave.
    Prompt,
    /// A flag in `inert_flags`: the command publishes nothing, so there is no
    /// editor and no composed message to speak of.
    Everything,
}

/// What becomes of the body of one invocation, decided before the hand-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorPath {
    /// The command opens an editor: stand in as it, and say so.
    Opens,
    /// The command may open one if the person asks it to at a prompt: stand
    /// in as it, and say that only that case is checked.
    Offered,
    /// No editor, and no body beyond what argv already handed the checkers.
    Closed,
    /// No editor, no body flag, and the forge composes the text itself: say
    /// that what it composes was not checked.
    Forge,
}

/// The body path for one invocation, given whether it can prompt.
///
/// Pure, so the interactive half -- which no test harness without a terminal
/// can reach end to end -- is decided by the same code its unit test reads.
const fn editor_path(editor: Editor, collected: &Collected, interactive: bool) -> EditorPath {
    if collected.web || matches!(collected.withheld, Withheld::Everything) {
        return EditorPath::Closed;
    }
    match editor {
        // A body given closes the path whether an editor would have opened
        // for it or the forge would have composed it.
        Editor::WithoutBody | Editor::Forge if collected.body_given => EditorPath::Closed,
        Editor::WithoutBody => EditorPath::Opens,
        Editor::Never => EditorPath::Closed,
        // `merge.go`: `MergeStrategyEmpty` and `CanPrompt()`, or no prompt and
        // so no editor. `--body` does not close it -- the prompt still offers
        // "Edit commit message", seeded with that body.
        Editor::Interactive if interactive && matches!(collected.withheld, Withheld::Nothing) => {
            EditorPath::Offered
        }
        Editor::Interactive if collected.body_given => EditorPath::Closed,
        Editor::Forge | Editor::Interactive => EditorPath::Forge,
    }
}

/// Read this process's stdin as the body the command will publish, and keep
/// the bytes to hand back.
///
/// Reading stdin here means the real command can no longer read it, so the
/// bytes are kept whole and handed back on the way through -- see `replayed`,
/// which is where they become a descriptor the command inherits. A guard that
/// silently eats the body it approved is worse than no guard: the invocation
/// still runs, and what it publishes is empty. `why` says what sent the body
/// there, for the refusal below.
fn read_stdin_body(collected: &mut Collected, why: &str) -> Result<()> {
    let mut buffer = Vec::new();
    std::io::stdin().read_to_end(&mut buffer)?;
    // Not text is not a pass. A checker reads a subject as text, so bytes that
    // are not text cannot be checked, and saying so is the only honest answer
    // available here.
    let text = std::str::from_utf8(&buffer)
        .map_err(|error| {
            Fatal::new(format!(
                "{why}, which is not UTF-8 text ({error}), so no checker could read what \
                 would be published"
            ))
        })?
        .to_owned();
    collected.subjects.push(Subject {
        kind: "text",
        value: text,
        added: None,
    });
    collected.body_given = true;
    collected.stdin = Some(buffer);
    Ok(())
}

/// Whether the command this process hands off to can prompt.
///
/// `gh`'s own test: stdin and stdout both a terminal. A body read off stdin
/// here is replayed from a file, so the command's stdin is not one then.
fn can_prompt(collected: &Collected) -> bool {
    collected.stdin.is_none() && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Whether a boolean flag as written turns its switch on: `--squash` and
/// `--squash=true` do, `--squash=false` is the flag spelt off.
fn switched_on(paired: bool, value: &str) -> bool {
    !(paired && matches!(value, "false" | "0" | "f" | "F" | "FALSE" | "False"))
}

/// One short-option word, read the way the forge CLIs' option parser reads it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Cluster {
    /// The letters before any value-taking one that are switches, as `-s`.
    switches: Vec<String>,
    /// The letters nothing classifies, as `-x`. Read past -- a parser that
    /// does not know a letter cannot say whether it ends the cluster -- and
    /// the caller decides whether that is good enough.
    unknown: Vec<String>,
    /// The letter that takes a value, and the value where the same word
    /// carries it: `-bText`, `-b=Text`, or the `X` of `-stX`. `None` for the
    /// value means it is the next word.
    valued: Option<(String, Option<String>)>,
}

/// Read `-b`, `-bText`, `-b=Text` and a cluster such as `-sd` or `-stX`.
///
/// Used only where the verb's whole option grammar is known -- a
/// [`FORGE_GRAMMAR`] verb, by `collect_flags`, `Operands` and `ApiCall` alike,
/// through [`OptionWord`] -- so no two readers disagree about one word: the
/// text collector took `-st X` for an option called `-st`, while `gh` reads
/// `-s` and then `-t X`, so the subject went out unread. Without that grammar
/// a letter's arity is a guess, and a guess read `-Bmain`'s `n` as an option
/// that took the next word. `arity` answers `Some(true)` for a letter that
/// takes a value, `Some(false)` for a switch and `None` for a letter nothing
/// here knows, which is read past as `unknown`.
///
/// The value rule is pflag's `parseSingleShortArg`, which `gh` and `glab` both
/// parse with, applied at whichever letter is being read: where what follows
/// the letter is `=` and at least one more character, the value is what comes
/// after the `=` (`-b=Text`, `-st=Text`); otherwise, where anything follows,
/// that is the value whole (`-bText`, and `-b=` whose value is `=`); otherwise
/// it is the next word. A switch follows the same `=` rule -- `-s=false` is
/// the switch spelt off -- and otherwise takes nothing.
fn read_cluster(argument: &str, arity: impl Fn(&str) -> Option<bool>) -> Cluster {
    let mut cluster = Cluster::default();
    for (offset, letter) in argument.char_indices().skip(1) {
        let flag = format!("-{letter}");
        let rest = argument
            .get(offset + letter.len_utf8()..)
            .unwrap_or_default();
        let assigned = rest.strip_prefix('=').filter(|value| !value.is_empty());
        match arity(&flag) {
            Some(false) => {
                if let Some(value) = assigned {
                    if switched_on(true, value) {
                        cluster.switches.push(flag);
                    }
                    break;
                }
                cluster.switches.push(flag);
            }
            None => cluster.unknown.push(flag),
            Some(true) => {
                let value = assigned.or_else(|| (!rest.is_empty()).then_some(rest));
                cluster.valued = Some((flag, value.map(str::to_owned)));
                break;
            }
        }
    }
    cluster
}

/// A whole commit message as the subjects it is: its first line a title,
/// because that line is the commit subject, and the rest a body.
pub(crate) fn message_subjects(message: String) -> Vec<Subject> {
    let Some((first, rest)) = message.split_once('\n') else {
        return vec![Subject {
            kind: Subject::HEADLINE,
            value: message,
            added: None,
        }];
    };
    let mut subjects = vec![Subject {
        kind: Subject::HEADLINE,
        value: first.trim_end_matches('\r').to_owned(),
        added: None,
    }];
    if !rest.trim().is_empty() {
        // Kept a line down, behind the empty line the subject was, so a
        // finding in the body is reported by its line in the message.
        subjects.push(Subject {
            kind: "text",
            value: format!("\n{rest}"),
            added: None,
        });
    }
    subjects
}

/// How this command's subjects are found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Collect {
    /// Walk argv once, reading the flags the table names.
    #[default]
    Flags,
    /// Branch and tag names, which are positional. `git push origin
    /// fix/acme-outage` puts that name on a public forge, in the ref list, in
    /// the pull request it suggests, and in every notification -- and pre-push
    /// is handed the refs, but the guards that read them judge the DESTINATION
    /// and never the name itself.
    GitRefs,
    /// A package's metadata and its tree. What `npm publish` sends is a FILE
    /// TREE -- README, description, keywords, everything not excluded -- so the
    /// subject kinds are `text` for the metadata and `path` for the tree.
    NpmPackage,
    /// The flags, as `flags` reads them, and on a merge the state of each
    /// commit status `contexts` names on the head commit being merged. A
    /// merge's text says nothing about whether the commit it lands passed a
    /// gate, and the forge holds that answer: each named context's state is a
    /// `status` subject, `missing` where the commit carries none, and the
    /// policy's own rule decides which states may merge.
    HeadStatus,
}

/// A flag vocabulary that holds only for the verbs it names.
///
/// One command does not have one grammar. `-c` on `gh pr review` is a boolean
/// -- "Comment on a pull request" -- and `-c` on `gh issue close` takes a value
/// -- "Leave a closing comment". A single `text_flags` cannot hold both: name
/// `-c` there and a review's `-c` swallows the flag after it, so the body that
/// review is publishing goes unread. Leave it out and a closing comment is
/// published with nothing in front of it. Both are false negatives in the seam
/// that exists to prevent exactly that.
///
/// The lists here REPLACE the table's for the verbs this entry names rather
/// than adding to them, which is the rule `allowed_scripts` already follows for
/// the same reason: what is declared beside the narrower thing is the whole
/// truth for it, and a union would mean a vocabulary nobody wrote.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerbFlags {
    /// `verb:noun` or `verb:*`, in the spelling the table's own `match` uses.
    /// Every entry must also be matched by the table, because a vocabulary for
    /// a verb the shim does not stand in front of is read by nothing.
    #[serde(default, rename = "match")]
    pub match_: Vec<String>,
    #[serde(default)]
    pub text_flags: Vec<String>,
    #[serde(default)]
    pub title_flags: Vec<String>,
    #[serde(default)]
    pub message_flags: Vec<String>,
    #[serde(default)]
    pub file_flags: Vec<String>,
    #[serde(default)]
    pub path_flags: Vec<String>,
    #[serde(default)]
    pub skip_flags: Vec<String>,
    #[serde(default)]
    pub web_flags: Vec<String>,
    /// The table's `argv_subject` for these verbs, where given. An option
    /// rather than a list because it is one answer, and absent means the
    /// table's: an entry written to change a flag vocabulary must not also
    /// switch the command line on or off as a side effect.
    #[serde(default)]
    pub argv_subject: Option<bool>,
    /// The table's `editor` for these verbs, where given; absent means the
    /// table's, for the reason `argv_subject` gives.
    #[serde(default)]
    pub editor: Option<Editor>,
    #[serde(default)]
    pub editor_unless: Vec<String>,
    #[serde(default)]
    pub inert_flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Shim {
    /// The command this stands in front of.
    pub command: String,
    /// `verb:noun`, `verb:*`, or `*`. Named rather than pattern-matched: a shim
    /// that guesses which subcommands carry text is one release away from
    /// either missing a new one in silence or blocking one that never carried
    /// any, and only the first failure is visible.
    #[serde(default, rename = "match")]
    pub match_: Vec<String>,
    #[serde(default)]
    pub text_flags: Vec<String>,
    /// Flags whose value is a TITLE -- a name the forge shows above the body.
    /// A separate kind rather than more `text_flags`, for both directions of
    /// the difference: a format rule about titles must not be asked about a
    /// body, and a title given alone must not read as "the body was supplied"
    /// -- which is what `text_flags` marks, and what used to close the editor
    /// checkpoint over the body the command was about to open an editor for.
    #[serde(default)]
    pub title_flags: Vec<String>,
    /// Flags whose value is a whole commit MESSAGE -- `glab mr merge
    /// --squash-message`. Its first line is judged as a title, because it is
    /// the commit subject, and the rest as a body; a value here counts as the
    /// body given.
    #[serde(default)]
    pub message_flags: Vec<String>,
    #[serde(default)]
    pub file_flags: Vec<String>,
    #[serde(default)]
    pub path_flags: Vec<String>,
    #[serde(default)]
    pub target_flags: Vec<String>,
    /// Flags that mean a body was supplied from somewhere already checked.
    #[serde(default)]
    pub skip_flags: Vec<String>,
    #[serde(default)]
    pub web_flags: Vec<String>,
    /// Hand the rules the whole command line, after the command's own name, as
    /// one subject of kind `argv`. For a rule whose subject is the invocation
    /// itself -- `release create` -- rather than any text a flag carries.
    #[serde(default)]
    pub argv_subject: bool,
    /// The environment variable this command reads to find its editor.
    ///
    /// Declared so the shim can stand in the one place argv cannot reach: no
    /// body on the command line, no `--web`, and a command about to open an
    /// editor. What gets typed there has not been written yet, so the shim puts
    /// itself in this variable, runs the user's real editor, and reads the file
    /// back -- the checkpoint `commit-msg` is for a commit.
    #[serde(default)]
    pub editor_env: Option<String>,
    /// When the command opens that editor. See [`Editor`].
    #[serde(default)]
    pub editor: Editor,
    /// Flags that take the editor path away under `editor = "interactive"`
    /// -- `--squash` on `gh pr merge` picks the method the prompt would have
    /// asked for, and no prompt means no "Edit commit message".
    #[serde(default)]
    pub editor_unless: Vec<String>,
    /// Flags under which the command publishes nothing -- `--help` prints
    /// usage, `--disable-auto` on `gh pr merge` turns auto-merge off -- so no
    /// editor opens and no forge composes a message, whatever `editor` says.
    /// The editor path is closed, and nothing is said about a message that
    /// does not exist.
    #[serde(default)]
    pub inert_flags: Vec<String>,
    #[serde(default)]
    pub target: Target,
    #[serde(default)]
    pub scope: Scope,
    /// What to do where `scope` could not be evaluated at all.
    ///
    /// `refuse` (the default) or `run`. Only `public-target` can reach this: it
    /// is the one predicate that asks somebody else, and a forge that cannot be
    /// asked has said nothing. Refused at load beside a table no reading of
    /// which can produce that answer, because a parameter nothing reads is
    /// configuration that looks like it works.
    #[serde(default)]
    pub unresolved: Unresolved,
    #[serde(default)]
    pub collect: Collect,
    /// The commit-status contexts `collect = "head-status"` reads off a
    /// merge's head commit. `{repository}` in one is the pull request's
    /// `owner/name`, `{owner}` and `{name}` its two halves. Empty reads
    /// nothing, and every merge runs as it did.
    #[serde(default)]
    pub contexts: Vec<String>,
    /// Flag vocabularies for verbs whose grammar differs from the table's.
    ///
    /// `target_flags` is deliberately not overridable: `-R`/`--repo` means the
    /// same thing on every verb of a command, and a per-verb answer to "which
    /// repository is this going to" would be a way to publish somewhere the
    /// table did not expect.
    #[serde(default, rename = "verbs")]
    pub verbs: Vec<VerbFlags>,
}

/// One thing about to be published, and what kind of thing it is.
///
/// The kind is not decoration. A checker that greps prose for a private name
/// and one that judges a branch name are not the same checker, and only the
/// kind tells them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Subject {
    pub kind: &'static str,
    /// The whole text the command publishes, which every checker reads.
    pub value: String,
    /// The lines of `value` an edit adds to a body the forge already stores,
    /// where the command resubmits one -- `gh issue edit --body`. Read by the
    /// invisible-character and lookalike guard alone, whose question is what
    /// this invocation types into the forge: a character somebody typed months
    /// ago is not typed again by an edit that leaves its line alone. Every
    /// other checker -- a pattern, a program, a name guard -- is asked about
    /// the whole body as before, because what it judges is the document. `None`
    /// where nothing narrower than the whole is known.
    pub added: Option<String>,
}

impl Subject {
    /// The kind of subject that is a headline: a title. A pull-request title
    /// is the commit subject a squash merge writes on the forge, and
    /// `gh pr merge --subject` is that subject outright, so a text guard
    /// judges it as a subject and not as prose.
    pub(crate) const HEADLINE: &'static str = "title";

    /// The kind of subject that is the command line itself.
    pub(crate) const ARGV: &'static str = "argv";

    /// This subject as a text guard is handed it.
    pub(crate) fn published(&self) -> crate::guard::Published<'_> {
        crate::guard::Published {
            label: self.kind,
            kind: self.kind,
            text: &self.value,
            added: self.added.as_deref(),
            headline: self.kind == Self::HEADLINE,
        }
    }
}

fn in_list(list: &[String], needle: &str) -> bool {
    list.iter().any(|item| item == needle)
}

/// Commands whose verb may be a name the command itself expands.
///
/// Grammar rather than policy, beside [`VALUE_OPTIONS`] and for the same
/// reason: nothing in a `[[shim]]` says that `git` reads `alias.*` out of its
/// config, and no policy author should have to write it there to be guarded.
const ALIAS_COMMANDS: &[&str] = &["git", "gh", "glab"];

/// How many `git` or `gh` aliases one invocation is followed through: one
/// alias may expand to another, and these commands run that one too.
const ALIAS_DEPTH: usize = 8;

/// Commands whose `api` verb is the whole forge behind one word.
///
/// Grammar rather than policy, beside [`ALIAS_COMMANDS`] and for the same
/// reason. `gh pr edit --body ...` is a verb a `match` list can name; `gh api
/// -X PATCH repos/OWNER/REPO/pulls/N -F body=@file` publishes the same body
/// through the same account, and every table this tool ships named the first
/// and not the second -- so an agent whose token could not run `gh pr edit`
/// reached for `gh api` and the shim exec'd it with nothing printed. The hole
/// is not that `api` was forgotten: it is that ONE verb is both the read side
/// and the write side of a forge, so naming it in a `match` list the way
/// `pr:create` is named would stand in front of every `gh api` GET on the
/// machine -- including [`Shim::visibility`], which is this shim asking a forge
/// a question. Which half an invocation is, is a question about its argv, and
/// that is what [`ApiCall`] reads.
const FORGE_API_COMMANDS: &[&str] = &["gh", "glab"];

/// The `api` options that name the HTTP method.
const API_METHOD_FLAGS: &[&str] = &["-X", "--method"];

/// The `api` options that carry one `key=value` of a body.
///
/// Both commands spell them the same way: `-F`/`--field` is the TYPED field,
/// whose `@file` value is that file's contents, and `-f`/`--raw-field` is the
/// raw one, whose value is sent as written -- `@notes.md` and all. Both are
/// published, so both are subjects; only the typed one reads a file, because
/// reading one for a raw field judges text the command never sends. `glab`'s
/// `--form` is a multipart field, judged as written: its `@file` is an upload,
/// which is not text a checker reads.
const API_FIELD_FLAGS: &[&str] = &["-f", "--raw-field", "-F", "--field", "--form"];

/// The typed field spellings, whose `@file` is read.
const API_TYPED_FIELD_FLAGS: &[&str] = &["-F", "--field"];

/// The field keys whose value is a headline rather than prose: a pull
/// request's, merge request's or issue's `title` on either forge, the
/// `commit_title` a GitHub merge writes as the commit subject, and the
/// `subject` that `--subject` spells. The same subject kind `--title` and
/// `--subject` collect, so the same text gets the same check whichever door it
/// came through -- an `api` field here, and a tool call's argument at the
/// harness hook, which reads this same list.
///
/// A closed list, and safe as one in a way a table of fields to READ is not: a
/// key missing from it leaves its value judged as prose, which is what every
/// string was judged as before the list existed. It can add a check and never
/// remove one.
pub(crate) const API_TITLE_KEYS: &[&str] = &["title", "commit_title", "subject"];

/// The field keys whose value is a whole commit message: GitLab's
/// `squash_commit_message` and `merge_commit_message` on a merge request's
/// merge. The first line is the subject and is judged as a title, the rest as
/// a body, the way `glab mr merge --squash-message` is. Read by the harness
/// hook too, for the same reason as [`API_TITLE_KEYS`].
pub(crate) const API_MESSAGE_KEYS: &[&str] = &["squash_commit_message", "merge_commit_message"];

/// The `commitHeadline` arguments a `gh api graphql` call sends, each as the
/// title subject it is.
///
/// A REST merge's `commit_title` is already one -- it is in [`API_TITLE_KEYS`]
/// -- but GraphQL puts the headline inside the query string, where no field
/// form names it, so the extraction is this function's: a `commitHeadline`
/// argument (on `mergePullRequest`, and on `enablePullRequestAutoMerge`, which
/// merges later with it) written as a string literal, or as a `$variable`
/// given by a field or by an `--input` body's `variables`. What judges the
/// subject is whichever rule selects titles, as for any other.
///
/// A headline inside a variable that holds the whole `input` object is not
/// read: that is a JSON value in a field, and reading it means knowing which
/// variable the query binds to `input`. A variable nobody gave is the forge's
/// to answer: GraphQL refuses a missing required variable, and an optional one
/// is no headline, which the forge composes.
fn graphql_headline_subjects(endpoint: &str, sent: &[(String, String)]) -> Vec<Subject> {
    if endpoint.trim_start_matches('/') != "graphql" {
        return Vec::new();
    }
    let Some((_, query)) = sent.iter().find(|(key, _)| key == "query") else {
        return Vec::new();
    };
    graphql_headlines(query)
        .into_iter()
        .filter_map(|headline| match headline {
            Headline::Literal(text) => Some(text),
            Headline::Variable(name) => sent
                .iter()
                .rev()
                .find(|(key, _)| *key == name)
                .map(|(_, text)| text.clone()),
        })
        .map(|value| Subject {
            kind: Subject::HEADLINE,
            value,
            added: None,
        })
        .collect()
}

/// One `commitHeadline` argument in a GraphQL document, as written.
#[derive(Debug, PartialEq, Eq)]
enum Headline {
    /// A string literal, decoded.
    Literal(String),
    /// A `$variable`, by its name.
    Variable(String),
}

/// Every `commitHeadline:` argument in `query`, in order.
///
/// A scanner for exactly this argument rather than a GraphQL parser: a
/// headline can be written as a string, a block string or a variable, and
/// those three are read here. A string's escapes are decoded, so that `"\n"`
/// and `" "` are read as the whitespace they send; a block string is
/// read between its fences. A longer name that merely contains
/// `commitHeadline` is some other field and is not this argument.
fn graphql_headlines(query: &str) -> Vec<Headline> {
    const NAME: &str = "commitHeadline";
    let is_name = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let mut found = Vec::new();
    let mut rest = query;
    while let Some(at) = rest.find(NAME) {
        let before = rest.get(..at).and_then(|head| head.chars().last());
        rest = rest.get(at + NAME.len()..).unwrap_or_default();
        if before.is_some_and(is_name) || rest.starts_with(is_name) {
            continue;
        }
        let Some(value) = rest.trim_start().strip_prefix(':') else {
            continue;
        };
        let value = value.trim_start();
        if let Some(name) = value.strip_prefix('$') {
            let end = name
                .find(|character: char| !is_name(character))
                .unwrap_or(name.len());
            found.push(Headline::Variable(
                name.get(..end).unwrap_or_default().to_owned(),
            ));
        } else if let Some(block) = value.strip_prefix("\"\"\"") {
            found.push(Headline::Literal(
                block.split("\"\"\"").next().unwrap_or_default().to_owned(),
            ));
        } else if let Some(string) = value.strip_prefix('"') {
            found.push(Headline::Literal(graphql_string(string)));
        }
    }
    found
}

/// The text of a GraphQL string literal whose opening quote was just read, up
/// to its closing quote, with its escapes decoded.
fn graphql_string(string: &str) -> String {
    let mut text = String::new();
    let mut characters = string.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => break,
            '\\' => match characters.next() {
                Some('n') => text.push('\n'),
                Some('t') => text.push('\t'),
                Some('r') => text.push('\r'),
                Some('b') => text.push('\u{8}'),
                Some('f') => text.push('\u{c}'),
                Some('u') => {
                    let hex: String = characters.by_ref().take(4).collect();
                    if let Some(decoded) =
                        u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                    {
                        text.push(decoded);
                    }
                }
                Some(other) => text.push(other),
                None => break,
            },
            other => text.push(other),
        }
    }
    text
}

/// The `api` option that names a file holding the whole body.
const API_INPUT_FLAGS: &[&str] = &["--input"];

/// The `api` option that defines a placeholder of the call's own: `glab api
/// --placeholder name=value`, expanded from `:name` in the endpoint and in a
/// typed field's value.
const API_PLACEHOLDER_FLAGS: &[&str] = &["--placeholder"];

/// The placeholders `glab api` expands in a typed field and in the endpoint,
/// without their colon, in the order its own pattern tries them: a longer one
/// before any it starts with. `glab` 1.123.0's `Placeholders`.
const GLAB_PLACEHOLDERS: &[&str] = &[
    "group/:namespace/:repo",
    "namespace/:repo",
    "fullpath",
    "id",
    "user",
    "username",
    "group",
    "namespace",
    "repo",
    "branch",
];

/// The `gh api` placeholders spelt with a colon. Any `{word}` is one as well,
/// and only `{owner}`, `{repo}` and `{branch}` are filled. `gh` 2.102's
/// `placeholderRE`.
const GH_PLACEHOLDERS: &[&str] = &["owner", "repo", "branch"];

/// The placeholders whose value names the current repository, on either
/// command. What a command puts in their place is never computed here: see
/// [`Shim::repository_sources`].
const REPOSITORY_PLACEHOLDERS: &[&str] = &[
    "owner",
    "repo",
    "group/:namespace/:repo",
    "namespace/:repo",
    "fullpath",
    "group",
    "namespace",
];

/// The placeholders one `api` call is written with, read by the command's own
/// pattern, and what it puts in their place.
///
/// The value is put in before the text is judged, because it is the text
/// that is published: `glab api -F title=:t --placeholder t=X` sends `X` as
/// the title, and reading the field as written judged `:t`.
struct Placeholders<'a> {
    command: &'a str,
    pattern: regex::Regex,
    own: &'a [(String, String)],
}

impl<'a> Placeholders<'a> {
    fn of(command: &'a str, own: &'a [(String, String)]) -> Result<Self> {
        let source = if command == "gh" {
            format!(r"(?-u::(?:{})\b)|\{{[a-z]+\}}", GH_PLACEHOLDERS.join("|"))
        } else {
            // With names of its own, `glab` tries the longest first.
            let mut names: Vec<&str> = GLAB_PLACEHOLDERS.to_vec();
            names.extend(own.iter().map(|(name, _)| name.as_str()));
            if !own.is_empty() {
                names.sort_by_key(|name| std::cmp::Reverse(name.len()));
            }
            let names: Vec<String> = names.iter().map(|name| regex::escape(name)).collect();
            format!(r"(?-u::(?:{})\b)", names.join("|"))
        };
        let pattern = regex::Regex::new(&source).map_err(|error| {
            Fatal::new(format!(
                "{command}: a placeholder this call defines could not be read ({error}). Nothing \
                 was published"
            ))
        })?;
        Ok(Self {
            command,
            pattern,
            own,
        })
    }

    /// Each placeholder `text` holds, by name.
    fn names<'t>(&self, text: &'t str) -> impl Iterator<Item = &'t str> + use<'t, '_> {
        self.pattern.find_iter(text).map(|found| {
            let token = found.as_str();
            token
                .strip_prefix(':')
                .or_else(|| {
                    token
                        .strip_prefix('{')
                        .and_then(|rest| rest.strip_suffix('}'))
                })
                .unwrap_or(token)
        })
    }

    fn is_own(&self, name: &str) -> bool {
        self.command == "glab" && self.own.iter().any(|(own, _)| own == name)
    }

    /// Whether `text` asks for the current branch.
    fn asks_for_branch(&self, text: &str) -> bool {
        self.names(text)
            .any(|name| name == "branch" && !self.is_own(name))
    }

    /// Whether `text` asks for the current repository's names.
    fn asks_for_repository(&self, text: &str) -> bool {
        self.names(text)
            .any(|name| REPOSITORY_PLACEHOLDERS.contains(&name) && !self.is_own(name))
    }

    /// `text` with the call's own placeholders and the current `branch`
    /// filled, and every other placeholder left as written. `escape` is the
    /// endpoint's spelling, where a value is one path segment.
    fn fill(&self, text: &str, branch: Option<&str>, escape: bool) -> String {
        self.pattern
            .replace_all(text, |found: &regex::Captures<'_>| {
                let token = found.get(0).map_or("", |token| token.as_str());
                let name = self.names(token).next().unwrap_or(token);
                self.value(name, branch).map_or_else(
                    || token.to_owned(),
                    |value| {
                        if escape {
                            value.replace('%', "%25").replace('/', "%2F")
                        } else {
                            value
                        }
                    },
                )
            })
            .into_owned()
    }

    /// What the command puts in place of one placeholder, where it is the
    /// call's own or the branch. A repository's names are judged as the
    /// sources they are read from instead, and the account's own name
    /// (`:user`) and the numeric project id (`:id`) are only the forge's to
    /// say: all of those stay as written.
    fn value(&self, name: &str, branch: Option<&str>) -> Option<String> {
        if self.command == "glab"
            && let Some((_, value)) = self.own.iter().find(|(own, _)| own == name)
        {
            return Some(value.clone());
        }
        (name == "branch")
            .then(|| branch.map(str::to_owned))
            .flatten()
    }
}

/// The checkout one `api` call asked about, read once however many of its
/// fields ask.
#[derive(Default)]
struct Current {
    branch: Option<String>,
    repositories: Option<String>,
}

/// Every string and every key under `value`.
fn json_texts(value: &serde_json::Value, into: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => into.push(text.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                json_texts(item, into);
            }
        }
        serde_json::Value::Object(fields) => {
            for (key, field) in fields {
                into.push(key.clone());
                json_texts(field, into);
            }
        }
        _ => {}
    }
}

/// Every key under `value`.
fn json_keys(value: &serde_json::Value, into: &mut Vec<String>) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                json_keys(item, into);
            }
        }
        serde_json::Value::Object(fields) => {
            for (key, field) in fields {
                into.push(key.clone());
                json_keys(field, into);
            }
        }
        _ => {}
    }
}

/// `value` with every string and every key passed through `fill`, as `glab`
/// expands placeholders in a JSON field after decoding it.
fn fill_json(value: &serde_json::Value, fill: &impl Fn(&str) -> String) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(fill(text)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(|item| fill_json(item, fill)).collect())
        }
        serde_json::Value::Object(fields) => serde_json::Value::Object(
            fields
                .iter()
                .map(|(key, field)| (fill(key), fill_json(field, fill)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// One `gh api` or `glab api` invocation, read off the words after the verb.
///
/// Read with the `api` verb's own grammar rather than through the table's flag
/// lists, and the two cannot be merged: `-F` is `--body-file` on `gh pr create`
/// and `--field` on `gh api`, so one vocabulary answering for both would read a
/// `key=@file` pair as a path or a body file as a field. `[[shim.verbs]]` is
/// the policy-level shape of the same fact; this is the shape it takes when the
/// grammar belongs to the command rather than to a repository's reading of it.
#[derive(Debug, Default)]
struct ApiCall {
    /// Every word that is neither an option nor an option's value. The endpoint
    /// path is the first of them.
    positional: Vec<String>,
    /// What `-X` named, where it was given.
    method: Option<String>,
    /// The flag and the `key=value` of every field, in the order they were
    /// given. The flag is kept because a refusal names the flag a reader has to
    /// go and fix.
    fields: Vec<(String, String)>,
    /// The file `--input` named.
    input: Option<String>,
    /// Each `--placeholder name=value`, in the order given.
    placeholders: Vec<(String, String)>,
    /// What `--hostname` named, where it was given: the host the call goes to,
    /// which decides which token `gh` sends with it.
    hostname: Option<String>,
}

impl ApiCall {
    /// The words after `api`, read as that verb's grammar in `command`, or
    /// the option that grammar does not know.
    ///
    /// Every option is read under [`FORGE_GRAMMAR`]'s `api` entry, the whole
    /// of it, so a cluster or an attached value (`-ftitle=X`, `-iF=k=@f`) is
    /// split as the command splits it, and every other value-taking option
    /// takes its word: the endpoint path is positional, and an option whose
    /// value nothing here classifies would leave that value to be read as the
    /// path -- which is the destination this seam resolves the repository
    /// from.
    fn of(command: &str, rest: &[String]) -> std::result::Result<Self, String> {
        let Some(grammar) = Grammar::of(command, "api") else {
            return Err(String::from("api"));
        };
        let mut call = Self::default();
        let mut index = 0;
        while let Some(argument) = rest.get(index) {
            index += 1;
            // `--` ends the options; what follows is positional however it is
            // spelt.
            if argument == "--" {
                call.positional
                    .extend(rest.get(index..).unwrap_or_default().iter().cloned());
                break;
            }
            if !argument.starts_with('-') || argument == "-" {
                call.positional.push(argument.clone());
                continue;
            }
            // Switches -- `--paginate`, `--silent`, `-i` -- take nothing, and
            // the word after one of them is the next word.
            let Some((flag, inline)) = OptionWord::read(argument, grammar)?.valued else {
                continue;
            };
            let Some(value) = inline.or_else(|| {
                // The word after it, where there is one. An option at the end
                // of argv took nothing whatever its grammar says.
                let next = rest.get(index).cloned();
                index += usize::from(next.is_some());
                next
            }) else {
                continue;
            };
            let name = flag.as_str();
            if API_METHOD_FLAGS.contains(&name) {
                call.method = Some(value);
            } else if API_FIELD_FLAGS.contains(&name) {
                call.fields.push((flag, value));
            } else if API_INPUT_FLAGS.contains(&name) {
                call.input = Some(value);
            } else if name == "--hostname" {
                call.hostname = Some(value);
            } else if API_PLACEHOLDER_FLAGS.contains(&name) {
                // One with no `=` is refused by the command, and publishes
                // nothing.
                if let Some((own, filled)) = value.split_once('=') {
                    call.placeholders.push((own.to_owned(), filled.to_owned()));
                }
            }
        }
        Ok(call)
    }

    /// Whether this call carries a body at all.
    ///
    /// The read half of the verb is left alone deliberately. `gh api
    /// repos/OWNER/REPO` fetches, publishes nothing, and is what
    /// [`Shim::visibility`] runs to answer the `public-target` question -- so a
    /// shim that stood in front of it would be a shim standing in front of its
    /// own lookup. A method other than GET is the explicit half; a field or an
    /// `--input` is the implicit one, because `gh` switches to POST the moment
    /// either is given.
    fn publishes(&self) -> bool {
        if !self.fields.is_empty() || self.input.is_some() {
            return true;
        }
        self.method
            .as_deref()
            .is_some_and(|method| !method.eq_ignore_ascii_case("GET"))
    }

    /// The repository this call is aimed at, where the path names one.
    ///
    /// The same `owner/repo` the `--repo` of every other verb resolves to, so
    /// `prevent-unowned-target` and a `public-target` scope read a `gh api`
    /// destination exactly as they read a `gh pr create` one. A path that names
    /// no repository -- `gh api graphql`, `gh api user` -- resolves to nothing
    /// here and falls through to the table's own resolver, which is the bound
    /// on this: the destination of a GraphQL mutation is inside its query, and
    /// nothing in a path can say.
    ///
    /// A placeholder of the call's own is put into the path first, as one
    /// path segment, because the command puts it there: `projects/:p/issues
    /// --placeholder p=owner/repo` is aimed at `owner/repo`, and reading the
    /// path as written found no repository and fell through to `origin`.
    fn target(&self, placeholders: &Placeholders<'_>) -> Option<String> {
        self.positional
            .iter()
            .find_map(|word| repo_in_api_path(&placeholders.fill(word, None, true)))
    }
}

/// Whether a repository identity still depends on the command's API
/// placeholders. Resolution and ownership checks must use the same parser.
pub(crate) fn repository_placeholder(command: &str, text: &str) -> Result<bool> {
    Ok(Placeholders::of(command, &[])?.asks_for_repository(text))
}

/// `OWNER/REPO` out of a forge API path, in either forge's spelling.
///
/// GitHub puts it in the path (`repos/OWNER/REPO/pulls/1`); GitLab addresses a
/// project by one url-encoded id (`projects/OWNER%2FREPO`), which is the same
/// two names with the separator escaped.
fn repo_in_api_path(path: &str) -> Option<String> {
    // A whole URL is a legal endpoint, and a query string is no part of any
    // name: `repos/o/r/issues?state=open` names the same repository as
    // `https://api.github.com/repos/o/r`.
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let path = match path.split_once("://") {
        Some((_, rest)) => rest.split_once('/').map_or("", |(_, rest)| rest),
        None => path,
    };
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    for (index, segment) in segments.iter().enumerate() {
        if *segment == "repos"
            && let (Some(owner), Some(repo)) = (segments.get(index + 1), segments.get(index + 2))
        {
            return Some(format!("{owner}/{repo}"));
        }
        if *segment == "projects"
            && let Some(id) = segments.get(index + 1)
        {
            let decoded = id.replace("%2F", "/").replace("%2f", "/");
            // A numeric project id names a project this cannot resolve to
            // an owner, and guessing one would be a destination nobody
            // wrote.
            if decoded.contains('/') {
                return Some(decoded);
            }
        }
    }
    None
}

/// Every string anywhere under `value`, as prose or as a headline.
///
/// The one reader of a JSON document's keys, called by both the harness hook
/// (a tool call's arguments) and `gh api --input` (a request body), so the same
/// JSON gets the same checks whichever seam carries it.
///
/// Deliberately not a list of field names per harness and per tool to READ. A
/// server decides what to call the field holding a pull-request body, a release
/// note or a branch name, and a table of those names is a table that is missing
/// the one a new server just added -- silently, and in the green direction.
/// Reading them all costs a second pass over text that is already in memory;
/// missing one costs the whole seam. Every string is read, whatever its key.
///
/// What a key does decide is which CHECK a string gets, and only towards the
/// stricter one. A string whose nearest key is one the shim already treats as
/// a title in an `api` field -- [`API_TITLE_KEYS`] -- is a headline, and one
/// under a whole-message key -- [`API_MESSAGE_KEYS`] -- is a headline for its
/// first line and prose for the rest. That list fails the other way from a
/// table of fields to read: a title key it lacks leaves that string prose,
/// which is what every string here was judged as before, so a missing key costs
/// the lookalike pass on one field and never the seam. The lists are
/// this file's, so a key added for `gh api` is a key at the hook too.
///
/// The order is whatever the JSON reader hands back, which for an object is by
/// key rather than by the order somebody wrote the fields in. Nothing here
/// depends on it: the strings are joined and searched, and a rule that matched
/// only when two fields happened to be adjacent would be a rule about the
/// harness's serializer.
pub(crate) fn walk_strings(value: &serde_json::Value, key: Option<&str>, into: &mut Walked) {
    match value {
        serde_json::Value::String(text) => match key {
            Some(key) if API_TITLE_KEYS.contains(&key) => {
                into.headlines.push((key.to_owned(), text.clone()));
            }
            Some(key) if API_MESSAGE_KEYS.contains(&key) => {
                for subject in message_subjects(text.clone()) {
                    if subject.kind == Subject::HEADLINE {
                        into.headlines.push((key.to_owned(), subject.value));
                    } else {
                        into.prose.push(subject.value);
                    }
                }
            }
            _ => into.prose.push(text.clone()),
        },
        serde_json::Value::Array(items) => {
            for item in items {
                walk_strings(item, key, into);
            }
        }
        serde_json::Value::Object(fields) => {
            for (name, field) in fields {
                walk_strings(field, Some(name), into);
            }
        }
        _ => {}
    }
}

/// A tool call's strings, sorted by the check each gets. A headline keeps the
/// key it was found under, so a finding names `commit_title` or `subject`
/// rather than a generic "title" the call never said.
#[derive(Default)]
pub(crate) struct Walked {
    pub(crate) prose: Vec<String>,
    pub(crate) headlines: Vec<(String, String)>,
}

/// One field's value as the subjects it is, by its key: a title where the key
/// is a title's, a whole commit message where it is a message's, and prose
/// otherwise.
///
/// A title set through the API is the title `gh pr edit --title` sets, and a
/// merge subject set through it is `gh pr merge --subject`: both were judged
/// as prose here, so a lookalike that `--title` refuses walked through `-f
/// title=`. Read off the key, a closed list, and never off the path -- which
/// endpoint takes a `title` is the forge's to say, and a key named `title` is
/// a headline on every one of them.
fn field_subjects(subjects: &mut Vec<Subject>, key: &str, value: String) {
    if API_TITLE_KEYS.contains(&key) {
        subjects.push(Subject {
            kind: Subject::HEADLINE,
            value,
            added: None,
        });
    } else if API_MESSAGE_KEYS.contains(&key) {
        subjects.extend(message_subjects(value));
    } else {
        subjects.push(Subject {
            kind: "text",
            value,
            added: None,
        });
    }
}

/// A JSON document's strings as subjects, each by the check its key gives it.
fn walked_subjects(subjects: &mut Vec<Subject>, walked: Walked) {
    subjects.extend(walked.headlines.into_iter().map(|(_, value)| Subject {
        kind: Subject::HEADLINE,
        value,
        added: None,
    }));
    subjects.extend(walked.prose.into_iter().map(|value| Subject {
        kind: "text",
        value,
        added: None,
    }));
}

/// Every string in a JSON document, keyed as [`walk_strings`] reads it, or
/// nothing where the text is not one.
///
/// An `--input` file is a body, and a body that happens to be JSON hides its
/// text from a checker behind the encoding: `"body": "Generated with X\n"` is
/// one escaped string, and a prose rule reading the raw document reads the
/// escapes rather than the sentence. So the values are judged one at a time,
/// the way a `--field` value is, and by the key they sit under the way a
/// `--field` value is. A file that is NOT JSON is judged whole, which is what
/// it is.
///
/// One that starts as JSON and does not decode here is an error, never the
/// raw text: the forge's decoder takes documents this one refuses (a lone
/// surrogate escape, a number past `f64`, nesting past 128), and the raw text
/// of one still spells every escaped string as escapes.
fn json_strings(text: &str) -> std::result::Result<Option<Walked>, serde_json::Error> {
    // Deliberately strict, and deliberately not the YAML reader the rest of
    // this file uses on forge responses: YAML 1.2 is a superset of JSON, so an
    // ordinary Markdown body with a `Note: something` line parses as a mapping
    // and would be read for its "values" -- most of the body then reaching no
    // checker at all. A body is JSON when somebody wrote JSON.
    if !text.trim_start().starts_with(['{', '[', '"']) {
        return Ok(None);
    }
    let parsed = serde_json::from_str::<serde_json::Value>(text)?;
    let mut found = Walked::default();
    walk_strings(&parsed, None, &mut found);
    Ok(Some(found))
}

/// An `alias.<name>` set with `-c` on the command line, which outranks config.
fn command_line_alias(argv: &[String], word: &str) -> Option<String> {
    let wanted = format!("alias.{word}=");
    let mut index = 0;
    let mut value = None;
    while let Some(argument) = argv.get(index) {
        index += 1;
        // `-c` takes the word after it. `git` accepts no `-c=<setting>`, so
        // the pair is the only spelling there is.
        if argument != "-c" {
            continue;
        }
        if let Some(setting) = argv.get(index) {
            index += 1;
            if let Some(found) = setting.strip_prefix(&wanted) {
                value = Some(found.to_owned());
            }
        }
    }
    value
}

/// One alias out of what `glab alias list` printed.
///
/// The table can put a wrapped or multiline expansion on continuation rows
/// with no name. Its presentation does not say which line breaks belonged to
/// the expansion, so refuse those rows rather than judging only its first
/// line. Read the entire list even after finding the requested alias.
/// `gh` prints YAML, and is read by [`Shim::gh_alias`].
fn alias_in_list(text: &str, word: &str) -> Result<Option<String>> {
    let mut found = None;
    for line in text.lines() {
        if line.trim().is_empty() && !line.contains('\t') {
            continue;
        }
        let row = line.split_once([':', '\t', '=']);
        let Some((name, expansion)) = row.filter(|(name, _)| !name.trim().is_empty()) else {
            return Err(Fatal::new(format!(
                "glab: `glab alias list` printed a continuation or unread row ({line:?}), so \
                 whether {word:?} is an alias and its complete expansion could not be \
                 established. Nothing was published; run the command the alias stands for"
            )));
        };
        if name.trim() == word {
            found = Some(expansion.trim().to_owned());
        }
    }
    Ok(found)
}

/// An alias one invocation names, as the command's alias list holds it.
#[derive(Debug)]
struct Alias {
    /// The indices in argv of the words naming it: one, or two for a `gh`
    /// alias nested under a command group.
    at: Vec<usize>,
    /// Its name, as the list spells it.
    name: String,
    /// What it stands for, before any argument is put in.
    expansion: String,
}

/// argv with one alias expanded, and the name of the alias that was.
#[derive(Debug)]
pub(crate) struct Expanded {
    pub name: String,
    pub argv: Vec<String>,
}

/// A `gh` or `glab` alias's expansion with the arguments it was given put in,
/// and the arguments it runs after it: their `expandAlias`, step for step.
///
/// Each argument in turn replaces every `$N` that is its position, in the
/// expansion's TEXT, before that text is split into words -- so an argument
/// holding a space or a quote is split with the rest, as it is there. An
/// argument is put after the expansion instead, whole, once the expansion
/// holds no `$` at all; one that never held any runs every argument after it.
fn alias_arguments(expansion: &str, arguments: Vec<String>) -> (String, Vec<String>) {
    let mut expansion = expansion.to_owned();
    let mut extra = Vec::new();
    for (position, argument) in arguments.into_iter().enumerate() {
        if expansion.contains('$') {
            expansion = expansion.replace(&format!("${}", position + 1), &argument);
        } else {
            extra.push(argument);
        }
    }
    (expansion, extra)
}

/// Where [`shlex_split`] is in a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lexing {
    /// Between words.
    Between,
    /// In a word, outside quotes.
    Word,
    /// After a backslash outside quotes.
    Escaped,
    /// After a backslash inside double quotes.
    EscapedQuoted,
    /// Inside double quotes.
    Double,
    /// Inside single quotes.
    Single,
    /// In a comment, which runs to the end of the line.
    Comment,
}

/// Words as `github.com/google/shlex`'s `Split` reads them, which is the
/// splitter `gh` and `glab` both run on an alias's expansion once its
/// arguments are in.
///
/// Its state machine, state for state, so the reading is the command's and
/// not a neighbour's: space, tab, CR and LF separate words; a `#` that opens a
/// word comments out the rest of its line, while one inside a word is a
/// letter; a backslash takes the next character as a letter, inside double
/// quotes too, so `"a\b"` is `ab`; single quotes take everything up to the
/// next one; and a quoted empty word is a word. `None` where `Split` returns
/// an error: an unclosed quote, or a backslash at the end.
///
/// A POSIX splitter differs in two of those places. It kept `#c` as a word, so
/// with `hash` set to `pr comment $1`, `gh hash '5 #c -R' -b X` was read as `-R
/// -b` and the body `X` as an operand, while `gh` ran `pr comment 5 -b X`.
fn shlex_split(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut state = Lexing::Between;
    for letter in text.chars() {
        let space = matches!(letter, ' ' | '\t' | '\r' | '\n');
        state = match (state, letter) {
            (Lexing::Between, _) if space => Lexing::Between,
            (Lexing::Word, _) if space => {
                words.push(std::mem::take(&mut word));
                Lexing::Between
            }
            (Lexing::Between | Lexing::Word, '"') => Lexing::Double,
            (Lexing::Between | Lexing::Word, '\'') => Lexing::Single,
            (Lexing::Between | Lexing::Word, '\\') => Lexing::Escaped,
            (Lexing::Double, '"') | (Lexing::Single, '\'') => Lexing::Word,
            (Lexing::Double, '\\') => Lexing::EscapedQuoted,
            (Lexing::Comment, '\n') => Lexing::Between,
            (Lexing::Between, '#') | (Lexing::Comment, _) => Lexing::Comment,
            (Lexing::EscapedQuoted | Lexing::Double, _) => {
                word.push(letter);
                Lexing::Double
            }
            (Lexing::Single, _) => {
                word.push(letter);
                Lexing::Single
            }
            (Lexing::Between | Lexing::Word | Lexing::Escaped, _) => {
                word.push(letter);
                Lexing::Word
            }
        };
    }
    match state {
        Lexing::Between | Lexing::Comment => Some(words),
        Lexing::Word => {
            words.push(word);
            Some(words)
        }
        Lexing::Escaped | Lexing::EscapedQuoted | Lexing::Double | Lexing::Single => None,
    }
}

/// Whether an expansion still holds a `$` before a digit once the arguments
/// were put in, which both commands refuse as "not enough arguments".
fn lingering_argument(expansion: &str) -> bool {
    expansion
        .as_bytes()
        .windows(2)
        .any(|pair| pair.first() == Some(&b'$') && pair.get(1).is_some_and(u8::is_ascii_digit))
}

/// A ref as a person reads it: `refs/heads/` off, and nothing where the name
/// was empty.
fn shortened(refname: &str) -> Option<&str> {
    let name = refname
        .strip_prefix("refs/heads/")
        .or_else(|| refname.strip_prefix("refs/tags/"))
        .unwrap_or(refname);
    (!name.is_empty()).then_some(name)
}

/// The long option among `flags` that `argument` spells, whole or as the
/// prefix git accepts for it.
fn abbreviates<'f>(argument: &str, flags: &[&'f str]) -> Option<&'f str> {
    if argument.len() <= 2 || !argument.starts_with("--") || argument.contains('=') {
        return None;
    }
    flags
        .iter()
        .copied()
        .find(|flag| flag.starts_with(argument))
}

/// The branch `HEAD` names in the repository `globals` select, or `None` when
/// `HEAD` is detached.
fn current_branch(globals: &[String]) -> Result<Option<String>> {
    Ok(
        git::try_run_as_typed(globals, &["symbolic-ref", "--short", "HEAD"])?
            .map(|branch| branch.trim().to_owned())
            .filter(|branch| !branch.is_empty()),
    )
}

/// The remote a `git push` sends to, as git chooses it: the repository word,
/// else `--repo`, else `branch.<current>.pushRemote`, `remote.pushDefault`,
/// `branch.<current>.remote`, and `origin` last. A url or a path is returned
/// as typed.
fn push_remote(argv: &[String], globals: &[String], positional: &[&str]) -> Result<String> {
    if let Some(remote) = positional.get(1) {
        return Ok((*remote).to_owned());
    }
    // `--repo=<r>`, or `--repo <r>`: the grammar takes the next word as its
    // value, so it is never the positional above.
    let repo = argv
        .iter()
        .enumerate()
        .find_map(|(at, argument)| match argument.split_once('=') {
            Some((flag, value)) => abbreviates(flag, &["--repo"]).map(|_| value.to_owned()),
            None => abbreviates(argument, &["--repo"]).and_then(|_| argv.get(at + 1).cloned()),
        });
    if let Some(remote) = repo {
        return Ok(remote);
    }
    let branch = current_branch(globals)?;
    let mut keys = Vec::new();
    if let Some(branch) = &branch {
        keys.push(format!("branch.{branch}.pushRemote"));
    }
    keys.push(String::from("remote.pushDefault"));
    if let Some(branch) = &branch {
        keys.push(format!("branch.{branch}.remote"));
    }
    for key in keys {
        if let Some(remote) = git::try_run_as_typed(globals, &["config", "--get", &key])? {
            let remote = remote.trim();
            if !remote.is_empty() {
                return Ok(remote.to_owned());
            }
        }
    }
    Ok(String::from("origin"))
}

/// The url a push to `remote` goes to: its push url where it names a remote,
/// `pushurl` and `pushInsteadOf` included, and the word itself where it is a
/// url or a path, since that is how git then reads it.
///
/// ONE url, and a push that has more than one destination is refused here
/// rather than judged by the first. A remote with two `pushurl`s sends to both,
/// and a `remotes.<name>` group to every remote in it; the private half was the
/// one read and the public half went out under its verdict. A word that is no
/// remote, no group, and neither url- nor path-shaped is an option's value this
/// grammar misplaced -- it used to be read as a path on this machine, which is
/// no forge and so never public.
fn push_url(globals: &[String], remote: &str) -> Result<String> {
    let urls = git::try_run_as_typed(globals, &["remote", "get-url", "--push", "--all", remote])?
        .map(|listed| {
            listed
                .lines()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .map(str::to_owned)
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    if let Some((first, rest)) = urls.split_first() {
        if rest.iter().any(|url| !same_repository(first, url)) {
            return Err(Fatal::new(format!(
                "git: a push to {remote} goes to {} urls that are not one repository, and a \
                 destination is judged one at a time. Nothing was published; push to each \
                 by its url",
                urls.len()
            )));
        }
        return Ok(first.clone());
    }
    let group = git::try_run_as_typed(globals, &["config", "--get", &format!("remotes.{remote}")])?
        .unwrap_or_default();
    if !group.trim().is_empty() {
        return Err(Fatal::new(format!(
            "git: {remote} is a remote group ({}), and a destination is judged one at a \
             time. Nothing was published; push to each remote by name",
            group.trim()
        )));
    }
    if remote.contains(['/', ':']) || remote == "." || remote == ".." || Path::new(remote).exists()
    {
        return Ok(remote.to_owned());
    }
    Err(Fatal::new(format!(
        "git: {remote:?} is where this push was read as going, and it is no remote here, no \
         url and no path -- most likely the value of an option in front of it. Where the \
         push goes could not be established, so nothing was published; spell the option \
         as `--option=value`"
    )))
}

/// Whether two remote urls name the same repository on the same host.
fn same_repository(one: &str, other: &str) -> bool {
    one == other
        || (git::host(one) == git::host(other)
            && git::owner_repo(one).is_some()
            && git::owner_repo(one) == git::owner_repo(other))
}

/// The names one reading of a `git push` command line would publish.
///
/// The subcommand, then the remote, then the refspecs: both leading words are
/// positions rather than names, since `push` is the verb the shim matched on
/// and a remote is a local nickname that is not itself published.
fn refspec_names(positional: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    for argument in positional.iter().skip(2) {
        // `+topic:topic` is `topic:topic`, forced. The `+` is grammar and no
        // part of any name, and leaving it on is a name no rule recognises: a
        // pattern standing in front of `fix/acme-outage` saw `+fix/acme-outage`
        // and reported clean, so the force-push was the way past it.
        let spec = argument.strip_prefix('+').unwrap_or(argument);
        // A refspec is `src:dst`; both halves are published, and `refs/heads/`
        // is noise rather than name.
        names.extend(spec.split(':').filter_map(shortened).map(str::to_owned));
    }
    names
}

/// Global options that take the word AFTER them, per command.
///
/// Grammar rather than policy, which is why it lives here and not in a
/// `[[shim]]` table: a table names the flags whose values this shim publishes,
/// and nothing in one says what `git -c` does. Skipping only the table's own
/// flags left `git -c user.name=x push origin topic` reading `user.name=x` as
/// the verb and `push` as the noun -- a pair no `match` list contains, so the
/// shim decided a push to a public forge was none of its business and exec'd it
/// unexamined, printing nothing and exiting 0.
///
/// `--git-dir`, `--work-tree`, `--namespace` and `--config-env` are documented
/// with an `=` and accepted both ways by `git.c`, so both spellings are here:
/// the `=` form is split off before this table is consulted.
///
/// The `push` half of git's vocabulary is here for a second reason, and it is
/// the collector's rather than the matcher's: `collect_git_refs` reads the
/// refspecs out of the POSITIONS, and an option between `push` and its refspecs
/// that nothing can classify shifts every one of them by one. The two readings
/// then disagree about which words are being published, which is a
/// could-not-look and is reported as one -- so `git push -f origin topic`,
/// which nobody would call ambiguous, has to be a word this table knows.
const VALUE_OPTIONS: &[(&str, &[&str])] = &[
    (
        "git",
        &[
            "-c",
            "-C",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--config-env",
            "--super-prefix",
            // Value-taking globals git documents with a following word. Their
            // absence was not theoretical: `git --attr-source HEAD push origin`
            // read `origin` as the refspec and the branch actually going out
            // was checked nowhere.
            "--attr-source",
            "--list-cmds",
            // `git push`'s own value-taking options.
            "--repo",
            "-o",
            "--push-option",
            "--receive-pack",
            "--exec",
            // `--recurse-submodules check <remote>` is how git reads it: the
            // next word is the mode. Listed as taking nothing, the mode was
            // read as the remote and the remote as a refspec.
            "--recurse-submodules",
        ],
    ),
    ("gh", &["-R", "--repo"]),
    ("glab", &["-R", "--repo"]),
];

/// Global options that take nothing, per command.
///
/// Listed for the sake of the ones that are NOT listed. An option neither table
/// knows leaves the word after it ambiguous, and an ambiguity is reported out
/// loud -- so `git --no-pager status` would warn about a line with no
/// subcommand this shim wants, every time it is typed, if the harmless half of
/// git's grammar were left out.
///
/// `--exec-path` with no `=` prints a path and exits rather than taking a
/// value, which is why it is on this side.
const BARE_OPTIONS: &[(&str, &[&str])] = &[
    (
        "git",
        &[
            "-v",
            "--version",
            "-h",
            "--help",
            "-p",
            "--paginate",
            "-P",
            "--no-pager",
            "--bare",
            "--exec-path",
            "--html-path",
            "--man-path",
            "--info-path",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--no-optional-locks",
            "--no-advice",
            "--literal-pathspecs",
            "--no-literal-pathspecs",
            "--glob-pathspecs",
            "--noglob-pathspecs",
            "--icase-pathspecs",
            "--no-icase-pathspecs",
            // `git push`'s own options that take nothing, for the reason the
            // table above gives: a refspec whose position an unclassified
            // option shifted is a refspec two readings disagree about, and
            // `git push -f origin topic` is not an invocation anybody should
            // have to hear a doubt about. Where one of these words means
            // something else under another verb -- `-n` takes a count on `git
            // log` -- the pair both readings land on is unnamed either way, so
            // the collision costs nothing this shim reads.
            "--all",
            "--mirror",
            "--tags",
            "--follow-tags",
            "-f",
            "--force",
            "--force-with-lease",
            "--no-force-with-lease",
            "--force-if-includes",
            "--no-force-if-includes",
            "-u",
            "--set-upstream",
            "-d",
            "--delete",
            "-n",
            "--dry-run",
            "--porcelain",
            "--prune",
            "--atomic",
            "--no-atomic",
            "--thin",
            "--no-thin",
            "--signed",
            "--no-signed",
            "--verify",
            "--no-verify",
            "--no-recurse-submodules",
            "--progress",
            "--no-progress",
            "-q",
            "--quiet",
            "--verbose",
            "-4",
            "--ipv4",
            "-6",
            "--ipv6",
        ],
    ),
    ("gh", &["--help", "--version"]),
    ("glab", &["--help", "--version"]),
];

fn listed(table: &[(&str, &[&str])], command: &str, flag: &str) -> bool {
    table
        .iter()
        .any(|(name, flags)| *name == command && flags.contains(&flag))
}

/// Whether an option before the subcommand takes the word after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arity {
    /// It takes none, so the next word is the next word.
    Bare,
    /// It takes the word after it, which is therefore not a subcommand.
    Value,
    /// Nothing here can say, so both readings are possible and the shim has to
    /// answer for both.
    Unknown,
}

/// One reading of argv: the first two words that are neither an option nor an
/// option's value, and the first option that could have been read either way.
#[derive(Debug)]
struct Words {
    verb: String,
    noun: String,
    unclear: Option<String>,
    /// How many options this table could not classify.
    ///
    /// Kept beside `unclear`, which names only the first, because the two
    /// answer different questions. The name is for the reader of a refusal; the
    /// count is what says whether the two readings `reading()` tries are the
    /// WHOLE space. `words()` applies `unknown_takes_value` uniformly, so one
    /// unclassified option has exactly two readings and both are tried, while N
    /// of them have 2^N and two are.
    unclear_count: usize,
}

/// One walk of argv: the positional words it found, and what it could not
/// classify on the way. `Words` is the first two of them named; a positional
/// collector is all of them.
#[derive(Debug)]
struct Scanned<'a> {
    positional: Vec<&'a str>,
    /// Where in argv the first positional word was, which is the one an alias
    /// mechanism expands. A name is not enough to put an expansion back: the
    /// words before it are the command's global options and have to stay in
    /// front of whatever the alias turns out to be.
    first: Option<usize>,
    unclear: Option<String>,
    unclear_count: usize,
}

/// What a shim can say about an invocation from argv alone.
#[derive(Debug)]
enum Reading {
    /// A `match` entry names it, under a reading of the options this shim can
    /// defend.
    Named,
    /// No entry names it, and every word before the subcommand was accounted
    /// for.
    Absent,
    /// The subcommand could not be located. This option sits before it, nothing
    /// here says whether the word after it is its value, and the two readings
    /// disagree about which word the subcommand even is -- neither of them
    /// matching. Not the same answer as `Absent`, and folding it into one is
    /// how a guard reports a pass over an invocation it never identified.
    Unclear(String),
}

impl Shim {
    /// Whether a flag this table names takes the word after it as its value.
    fn takes_value(&self, flag: &str) -> bool {
        in_list(&self.target_flags, flag)
            || in_list(&self.text_flags, flag)
            || in_list(&self.title_flags, flag)
            || in_list(&self.message_flags, flag)
            || in_list(&self.file_flags, flag)
            || in_list(&self.path_flags, flag)
    }

    /// What this option does to the word after it.
    fn arity(&self, flag: &str) -> Arity {
        let spelt = self.arity_as_spelt(flag);
        if spelt != Arity::Unknown || self.command != "git" {
            return spelt;
        }
        // git's own two shorthands, which `git push -uf` and `git push
        // --push-opt x` are everyday uses of. Read as options nobody knows,
        // the first was refused and the second had its value read as the
        // remote.
        if flag.starts_with("--") {
            return self.arity_of_prefix(flag);
        }
        // `-uf` is `-u -f`. Every letter but the last takes nothing or the
        // cluster is not one; the last decides what happens to the next word.
        let letters: Vec<String> = flag
            .chars()
            .skip(1)
            .map(|letter| format!("-{letter}"))
            .collect();
        let Some((last, front)) = letters.split_last() else {
            return Arity::Unknown;
        };
        if front.is_empty()
            || !front
                .iter()
                .all(|letter| self.arity_as_spelt(letter) == Arity::Bare)
        {
            return Arity::Unknown;
        }
        self.arity_as_spelt(last)
    }

    fn arity_as_spelt(&self, flag: &str) -> Arity {
        if self.takes_value(flag) || listed(VALUE_OPTIONS, &self.command, flag) {
            Arity::Value
        } else if in_list(&self.skip_flags, flag)
            || in_list(&self.web_flags, flag)
            || listed(BARE_OPTIONS, &self.command, flag)
        {
            Arity::Bare
        } else {
            Arity::Unknown
        }
    }

    /// A long option git accepts by an unambiguous prefix. Where the options it
    /// could be agree about the next word, that is the answer; where they do
    /// not, or it is a prefix of none, nothing here can say.
    fn arity_of_prefix(&self, flag: &str) -> Arity {
        let candidates = |table: &[(&str, &[&str])]| {
            table
                .iter()
                .filter(|(name, _)| *name == self.command)
                .flat_map(|(_, flags)| flags.iter())
                .any(|known| known.starts_with("--") && known.starts_with(flag))
        };
        match (candidates(VALUE_OPTIONS), candidates(BARE_OPTIONS)) {
            (true, false) => Arity::Value,
            (false, true) => Arity::Bare,
            _ => Arity::Unknown,
        }
    }

    /// The verb and the noun of an invocation, under one reading of the options
    /// nothing here can classify.
    ///
    /// Reading `argv[0]` and `argv[1]` is not the same question. Every one of
    /// these CLIs takes options before the subcommand, and `gh --repo
    /// owner/name issue create -t ...` positionally yields the pair
    /// `--repo:owner/name` -- which no `match` list contains, so the shim
    /// decides the invocation is none of its business and execs a publishing
    /// command unexamined. Nothing is printed and the exit code is 0, which is
    /// the shape of failure this tool exists to refuse.
    ///
    /// `unknown_takes_value` is the reading applied to an option neither this
    /// table nor the grammar above names, and it is a parameter because neither
    /// answer is safe alone: assume it takes nothing and `git -c user.name=x
    /// push` loses `push`; assume it takes the next word and `gh --draft pr
    /// create` loses `pr`. Both readings are tried, and where they disagree the
    /// caller hears that rather than a verdict.
    fn words(&self, argv: &[String], unknown_takes_value: bool) -> Words {
        let scanned = self.scan(argv, unknown_takes_value, 2);
        let mut found = scanned.positional.into_iter();
        Words {
            verb: found.next().unwrap_or_default().to_owned(),
            noun: found.next().unwrap_or_default().to_owned(),
            unclear: scanned.unclear,
            unclear_count: scanned.unclear_count,
        }
    }

    /// One walk of argv, stopping once `stop_after` positional words are found.
    fn scan<'a>(
        &self,
        argv: &'a [String],
        unknown_takes_value: bool,
        stop_after: usize,
    ) -> Scanned<'a> {
        let mut found: Vec<&str> = Vec::new();
        let mut first: Option<usize> = None;
        let mut unclear: Option<String> = None;
        let mut unclear_count = 0usize;
        let mut index = 0;
        while let Some(argument) = argv.get(index) {
            index += 1;
            // `--` ends the options. Everything after it is positional however
            // it is spelt.
            if argument == "--" {
                if first.is_none() && argv.get(index).is_some() {
                    first = Some(index);
                }
                found.extend(
                    argv.get(index..)
                        .unwrap_or_default()
                        .iter()
                        .map(String::as_str),
                );
                break;
            }
            if argument.starts_with('-') && argument != "-" {
                // `--flag=value` carries its value in the same word; `--flag
                // value` takes the next one.
                let inline = argument.starts_with("--") && argument.contains('=');
                let flag = if inline {
                    argument
                        .split_once('=')
                        .map_or(argument.as_str(), |(flag, _)| flag)
                } else {
                    argument.as_str()
                };
                if !inline {
                    match self.arity(flag) {
                        Arity::Value => index += 1,
                        Arity::Bare => {}
                        Arity::Unknown => {
                            // Only where there IS a word after it. An option at
                            // the end of argv took nothing whatever its grammar
                            // says, and `gh --version` is not an invocation
                            // whose subcommand went missing.
                            if argv.get(index).is_some() {
                                unclear_count += 1;
                                if unclear.is_none() {
                                    unclear = Some(flag.to_owned());
                                }
                                if unknown_takes_value {
                                    index += 1;
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if first.is_none() {
                first = Some(index - 1);
            }
            found.push(argument);
            if found.len() >= stop_after {
                break;
            }
        }
        Scanned {
            positional: found,
            first,
            unclear,
            unclear_count,
        }
    }

    /// This command line with its built-in verb aliases resolved, and whether
    /// `match` names it, so that a checker behind this table is asked about it.
    /// For `uphold hook`, which reads the line and does not run it.
    ///
    /// An alias of the user's own is not expanded: that is a process for each
    /// command that names no verb here, and the shim expands it when it runs.
    pub(crate) fn as_read(&self, argv: &[String]) -> (Vec<String>, bool) {
        let words = self.canonical(argv);
        let named = !matches!(self.reading(&words), Reading::Absent);
        (words, named)
    }

    /// Whether a `match` entry names the pair one reading found.
    fn names(&self, words: &Words) -> bool {
        in_list(&self.match_, &format!("{}:{}", words.verb, words.noun))
            || in_list(&self.match_, &format!("{}:*", words.verb))
    }

    /// Whether this invocation is one the shim has anything to say about, and
    /// where it cannot tell, that it cannot tell.
    fn reading(&self, argv: &[String]) -> Reading {
        if in_list(&self.match_, "*") {
            return Reading::Named;
        }
        let bare = self.words(argv, false);
        if self.names(&bare)
            || (self.forge_path(argv).is_some() && self.names(&self.verb_words(argv)))
        {
            return Reading::Named;
        }
        // One reading found nothing; the other is what an option that DOES take
        // a value would have left, and a `match` hit under it is a hit. Matching
        // under either reading errs towards checking, which is the direction
        // this whole seam exists to err in.
        let valued = self.words(argv, true);
        if self.names(&valued) {
            return Reading::Named;
        }
        // Nothing was read either way, so the answer is the answer.
        let Some(flag) = bare.unclear else {
            return Reading::Absent;
        };
        // EXACTLY ONE unclassified option and the two readings above were the
        // whole space, so "no checker ran" is a conclusion rather than a doubt.
        // `words` applies `unknown_takes_value` uniformly: with one such option
        // the only readings are "it took the next word" and "it did not", both
        // were asked, and both said no. With two or more there are 2^N and only
        // two were tried, which is where the doubt is real.
        if bare.unclear_count <= 1 {
            return Reading::Absent;
        }
        // Past one, the readings are a sample rather than the space, so the
        // older test stands: they leave the SUBCOMMAND in doubt only where they
        // disagree about which word it is. `git log -1 --oneline` is `log`
        // whether `-1` swallows the word after it or not, and `-1` sits after
        // the subcommand besides.
        if bare.verb == valued.verb && bare.noun == valued.noun {
            return Reading::Absent;
        }
        // And a disagreement about the noun alone is no doubt where no entry
        // names this verb with any noun: whichever word it is, no `match` entry
        // could have named the pair. `git diff -U0 --no-ext-diff --staged .` is
        // `diff` under both readings and only `.` moves, and calling it unclear
        // wrote a line to stderr under every `gitleaks git --staged`, which
        // gitleaks reads as a failed diff and answers by scanning nothing.
        if bare.verb == valued.verb && !self.names_a_noun_of(&bare.verb) {
            return Reading::Absent;
        }
        Reading::Unclear(flag)
    }

    /// Whether any `match` entry names this verb, whatever noun it pairs it
    /// with.
    fn names_a_noun_of(&self, verb: &str) -> bool {
        self.match_.iter().any(|entry| {
            entry
                .split_once(':')
                .is_some_and(|(named, _)| named == verb)
        })
    }

    /// argv as the command itself will read it, with an alias in the verb
    /// position expanded once.
    ///
    /// `Ok(None)` where the word is not an alias, or where this command has no
    /// alias mechanism at all. `Err` where the word MIGHT be one and nothing
    /// here could say -- a `!shell` alias, an alias list that could not be
    /// read -- because "could not look" is not "no alias", and the difference
    /// is a push.
    ///
    /// The gap this closes. A `match` list names verbs literally, and every one
    /// of these commands lets a person rename a verb: `git -c alias.p=push p
    /// origin HEAD:refs/heads/x` and a persisted `[alias] p = push` both
    /// present the verb `p`, which no list contains -- so the shim decided a
    /// push to a public forge was none of its business, printed nothing, and
    /// exited 0. Reproduced against the built binary on PATH.
    ///
    /// Asked only where nothing matched, so an ordinary `git push` pays no
    /// process for it, and the expansion is asked of the REAL command rather
    /// than of whatever PATH resolves: the shim is what PATH resolves, and
    /// asking it would be this function calling itself without bound.
    fn expand_alias(&self, root: &Path, argv: &[String]) -> Result<Option<Expanded>> {
        if !ALIAS_COMMANDS.contains(&self.command.as_str()) {
            return Ok(None);
        }
        // The word the command would expand, found where it finds it. `gh`
        // registers each alias as a command of its own, so cobra finds it the
        // way it finds `pr` -- past `--edit-last 5`, which the root takes for
        // an option and its value. `git` reads its global options first, which
        // its own grammar here does.
        let index = self.forge_path(argv).map_or_else(
            || self.scan(argv, false, 1).first,
            |path| path.first().copied(),
        );
        let Some((index, word)) = index.and_then(|index| Some((index, argv.get(index)?.as_str())))
        else {
            return Ok(None);
        };
        let Some(Alias {
            at,
            name,
            expansion,
        }) = self.alias_expansion(root, argv, index, word)?
        else {
            return Ok(None);
        };
        // `glab` expands an alias only where it is the first word
        // (`expand.ExpandAlias`, `args[1]`), and runs one anywhere else as no
        // command at all. That is read as unclear rather than as nothing to
        // check: the answer rests on one version's source.
        if self.command == "glab" && index != 0 {
            return Err(Fatal::new(format!(
                "glab: {word:?} is an alias, and it stands after an option, where glab does not \
                 expand one, so which invocation this is could not be established. Nothing was \
                 published; put the alias first, or run the command it stands for"
            )));
        }
        // `!` is git's and gh's spelling for "run this through a shell", and
        // what the shell then runs is not a verb any table can match. It may
        // well be a push. Naming it as unreadable is the only honest answer.
        if expansion.starts_with('!') {
            return Err(Fatal::new(format!(
                "{}: {name:?} is an alias for a shell command ({expansion:?}), and what a shell \
                 runs is not an invocation this shim can read. Nothing was published; run the \
                 command the alias stands for, or take the alias off",
                self.command
            )));
        }
        let before = argv.get(..index).unwrap_or_default().iter().cloned();
        let after = argv.get(index + 1..).unwrap_or_default().iter().cloned();
        // `git` keeps its global options in front of the expansion and puts
        // no argument into it.
        if self.command == "git" {
            let expanded = self.split_alias(&name, &expansion)?;
            self.expands_to_something(&name, &expanded)?;
            return Ok(Some(Expanded {
                name,
                argv: before.chain(expanded).chain(after).collect(),
            }));
        }
        // `gh` hands the alias every other word, those before it included
        // (`NewCmdAlias`, with flag parsing off), and `glab` the words after
        // it. Each puts them into the expansion where it says `$1`, `$2`, ...
        // and runs the rest after it -- so `pc` for `pr comment $1 -b "$2"`
        // makes `gh pc 5 X` the comment `X`, and reading the expansion as
        // written judged the literal `$2` while `X` was published.
        // Every word but the alias's name: cobra takes the words of the path
        // out (`argsMinusFirstX`), so a nested alias such as `pr say` hands
        // in what stands around both of its words.
        let arguments = argv
            .iter()
            .enumerate()
            .filter(|(position, _)| !at.contains(position))
            .map(|(_, argument)| argument.clone())
            .collect();
        let (expansion, extra) = alias_arguments(&expansion, arguments);
        if lingering_argument(&expansion) {
            return Err(Fatal::new(format!(
                "{}: {name:?} is an alias whose expansion still asks for an argument after \
                 those given were put in ({expansion:?}), which the command refuses, so which \
                 invocation this is could not be established. Nothing was published",
                self.command
            )));
        }
        let expanded = self.split_alias(&name, &expansion)?;
        self.expands_to_something(&name, &expanded)?;
        Ok(Some(Expanded {
            name,
            argv: expanded.into_iter().chain(extra).collect(),
        }))
    }

    /// The `gh` alias this argv invokes, out of what `gh alias list` printed.
    ///
    /// `gh` prints its aliases as the YAML its config holds them in, and a
    /// line reader read that YAML as text: `note2: 'pr comment $1 --body
    /// "Note: $2"'` split at its first colon kept the quotes, a block scalar
    /// (`ml: |-`) was the expansion `|-`, and `sh1: '!echo hi'` never began
    /// with the `!` that refuses a shell alias. Each was a body published with
    /// nothing reading it. Decoded as YAML here, by the reader this tool
    /// already carries, and output that is not a map of names to expansions
    /// is exit 2 rather than read some other way.
    ///
    /// An alias's name is split into words as `gh` splits it, and the words
    /// are found where cobra finds them: `gh alias set 'pr say' ...` puts
    /// `say` under `pr`, so `gh pr say 5 X` runs it. Two words is as deep as
    /// the path here goes, so a name of three whose first two match is exit
    /// 2, and so is an argv two names match.
    fn gh_alias(&self, text: &str, argv: &[String]) -> Result<Option<Alias>> {
        let aliases: BTreeMap<String, String> = if text.trim().is_empty() {
            BTreeMap::new()
        } else {
            serde_saphyr::from_str(text).map_err(|error| {
                Fatal::new(format!(
                    "gh: `gh alias list` printed something that is not the YAML map of names \
                     to expansions gh 2 prints ({error}), so whether this invocation is an \
                     alias could not be established. Nothing was published"
                ))
            })?
        };
        let path = self.forge_path(argv).unwrap_or_default();
        let words: Vec<&str> = path
            .iter()
            .filter_map(|index| argv.get(*index).map(String::as_str))
            .collect();
        let mut found = Vec::new();
        for (key, expansion) in aliases {
            // gh registers no alias whose name does not split.
            let Some(name) = shlex_split(&key) else {
                continue;
            };
            let matched = name
                .iter()
                .zip(&words)
                .take_while(|(said, typed)| said == *typed)
                .count();
            if matched == 0 || matched < name.len().min(2) {
                continue;
            }
            if name.len() > 2 {
                return Err(Fatal::new(format!(
                    "gh: {key:?} is an alias of more than two words that this invocation may \
                     name, and the shim reads an alias's name only as deep as two words, so \
                     which invocation this is could not be established. Nothing was published"
                )));
            }
            found.push(Alias {
                at: path.get(..name.len()).unwrap_or_default().to_vec(),
                name: key,
                expansion,
            });
        }
        if found.len() > 1 {
            return Err(Fatal::new(format!(
                "gh: this invocation names more than one alias ({}), so which one gh runs could \
                 not be established. Nothing was published",
                found
                    .iter()
                    .map(|alias| format!("{:?}", alias.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        Ok(found.pop())
    }

    /// argv with the aliases it names expanded, as the command expands them.
    ///
    /// An alias is a word the command expands before it decides anything, so
    /// a shim that reads argv without expanding it is reading a different
    /// command line from the one that runs. Asked only where nothing matched:
    /// a `match` hit is already the answer, and the lookup is a process.
    ///
    /// A forge CLI's reading is Unclear where the table cannot classify the
    /// options before the verb, but its parser's own reading is not: `gh
    /// --attach a.png --edit-last 5 pc` runs the alias `pc` wherever `pc`
    /// names one, so the alias is asked about there too. What it expands to
    /// may spell a verb by a built-in alias in turn.
    ///
    /// `gh` runs an alias by handing its expansion back to its own root
    /// command (`root.SetArgs`, `root.Execute`), so an expansion that names
    /// another alias runs that one in turn: with `a2` set to `pr comment 5 -b`
    /// and `a1` to `a2 $1`, `gh a1 X` comments `X`, and one expansion read `a2
    /// X`, which no table matched. `git` also follows chains of aliases. So a
    /// `git` or `gh` expansion is expanded again until it names no alias. An
    /// alias met twice on the way is a loop, and a chain longer than
    /// [`ALIAS_DEPTH`] is not followed further; both are exit 2.
    /// `glab` expands once, before cobra runs, and an expansion that names
    /// another alias is no command there.
    fn expand_aliases(&self, root: &Path, mut words: Vec<String>) -> Result<Vec<String>> {
        let mut seen: Vec<String> = Vec::new();
        loop {
            let expanded = match self.reading(&words) {
                Reading::Absent => self.expand_alias(root, &words)?,
                Reading::Unclear(_) if self.forge_path(&words).is_some() => {
                    self.expand_alias(root, &words)?
                }
                Reading::Named | Reading::Unclear(_) => None,
            };
            let Some(Expanded { name, argv: next }) = expanded else {
                return Ok(words);
            };
            if seen.contains(&name) {
                return Err(Fatal::new(format!(
                    "{}: the alias {name:?} expands, through {}, to itself, so which invocation \
                     this is could not be established. Nothing was published",
                    self.command,
                    seen.iter()
                        .map(|alias| format!("{alias:?}"))
                        .collect::<Vec<_>>()
                        .join(" and ")
                )));
            }
            if seen.len() == ALIAS_DEPTH {
                return Err(Fatal::new(format!(
                    "{}: the alias {:?} expands to an alias more than {ALIAS_DEPTH} deep, which \
                     the shim does not follow, so which invocation this is could not be \
                     established. Nothing was published",
                    self.command,
                    seen.first().map_or("", String::as_str)
                )));
            }
            seen.push(name);
            words = self.canonical(&next);
            if self.command == "glab" {
                return Ok(words);
            }
        }
    }

    /// Refuse an alias that expands to no word at all.
    fn expands_to_something(&self, word: &str, expanded: &[String]) -> Result<()> {
        if expanded.is_empty() {
            return Err(Fatal::new(format!(
                "{}: {word:?} is an alias for nothing, so which invocation this is could not be \
                 established. Nothing was published",
                self.command
            )));
        }
        Ok(())
    }

    /// An alias's expansion as the words the command will run.
    ///
    /// git's `split_cmdline` honours single quotes, double quotes and
    /// backslashes, so `commit -m "a b"` is three words; split on whitespace it
    /// was four, and every positional word after `"a` moved one place along --
    /// half the quoted value read as the remote, and the remote as a refspec
    /// standing where the pushed branch should have been read. A shell's
    /// splitter agrees with git's everywhere but three places, and each is
    /// closed here rather than left to whichever reading it happens to get:
    ///
    /// - A backslash. git escapes any character with one, inside double quotes
    ///   too; a shell escapes only `$`, `` ` ``, `"` and `\` there, so
    ///   `"ac\me"` is `acme` to git and `ac\me` here, a name no rule matches.
    /// - A carriage return, which git reads as a word break and a shell as a
    ///   letter.
    /// - A `#` that opens a word, which a shell reads as a comment and git as a
    ///   letter, so `push origin #acme` lost its refspec. It is stood in for
    ///   by NUL, which the splitter treats as a letter and which neither argv
    ///   nor a config value can carry, and put back after.
    ///
    /// The first two are refused with NUL, the stand-in, rather than
    /// reimplemented. They are rare in a git alias, and a second splitter
    /// written here to cover them is a second thing to keep in step with git.
    ///
    /// `gh` and `glab` split with `google/shlex`, which is not git's splitter
    /// and not a shell's either: it reads a word-initial `#` as a comment, as
    /// a shell does, and takes a backslash inside double quotes as an escape,
    /// as git does. That one is [`shlex_split`], whole, because the text it
    /// splits holds the arguments put into the expansion -- argv, which a
    /// person writes on every call, not a config value written once.
    fn split_alias(&self, word: &str, expansion: &str) -> Result<Vec<String>> {
        if self.command != "git" {
            return shlex_split(expansion).ok_or_else(|| {
                Fatal::new(format!(
                    "{}: {word:?} is an alias whose expansion, with its arguments put in, has an \
                     unclosed quote or ends in a backslash ({expansion:?}), which the command \
                     refuses, so which invocation this is could not be established. Nothing \
                     was published",
                    self.command
                ))
            });
        }
        if expansion.contains(['\\', '\r', '\0']) {
            return Err(Fatal::new(format!(
                "{}: {word:?} is an alias whose expansion ({expansion:?}) carries a backslash \
                 or a carriage return, which git and this shim split differently, so which \
                 invocation this is could not be established. Nothing was published; run the \
                 command the alias stands for, or take the alias off",
                self.command
            )));
        }
        let words = shell_words::split(&expansion.replace('#', "\0")).map_err(|_| {
            Fatal::new(format!(
                "{}: {word:?} is an alias with an unclosed quote ({expansion:?}), so which \
                 invocation this is could not be established. Nothing was published; close the \
                 quote, or take the alias off",
                self.command
            ))
        })?;
        Ok(words
            .into_iter()
            .map(|split| split.replace('\0', "#"))
            .collect())
    }

    /// What this command says one word expands to, asked of the real command.
    fn alias_expansion(
        &self,
        root: &Path,
        argv: &[String],
        index: usize,
        word: &str,
    ) -> Result<Option<Alias>> {
        let one = |expansion: String| Alias {
            at: vec![index],
            name: word.to_owned(),
            expansion,
        };
        // A `-c alias.p=push` on the command line outranks the config file,
        // and reading it costs no process. The persisted alias below is the
        // case that needs one.
        if self.command == "git"
            && let Some(value) = command_line_alias(argv.get(..index).unwrap_or_default(), word)
        {
            return Ok(Some(one(value)));
        }
        let own = std::env::current_exe().ok();
        let Some(real) = real_command(&self.command, own.as_deref()) else {
            return Err(Fatal::new(format!(
                "{0}: {word:?} names no subcommand this shim stands in front of, and whether it \
                 is an alias for one could not be asked -- there is no {0} on PATH but this \
                 shim. Nothing was published",
                self.command
            )));
        };
        let query: &[&str] = if self.command == "git" {
            &["config", "--get"]
        } else {
            &["alias", "list"]
        };
        // Marked as a probe although it is run by path rather than by name,
        // because "the real command" is what PATH said and PATH can say a shim
        // of somebody else's, which resolves the name again and reaches this
        // binary. Unmarked, that arrival was a fresh invocation asking the same
        // question, and the twenty-nine thousand `gh alias list` processes
        // `HANDED` describes were this line.
        let mut command = inner_tool(&real);
        let globals = argv.get(..index).unwrap_or_default();
        if self.command == "git" {
            // Resolve every link in the same repository and configuration as
            // the invocation, including globals retained by earlier links.
            // Run where the invocation was typed, not at the policy root: a
            // relative `-C`, `--git-dir` or `--work-tree` among those globals
            // names a path from the caller's directory, and git resolves it
            // from its own. At the root, `git -C ../sibling status` typed in a
            // subdirectory asked about a directory that does not exist.
            command.args(globals);
        } else {
            command.current_dir(root);
        }
        command.args(query);
        if self.command == "git" {
            command.arg(format!("alias.{word}"));
        }
        let output = command.output().map_err(|error| {
            Fatal::new(format!(
                "{}: could not ask whether {word:?} is an alias ({error}). Nothing was published",
                self.command
            ))
        })?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        if self.command == "git" {
            // `--get` exits 1 for a key that is not set, which is an answer:
            // this word is not an alias. Anything else is git failing to look.
            return match output.status.code() {
                Some(0) => Ok(Some(one(text.trim().to_owned()))),
                Some(1) => Ok(None),
                status => {
                    // A `-c` setting can carry a credential in its value
                    // (`http.extraHeader`) or in its key
                    // (`http.https://user:token@host/.extraHeader`), and this
                    // line lands in CI logs, so neither half is printed.
                    // git's stderr echoes a malformed key (`key does not
                    // contain a section: <key>`), so each setting, and its key
                    // alone, is taken out of that too.
                    // `--config-env <key>=<variable>` names a key the same
                    // way, in either spelling.
                    let mut asked = vec!["git".to_owned()];
                    let mut hidden: Vec<&str> = Vec::new();
                    let mut after_setting = false;
                    for global in globals {
                        let attached = global.strip_prefix("--config-env=");
                        if let Some(setting) =
                            attached.or_else(|| after_setting.then_some(global.as_str()))
                        {
                            asked.push(if attached.is_some() {
                                "--config-env=<redacted>".to_owned()
                            } else {
                                "<redacted>".to_owned()
                            });
                            hidden.push(setting);
                            hidden.extend(setting.split_once('=').map(|(key, _)| key));
                        } else {
                            asked.push(global.clone());
                        }
                        after_setting = global == "-c" || global == "--config-env";
                    }
                    asked.extend(["config".into(), "--get".into(), format!("alias.{word}")]);
                    let exited = status.map_or_else(
                        || "was ended by a signal".to_owned(),
                        |code| format!("exited {code}"),
                    );
                    // Longest first: a key that is a prefix of a later one
                    // (`http.https` before `http.https://user:token@...`)
                    // would otherwise cut the later one before it is matched.
                    hidden.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
                    let mut said = String::from_utf8_lossy(&output.stderr).into_owned();
                    for secret in hidden.iter().filter(|secret| !secret.is_empty()) {
                        said = said.replace(secret, "<redacted>");
                    }
                    let said = said.trim();
                    let said = if said.is_empty() {
                        String::new()
                    } else {
                        format!(": {said}")
                    };
                    Err(Fatal::new(format!(
                        "git: `{}` {exited}{said}\n\nSo whether {word:?} is an alias for a \
                         subcommand this shim checks could not be established. Nothing was \
                         published",
                        shell_words::join(&asked)
                    )))
                }
            };
        }
        if !output.status.success() {
            return Err(Fatal::new(format!(
                "{0}: `{0} alias list` failed, so whether {word:?} is an alias for a subcommand \
                 this shim checks could not be established. Nothing was published",
                self.command
            )));
        }
        if self.command == "gh" {
            return self.gh_alias(&text, argv);
        }
        Ok(alias_in_list(&text, word)?.map(one))
    }

    /// This table, with the flag lists of whichever `[[shim.verbs]]` entry
    /// names the verb being invoked.
    ///
    /// Resolved AFTER the verb is identified, and that ordering is what makes
    /// the whole thing possible. `reading` locates the subcommand by trying
    /// both arities for every option it does not know and matching under
    /// either -- "matching under either reading errs towards checking" -- so it
    /// never needed the vocabulary it is about to select. Only collection does.
    ///
    /// Borrowed when no entry matches, which is every table written before this
    /// existed.
    fn for_verb(&self, argv: &[String]) -> std::borrow::Cow<'_, Self> {
        if self.verbs.is_empty() {
            return std::borrow::Cow::Borrowed(self);
        }
        let words = self.verb_words(argv);
        let exact = format!("{}:{}", words.verb, words.noun);
        let any = format!("{}:*", words.verb);
        let Some(entry) = self
            .verbs
            .iter()
            .find(|entry| in_list(&entry.match_, &exact) || in_list(&entry.match_, &any))
        else {
            return std::borrow::Cow::Borrowed(self);
        };
        let mut effective = self.clone();
        effective.text_flags.clone_from(&entry.text_flags);
        effective.title_flags.clone_from(&entry.title_flags);
        effective.message_flags.clone_from(&entry.message_flags);
        effective.file_flags.clone_from(&entry.file_flags);
        effective.path_flags.clone_from(&entry.path_flags);
        effective.skip_flags.clone_from(&entry.skip_flags);
        effective.web_flags.clone_from(&entry.web_flags);
        if let Some(argv_subject) = entry.argv_subject {
            effective.argv_subject = argv_subject;
        }
        if let Some(editor) = entry.editor {
            effective.editor = editor;
        }
        effective.editor_unless.clone_from(&entry.editor_unless);
        effective.inert_flags.clone_from(&entry.inert_flags);
        std::borrow::Cow::Owned(effective)
    }

    /// Walk argv once, reading the flags this table names.
    ///
    /// Under the verb's own grammar where [`FORGE_GRAMMAR`] has one, and
    /// otherwise word by word as the table names them.
    fn collect_flags(&self, argv: &[String]) -> Result<Collected> {
        if let Some((grammar, path)) = self.grammar_at(argv) {
            return self.collect_by_grammar(argv, grammar, &path);
        }
        let mut collected = Collected::default();
        let mut index = 0;
        while let Some(argument) = argv.get(index) {
            // A short option the table does not name whole is not split, and
            // is skipped whole as any option nothing names is. Splitting needs
            // to know every letter's arity, and guessing it read `-Bmain` as
            // `-B`, `-m`, `-a`, `-i` and `-n` -- whose `-n` then took the `-t`
            // after it for its value, and the title went out unread.
            //
            // `--flag=value` and `--flag value` are the same flag. Splitting
            // here means every list a table writes is written once, in the
            // spelling a person would use.
            let (flag, value, paired) = match argument.split_once('=') {
                Some((flag, value)) if argument.starts_with("--") => {
                    (flag.to_owned(), value.to_owned(), true)
                }
                _ => (
                    argument.clone(),
                    argv.get(index + 1).cloned().unwrap_or_default(),
                    false,
                ),
            };
            let took_value = self.read_option(&mut collected, &flag, value, paired)?;
            index += if paired || !took_value { 1 } else { 2 };
        }
        Ok(collected)
    }

    /// Walk argv under the verb's whole option grammar, the way the command's
    /// own option parser reads it.
    ///
    /// The grammar decides where each option ends and which word is a value:
    /// `-st X` is `-s` and `-t X`, `-bText` and `-b=Text` are `-b Text`, and in
    /// `-l -b -t WIP` on `gh issue create` the `-b` is the label and `WIP` the
    /// title, whatever the table names. The table decides only what a value
    /// it names is. An option the grammar does not know is exit 2, never read
    /// past, and so is one the table reads with the other arity -- a table
    /// cannot move where the command's options end.
    ///
    /// Two values publish text the table cannot name, because what they
    /// publish is not the value as written, and both are read here whatever
    /// the table says: an `--attach`'s alt text and file name (see
    /// [`attached_subjects`]), and on a verb whose operands are release
    /// assets, each asset's label and file name (see [`asset_subjects`]).
    fn collect_by_grammar(
        &self,
        argv: &[String],
        grammar: &Grammar,
        path: &[usize],
    ) -> Result<Collected> {
        let mut collected = Collected::default();
        let on = || format!("{} {}", self.command, grammar.verb.replace(':', " "));
        // Each value-taking option as given, for a verb whose body hangs on
        // which were.
        let mut given = Vec::new();
        let mut operands: Vec<&str> = Vec::new();
        let mut index = 0;
        while let Some(argument) = argv.get(index) {
            index += 1;
            // `--` ends the options, and nothing after it is one.
            if argument == "--" {
                operands.extend(
                    argv.get(index..)
                        .unwrap_or_default()
                        .iter()
                        .map(String::as_str),
                );
                break;
            }
            if !argument.starts_with('-') || argument == "-" {
                if !path.contains(&(index - 1)) {
                    operands.push(argument);
                }
                continue;
            }
            let word = OptionWord::read(argument, grammar).map_err(|unknown| {
                Fatal::new(format!(
                    "{0}: `{argument}` carries {unknown:?}, an option this shim does not know on \
                     `{1}`, so where the options in that word end could not be read and nothing \
                     was checked. Check the spelling, or report the {0} version this is. Nothing \
                     was published",
                    self.command,
                    on()
                ))
            })?;
            for (switch, paired) in word.switches {
                if let Some((_, _, instead)) = UNREAD_SOURCE_SWITCHES
                    .iter()
                    .find(|(command, flag, _)| *command == self.command && *flag == switch)
                {
                    return Err(Fatal::new(format!(
                        "{}: `{}` with `{switch}` publishes text from outside the command line, \
                         which this shim cannot read. Nothing was published; pass the text with \
                         {instead} instead",
                        self.command,
                        on()
                    )));
                }
                // A table that reads a switch as taking a value -- a
                // workspace's `-d` for a description, on a verb where `-d` is
                // `--draft` -- has no value to read here: the command takes
                // none, so nothing is published through it, and the next word
                // is read for what it is. Its reading is dropped for this word
                // on this verb, never applied.
                if self.takes_value(&switch) {
                    continue;
                }
                let spelt = paired.is_some();
                self.read_option(&mut collected, &switch, paired.unwrap_or_default(), spelt)?;
            }
            let Some((flag, inline)) = word.valued else {
                continue;
            };
            self.agrees(&flag, &on)?;
            let paired = inline.is_some();
            let value = inline.unwrap_or_else(|| {
                // The word after it, whatever it is, as the parser takes it.
                // At the end of argv there is none, and the command refuses.
                let next = argv.get(index).cloned().unwrap_or_default();
                index += 1;
                next
            });
            // Work items can name a group instead of a project. The existing
            // destination resolver asks about repositories, so it cannot prove
            // the visibility of that target. A description of `-` opens an
            // editor even when a body flag was given, outside the table's
            // normal editor condition.
            if self.command == "glab" && grammar.verb.starts_with("work-items:") {
                if matches!(flag.as_str(), "-g" | "--group") && !value.is_empty() {
                    return Err(Fatal::new(format!(
                        "{}: `{flag}` targets a group, whose visibility this shim cannot \
                         establish. Nothing was published; use a project target instead",
                        on()
                    )));
                }
                if matches!(flag.as_str(), "-d" | "--description") && value == "-" {
                    return Err(Fatal::new(format!(
                        "{}: `{flag} -` opens an editor whose text this shim cannot read on \
                         this verb. Nothing was published; pass the text with \
                         `--description-file` instead",
                        on()
                    )));
                }
            }
            given.push((flag.clone(), value.clone()));
            if ATTACH_FLAGS.contains(&flag.as_str()) {
                collected
                    .subjects
                    .extend(attached_subjects(&self.command, &value));
            }
            // Editing can publish a new tag name through an option rather
            // than the creation operand. The current tag operand only selects
            // the release being edited.
            if self.command == "gh" && grammar.verb == "release:edit" && flag == "--tag" {
                collected.subjects.push(Subject {
                    kind: "text",
                    value: value.clone(),
                    added: None,
                });
            }
            self.read_option(&mut collected, &flag, value, paired)?;
        }
        // GroupOverride uses GITLAB_GROUP when no nonempty --repo was
        // supplied, even inside a repository. Do not mistake that group for
        // the current project's destination.
        if self.command == "glab"
            && grammar.verb.starts_with("work-items:")
            && std::env::var_os("GITLAB_GROUP").is_some_and(|group| !group.is_empty())
            && given
                .iter()
                .rev()
                .find(|(flag, _)| matches!(flag.as_str(), "-R" | "--repo"))
                .is_none_or(|(_, value)| value.is_empty())
        {
            return Err(Fatal::new(format!(
                "{}: `GITLAB_GROUP` targets a group, whose visibility this shim cannot \
                 establish. Nothing was published; use a project target with `--repo` instead",
                on()
            )));
        }
        if let Some(body) = grammar.stdin_body {
            self.stdin_body(&mut collected, &given, body, &on)?;
        }
        // Creating a release can create the tag on the server too. It is
        // published text, independent of the release's optional title.
        if self.command == "gh"
            && grammar.verb == "release:create"
            && let Some(tag) = operands.first()
        {
            collected.subjects.push(Subject {
                kind: "text",
                value: (*tag).to_owned(),
                added: None,
            });
        }
        // The first operand is the tag, on both create and upload.
        if grammar.assets {
            for asset in operands.iter().skip(1) {
                collected
                    .subjects
                    .extend(asset_subjects(&self.command, &on(), asset)?);
            }
        }
        Ok(collected)
    }

    /// The body a note verb takes off stdin, read where the verb would read
    /// it: no message but white space, nothing that keeps it off stdin, and
    /// stdin not a terminal (`glab`'s `IsInTTY`). On a terminal the verb opens
    /// the editor instead, and a blank message no longer closes the editor
    /// path the shim stands in on.
    fn stdin_body(
        &self,
        collected: &mut Collected,
        given: &[(String, String)],
        body: StdinBody,
        on: &impl Fn() -> String,
    ) -> Result<()> {
        // pflag keeps the last of a repeated option, and the verb trims it.
        let message = given
            .iter()
            .rev()
            .find(|(flag, _)| GLAB_NOTE_MESSAGE.contains(&flag.as_str()));
        if message.is_some_and(|(_, value)| !value.trim().is_empty()) {
            return Ok(());
        }
        collected.body_given = false;
        let kept_off = given.iter().any(|(flag, value)| {
            body.unless_given.contains(&flag.as_str())
                // A number pflag reads as anything but zero has a digit other
                // than `0` in it; one that does not parse stops the command
                // before it writes. `0x0` is zero, and the body is read then.
                || (body.unless_nonzero.contains(&flag.as_str())
                    && value.bytes().any(|byte| matches!(byte, b'1'..=b'9')))
        });
        if kept_off || collected.stdin.is_some() || std::io::stdin().is_terminal() {
            return Ok(());
        }
        read_stdin_body(
            collected,
            &format!(
                "{}: with no message, `{}` reads its body off stdin",
                self.command,
                on()
            ),
        )
    }

    /// Whether this table can read a value-taking option at all: it names the
    /// option as taking a value, or does not name it.
    ///
    /// A table that names one as a switch -- a web or skip flag, an inert one
    /// -- would read no value where the command reads one, and act on a switch
    /// the command never saw: the value goes out unread. Refused where the
    /// option is used, because reading it either way is a guess about which of
    /// the two is wrong. The other disagreement, a switch the table reads as
    /// taking a value, is no guess: the command sends no value, so there is
    /// nothing to read, and `collect_by_grammar` drops the table's reading.
    fn agrees(&self, flag: &str, on: &impl Fn() -> String) -> Result<()> {
        if self.takes_value(flag) || !self.names_option(flag) {
            return Ok(());
        }
        Err(Fatal::new(format!(
            "{}: this policy's `[[shim]]` table reads {flag:?} as a switch, and `{}` reads it as \
             taking a value, so the value would go out unread and nothing was checked. Correct \
             the table, or a `[[shim.verbs]]` entry for this verb. Nothing was published",
            self.command,
            on()
        )))
    }

    /// The written-down grammar of the verb this argv invokes, where
    /// [`FORGE_GRAMMAR`] has one, and of its subcommand where it names one.
    #[cfg(test)]
    fn grammar_of(&self, argv: &[String]) -> Option<&'static Grammar> {
        self.grammar_at(argv).map(|(grammar, _)| grammar)
    }

    /// That grammar, and the indices in argv of the words naming it: the verb,
    /// the noun, and each subcommand below them.
    ///
    /// Each subcommand is found as `cobra` finds it, by `stripFlags` under the
    /// level above's own options with the words above it taken out, so `glab
    /// mr note create` is read with `create`'s options and `glab mr note draft
    /// create` with that one's. A word is the verb it names or one of its
    /// aliases, as `cobra` matches either. One a level lists with no grammar
    /// of its own leaves the invocation read without one.
    fn grammar_at(&self, argv: &[String]) -> Option<(&'static Grammar, Vec<usize>)> {
        let mut path = self.forge_path(argv)?;
        let words = self.verb_words(argv);
        let mut grammar = if words.verb == "api" {
            Grammar::of(&self.command, "api")?
        } else {
            Grammar::under(&self.command, &words.verb, &words.noun)?
        };
        while !grammar.subcommands.is_empty() {
            let first = strip_flags(argv, |flag| grammar.arity(flag) == Some(false), &path)
                .first()
                .copied();
            let Some(word) = first.and_then(|index| argv.get(index)) else {
                break;
            };
            let Some(sub) = Grammar::under(&self.command, grammar.verb, word) else {
                // An operand, which the level reads with its own grammar --
                // or a subcommand it lists and nothing here has written down.
                if grammar.subcommands.contains(&word.as_str()) {
                    return None;
                }
                break;
            };
            path.extend(first);
            grammar = sub;
        }
        Some((grammar, path))
    }

    /// argv with each word of the command path that the parser reads by an
    /// alias written as the name it stands for: `gh pr new` is `gh pr
    /// create`, and `glab mr comment draft create` is `glab mr note draft
    /// create`.
    ///
    /// `cobra` runs a verb by any of its names, and a `match` list, a
    /// `[[shim.verbs]]` entry and a rule's `command.before` each name one: `gh
    /// pr new -t X` matched none of them, and the title went out with nothing
    /// reading it. Rewriting the words once, before anything is matched, puts
    /// every one of those readers in front of the alias without each having to
    /// learn it. Only the words this process reads are rewritten; the command
    /// is handed the argv it was given.
    ///
    /// Only where a grammar is written down, because the aliases are part of
    /// it. A verb with none keeps the reading `match` gives it.
    fn canonical(&self, argv: &[String]) -> Vec<String> {
        let mut words = argv.to_vec();
        if let Some((grammar, path)) = self.grammar_at(argv) {
            for (index, name) in path.iter().zip(grammar.verb.split(':')) {
                if let Some(word) = words.get_mut(*index) {
                    name.clone_into(word);
                }
            }
        }
        words
    }

    /// Where the verb and the noun are, for a command whose grammar is written
    /// down here, read with its parser's own rule; `None` for any other.
    fn forge_path(&self, argv: &[String]) -> Option<Vec<usize>> {
        FORGE_GRAMMAR
            .iter()
            .any(|grammar| grammar.command == self.command)
            .then(|| forge_path(&self.command, argv))
    }

    /// The verb and the noun this argv invokes, as the command resolves them:
    /// by `cobra`'s rule on a forge CLI, and otherwise by the table's bare
    /// reading. Every step after matching -- the verb's grammar, its
    /// `[[shim.verbs]]` entry, what the forge holds of its text -- asks this,
    /// so none of them reads `gh pr -d 1 close` as the verb `pr` and the noun
    /// `1`.
    fn verb_words(&self, argv: &[String]) -> Words {
        let Some(path) = self.forge_path(argv) else {
            return self.words(argv, false);
        };
        let word = |at: usize| {
            path.get(at)
                .and_then(|index| argv.get(*index))
                .cloned()
                .unwrap_or_default()
        };
        Words {
            verb: word(0),
            noun: word(1),
            unclear: None,
            unclear_count: 0,
        }
    }

    /// Whether any list of this table names the word whole.
    fn names_option(&self, word: &str) -> bool {
        self.takes_value(word)
            || in_list(&self.skip_flags, word)
            || in_list(&self.web_flags, word)
            || in_list(&self.editor_unless, word)
            || in_list(&self.inert_flags, word)
    }

    /// Read one option and its value into what was collected, answering
    /// whether the value was taken.
    ///
    /// Whether this branch read the lookahead `value` matters: a flag that
    /// takes no value (`--fill`, `--web`) must not swallow whatever argument
    /// follows it -- that argument may be the very flag whose value is about
    /// to be published. An option no list names takes nothing here.
    fn read_option(
        &self,
        collected: &mut Collected,
        flag: &str,
        value: String,
        paired: bool,
    ) -> Result<bool> {
        let before = collected.subjects.len();
        let took = self.read_one_option(collected, flag, value, paired)?;
        // Which flag each subject came through, so a step that is about one
        // flag's text -- the body an edit resubmits -- can find it.
        for index in before..collected.subjects.len() {
            collected.flagged.push((index, flag.to_owned()));
        }
        Ok(took)
    }

    fn read_one_option(
        &self,
        collected: &mut Collected,
        flag: &str,
        value: String,
        paired: bool,
    ) -> Result<bool> {
        Ok(if in_list(&self.target_flags, flag) {
            collected.target = Some(value);
            true
        } else if in_list(&self.text_flags, flag) {
            collected.subjects.push(Subject {
                kind: "text",
                value,
                added: None,
            });
            collected.body_given = true;
            true
        } else if in_list(&self.title_flags, flag) {
            // NOT `body_given`. A title is a subject of its own, and a
            // `text_flags` title used to mark the body as given -- which
            // told the shim not to install itself as the editor, so the
            // body the command then opened an editor FOR closed unread.
            collected.subjects.push(Subject {
                kind: "title",
                value,
                added: None,
            });
            true
        } else if in_list(&self.message_flags, flag) {
            // A whole commit message: its first line is the subject and the
            // rest is a body, so each is judged as what it is -- a lookalike on
            // line three is not reported as one in a subject line.
            collected.subjects.extend(message_subjects(value));
            collected.body_given = true;
            true
        } else if in_list(&self.path_flags, flag) {
            collected.subjects.push(Subject {
                kind: "path",
                value,
                added: None,
            });
            true
        } else if in_list(&self.file_flags, flag) {
            collected.body_given = true;
            if value == "-" {
                read_stdin_body(collected, &format!("{flag} named stdin"))?;
            } else if Path::new(&value).is_file() {
                collected.subjects.push(Subject {
                    kind: "text",
                    value: std::fs::read_to_string(&value)
                        .map_err(|error| Fatal::at(Path::new(&value), error))?,
                    added: None,
                });
            } else {
                // `body_given` was already set above, so a file that is not
                // there used to leave the shim with a body it had been told
                // about, no subject to check, and nothing to say -- it
                // collected nothing and exec'd the command.
                return Err(Fatal::new(format!(
                    "{flag} names {value:?}, which is not a file. Refusing to run the \
                     command with nothing checked when a body was named"
                )));
            }
            true
        } else if in_list(&self.skip_flags, flag) {
            // `--fill=false` fills nothing, and reading it as on would close
            // the editor over the body the command then opens one for.
            if switched_on(paired, &value) {
                collected.body_given = true;
            }
            false
        } else if in_list(&self.web_flags, flag) {
            if switched_on(paired, &value) {
                collected.web = true;
            }
            false
        } else if in_list(&self.editor_unless, flag) {
            // `--squash=false` is the flag spelt off, and reading it as
            // on would stand the shim down from an editor that opens.
            if switched_on(paired, &value) && collected.withheld == Withheld::Nothing {
                collected.withheld = Withheld::Prompt;
            }
            false
        } else if in_list(&self.inert_flags, flag) {
            // The same reading: `--disable-auto=false` disables nothing.
            if switched_on(paired, &value) {
                collected.withheld = Withheld::Everything;
            }
            false
        } else {
            false
        })
    }

    /// Branch and tag names, which appear nowhere as a flag value.
    ///
    /// Read off the POSITIONS, and off the ones [`Shim::scan`] finds rather
    /// than off argv's own indices: the subcommand is not always the first word
    /// --
    /// `git -c user.name=x push` and `git -C elsewhere push` both put two
    /// before it -- and a collector that assumed it was read the option's value
    /// as the remote and `push` itself as the branch being published. That is
    /// the same reading [`VALUE_OPTIONS`] was written to end, arriving one
    /// question later: the shim MATCHED those invocations and then checked a
    /// name nobody was publishing, while the branch that was went out unread.
    ///
    /// Under BOTH readings, the way `reading` asks for both: an option this
    /// grammar cannot classify shifts every position after it by one, so
    /// reading only the bare one picks an answer where there are two. `git
    /// --attr-source HEAD push origin` reads `origin` as the refspec under one
    /// and the current branch under the other, and this collector used to
    /// publish the first without knowing there was a second.
    fn collect_git_refs(&self, argv: &[String]) -> Result<Vec<Subject>> {
        // The refs are read from the repository the push will publish from:
        // the one git selects from the caller's directory and the globals in
        // front of the verb. Read at the policy root, `git -C ../other push`
        // checked the root's HEAD while git pushed `../other`'s.
        let globals = self
            .scan(argv, false, 1)
            .first
            .and_then(|index| argv.get(..index))
            .unwrap_or_default();
        let bare = self.scan(argv, false, usize::MAX);
        let valued = self.scan(argv, true, usize::MAX);
        let mut names = refspec_names(&bare.positional);
        // The same question `reading` asks about the subcommand, asked one
        // question later about the refspecs. Where the two readings agree the
        // doubt is not about anything this collector reads; where they disagree
        // the words being published are one thing under one reading and another
        // under the other, and picking one is a guess about what is going onto
        // a public forge. Not `Unclear`-and-run either: this invocation IS one
        // the shim matched, so nothing here is at risk of a warning printed
        // over every ordinary command -- the whole reason that arm runs the
        // command. A matched push whose subjects could not be established is
        // the non-UTF-8 argv case in a different spelling.
        if names != refspec_names(&valued.positional) {
            let flag = bare.unclear.as_deref().unwrap_or("an option");
            return Err(Fatal::new(format!(
                "{}: {flag} sits in front of the refspecs and nothing here says whether it \
                 takes the word after it, so which names this push would publish could not be \
                 established. Nothing was published; spell the refspec after `--`, or name the \
                 option in the shim's own flag lists",
                self.command
            )));
        }
        // The readings agree on the words; what those words publish is a
        // second question. `HEAD` is the current branch, a glob is every ref it
        // matches, and `:` is every branch both sides have -- none of them is
        // the name it is spelt as.
        names.clear();
        let mut typed = bare.positional.len() > 2;
        for spec in bare.positional.iter().skip(2) {
            names.extend(self.published_by(globals, spec)?);
        }
        // `--all`, `--mirror` and `--tags` name no refspec and publish many.
        // The fallback below reads HEAD, so a mirror push of forty branches was
        // checked as one -- the current one -- and the other thirty-nine went
        // out unread. What they would push is a question git itself answers.
        // git takes any unambiguous prefix of a long option, so `--mir` is
        // `--mirror`: a word that is a prefix of one of these is read as it.
        // An ambiguous prefix git refuses, so reading it as every option it
        // could be checks more names and never fewer. `--branches` is `--all`
        // under the name git 2.46 gave it.
        for (flags, pattern) in [
            (&["--all", "--branches"][..], "refs/heads"),
            (&["--tags"][..], "refs/tags"),
            (&["--mirror"][..], "refs/"),
        ] {
            let Some(flag) = argv
                .iter()
                .find_map(|argument| abbreviates(argument, flags))
            else {
                continue;
            };
            names.extend(self.refs_matching(globals, pattern, flag)?);
            typed = true;
        }
        // `--follow-tags`, typed or configured, adds the annotated tags that
        // point into what is pushed. Which ones is a reachability question;
        // every tag is a superset of the answer, and reads more, never fewer.
        let follows = argv
            .iter()
            .any(|argument| abbreviates(argument, &["--follow-tags"]).is_some())
            || git::try_run_as_typed(globals, &["config", "--get", "push.followTags"])?
                .is_some_and(|value| value.trim() == "true");
        if follows {
            names.extend(self.refs_matching(globals, "refs/tags", "--follow-tags")?);
        }
        let remote = push_remote(argv, globals, &bare.positional)?;
        // `remote.<name>.mirror` is `--mirror` written in the config, which
        // `git clone --mirror` does by itself, and it holds whatever is typed.
        let mirrors = git::try_run_as_typed(
            globals,
            &["config", "--get", &format!("remote.{remote}.mirror")],
        )?
        .is_some_and(|value| value.trim() == "true");
        if mirrors {
            names.extend(self.refs_matching(globals, "refs/", "remote.<name>.mirror")?);
            typed = true;
        }
        if !typed {
            // With no refspec, what goes out is the remote's configured
            // refspecs, every branch under `push.default=matching`, and
            // otherwise the current branch -- a name that appears nowhere in
            // argv.
            let configured = git::try_run_as_typed(
                globals,
                &["config", "--get-all", &format!("remote.{remote}.push")],
            )?
            .unwrap_or_default();
            let default = git::try_run_as_typed(globals, &["config", "--get", "push.default"])?
                .unwrap_or_default();
            if !configured.trim().is_empty() {
                for spec in configured.lines() {
                    names.extend(self.published_by(globals, spec.trim())?);
                }
            } else if default.trim() == "matching" {
                names.extend(self.refs_matching(globals, "refs/heads", "push.default=matching")?);
            } else {
                let branch = current_branch(globals)?;
                // Under `upstream` (and its old name `tracking`) the name
                // published is the one the branch merges from, which need not
                // be its own.
                if let Some(branch) = branch
                    .as_deref()
                    .filter(|_| matches!(default.trim(), "upstream" | "tracking"))
                {
                    let merges = git::try_run_as_typed(
                        globals,
                        &["config", "--get", &format!("branch.{branch}.merge")],
                    )?
                    .unwrap_or_default();
                    names.extend(shortened(merges.trim()).map(str::to_owned));
                }
                names.extend(branch);
            }
        }
        Ok(names
            .into_iter()
            .map(|value| Subject {
                kind: "ref",
                value,
                added: None,
            })
            .collect())
    }

    /// Where a `git push` goes, where that is not `origin`'s repository.
    ///
    /// `None` keeps the destination `origin`, read as it always was -- the
    /// push that names nothing, and the one that names origin, whose declared
    /// `visibility` still answers. A push whose url is another repository is
    /// named: `public-fork`, a typed url, `--repo`, the remote config, or an
    /// `origin` whose `pushurl` goes elsewhere. Judged by origin, every one of
    /// them stood a `public-target` rule down on a checkout whose origin is
    /// private.
    fn push_destination(&self, root: &Path, argv: &[String]) -> Result<Option<String>> {
        let globals = self
            .scan(argv, false, 1)
            .first
            .and_then(|index| argv.get(..index))
            .unwrap_or_default();
        let bare = self.scan(argv, false, usize::MAX);
        let valued = self.scan(argv, true, usize::MAX);
        let remote = push_remote(argv, globals, &bare.positional)?;
        // The question `collect_git_refs` asks about the refspecs, asked about
        // the word before them. The two readings can agree on the names and
        // disagree on the remote: with no refspec typed, both publish the
        // current branch, to two different places.
        if remote != push_remote(argv, globals, &valued.positional)? {
            let flag = bare.unclear.as_deref().unwrap_or("an option");
            return Err(Fatal::new(format!(
                "{}: {flag} sits in front of the remote and nothing here says whether it \
                 takes the word after it, so where this push goes could not be established. \
                 Nothing was published; spell the option as `--option=value`",
                self.command
            )));
        }
        let url = push_url(globals, &remote)?;
        // Compared with the origin the destination falls back to, which is
        // read at the policy root: `git -C ../other push` to a url that is not
        // this checkout's origin is a named destination, whatever `../other`
        // calls its own.
        let origin = git::remote_url(root, "origin");
        Ok(match origin {
            Some(origin) if same_repository(&origin, &url) => None,
            _ => Some(url),
        })
    }

    /// The names one refspec publishes, as git would resolve it.
    ///
    /// `src:dst` publishes `dst`, and `src` is read too, as it always was. A
    /// bare `HEAD` or `@` publishes the current branch under its own name, and
    /// read as written it was the literal word `HEAD` that was judged while
    /// the branch went out unread. A glob publishes every ref it matches, under
    /// the destination's pattern; `:` publishes every branch both sides have,
    /// which is read as every local branch, since a remote's list is a forge
    /// round trip and a superset only checks more.
    fn published_by(&self, globals: &[String], spec: &str) -> Result<Vec<String>> {
        let spec = spec.strip_prefix('+').unwrap_or(spec);
        if spec == ":" {
            return self.refs_matching(globals, "refs/heads", ":");
        }
        let (source, destination) = match spec.split_once(':') {
            Some((source, destination)) => (source, Some(destination)),
            None => (spec, None),
        };
        if source.contains('*') {
            let pattern = if source.starts_with("refs/") {
                source.to_owned()
            } else {
                format!("refs/heads/{source}")
            };
            let (before, after) = pattern.split_once('*').unwrap_or((&pattern, ""));
            // A refspec's `*` crosses `/` -- `refs/heads/*` is `fix/x` too --
            // and `for-each-ref`'s glob does not, so the directory the star
            // sits in is listed and the match is made here.
            let directory = before
                .rsplit_once('/')
                .map_or(before, |(directory, _)| directory);
            let matched = self.refs_matching_full(globals, directory, spec)?;
            return Ok(matched
                .iter()
                .filter_map(|refname| {
                    let star = refname.strip_prefix(before)?.strip_suffix(after)?;
                    let published = match destination {
                        Some(destination) if destination.contains('*') => {
                            destination.replacen('*', star, 1)
                        }
                        _ => refname.clone(),
                    };
                    shortened(&published).map(str::to_owned)
                })
                .collect());
        }
        let symbolic = matches!(source, "HEAD" | "@");
        let mut names = Vec::new();
        match destination {
            None if symbolic => match current_branch(globals)? {
                Some(branch) => names.push(branch),
                None => names.push(source.to_owned()),
            },
            None => names.extend(shortened(source).map(str::to_owned)),
            Some(destination) => {
                if !symbolic {
                    names.extend(shortened(source).map(str::to_owned));
                }
                names.extend(shortened(destination).map(str::to_owned));
            }
        }
        Ok(names)
    }

    /// Every ref under `pattern`, shortened, or a refusal naming `what` when
    /// they could not be listed.
    fn refs_matching(&self, globals: &[String], pattern: &str, what: &str) -> Result<Vec<String>> {
        Ok(self
            .refs_matching_full(globals, pattern, what)?
            .iter()
            .filter_map(|refname| shortened(refname).map(str::to_owned))
            .collect())
    }

    /// Every full refname `for-each-ref` matches against `pattern`.
    fn refs_matching_full(
        &self,
        globals: &[String],
        pattern: &str,
        what: &str,
    ) -> Result<Vec<String>> {
        let listed =
            git::try_run_as_typed(globals, &["for-each-ref", "--format=%(refname)", pattern])?
                .ok_or_else(|| {
                    Fatal::new(format!(
                        "{}: {what} publishes every ref matching {pattern} and they could not be \
                         listed, so nothing here could read the names going out. Nothing was \
                         published",
                        self.command
                    ))
                })?;
        Ok(listed.lines().map(str::to_owned).collect())
    }

    /// A package's metadata and the tree it would send.
    #[expect(
        clippy::unused_self,
        reason = "one signature for every `collect` arm; the flags collector needs the table"
    )]
    fn collect_npm(&self, root: &Path) -> Result<Vec<Subject>> {
        let mut subjects = Vec::new();
        // Deliberately not `npm pkg get`: that runs npm, and this shim is what
        // npm is currently behind. Reading the file is also what publish does.
        let manifest = root.join("package.json");
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            for field in ["name", "description"] {
                if let Some(value) = json_string_field(&text, field) {
                    subjects.push(Subject {
                        kind: "text",
                        value,
                        added: None,
                    });
                }
            }
        }
        if let Ok(readme) = std::fs::read_to_string(root.join("README.md")) {
            subjects.push(Subject {
                kind: "text",
                value: readme,
                added: None,
            });
        }
        subjects.push(Subject {
            kind: "path",
            value: root.to_string_lossy().into_owned(),
            added: None,
        });
        Ok(subjects)
    }

    /// The words the `api` verb reads, where this invocation is one: argv
    /// with the verb taken out.
    ///
    /// `None` for every other command and every other verb, which is what makes
    /// the whole of the `api` reading below opt-in on one word.
    ///
    /// Found where the command finds it, by [`forge_path`]: `gh --squash api pr
    /// merge -t X` is `pr merge`, `--squash` having taken `api` for its value
    /// at the root, and a reading that called it `gh api` read `-t` as
    /// `--template` and the title went out unread. Every word but the verb is
    /// kept, because the verb's own parser reads them all: in `gh -f body=X api
    /// repos/o/r/issues` the root passes `body=X` over with `-f`, and `api`
    /// then reads it as a field.
    fn api_rest(&self, argv: &[String]) -> Option<Vec<String>> {
        if !FORGE_API_COMMANDS.contains(&self.command.as_str()) {
            return None;
        }
        let at = self.forge_path(argv)?.first().copied()?;
        if argv.get(at).is_none_or(|word| word != "api") {
            return None;
        }
        Some(
            argv.iter()
                .enumerate()
                .filter(|(index, _)| *index != at)
                .map(|(_, word)| word.clone())
                .collect(),
        )
    }

    /// The host a `gh api` call names with `--hostname`, where it names one.
    ///
    /// The one place a `gh` invocation names its host that is not a
    /// destination: `gh api --hostname H graphql` reaches `H` whatever the
    /// checkout's remote says, and `gh` picks the token it sends by that host.
    fn api_hostname(&self, argv: &[String]) -> Option<String> {
        let rest = self.api_rest(argv)?;
        ApiCall::of(&self.command, &rest).ok()?.hostname
    }

    /// What a reader calls this invocation in a refusal: the command and its
    /// verb and noun, or `<command> api` for the verb whose noun is an endpoint
    /// that may name a repository. Never an argument, which carries bodies.
    fn attempted(&self, argv: &[String]) -> String {
        if self.api_rest(argv).is_some() {
            return format!("{} api", self.command);
        }
        let words = self.verb_words(argv);
        [self.command.as_str(), &words.verb, &words.noun]
            .into_iter()
            .filter(|word| !word.is_empty())
            .collect::<Vec<&str>>()
            .join(" ")
    }

    /// Take out what was typed and that the command will not send, so no rule
    /// judges a subject that is never published.
    ///
    /// One case: an exactly empty `gh pr merge --subject`. cli/cli v2.102.0,
    /// pkg/cmd/pr/merge/http.go:68, is `if payload.commitSubject != "" {
    /// input.CommitHeadline = ... }`, so `--subject ""` sends no headline and
    /// the forge writes the pull request's title, exactly as if the flag were
    /// absent -- and a title rule that refused it would be refusing nothing
    /// that reaches the forge. A subject of whitespace is not empty, is sent,
    /// and stays. Done here, where the shim reads what the command sends, and
    /// not in any rule, so every rule that selects titles sees the same thing
    /// the forge does. The forge's own subject for the merge is then read by
    /// [`held_text`], as for a merge given no subject at all.
    fn drop_unsent(&self, argv: &[String], collected: &mut Collected) {
        if self.command != "gh" {
            return;
        }
        let words = self.verb_words(argv);
        if (words.verb.as_str(), words.noun.as_str()) != ("pr", "merge") {
            return;
        }
        let unsent =
            |subject: &Subject| subject.kind == Subject::HEADLINE && subject.value.is_empty();
        let kept: Vec<usize> = (0..collected.subjects.len())
            .filter(|index| {
                collected
                    .subjects
                    .get(*index)
                    .is_some_and(|subject| !unsent(subject))
            })
            .collect();
        if kept.len() == collected.subjects.len() {
            return;
        }
        collected.flagged = collected
            .flagged
            .iter()
            .filter_map(|(index, flag)| {
                kept.iter()
                    .position(|kept| kept == index)
                    .map(|at| (at, flag.clone()))
            })
            .collect();
        collected.subjects.retain(|subject| !unsent(subject));
    }

    /// Whether a matched invocation carries anything to publish at all.
    ///
    /// True for every verb but one. `gh api` and `glab api` are the read side
    /// and the write side of a forge behind a single word, so the `match` list
    /// names the word and this answers which half was typed -- see
    /// [`ApiCall::publishes`]. A GET with no fields is left exactly where it was
    /// before this existed: unmatched, unexamined, exec'd. A call carrying an
    /// option the `api` grammar does not know cannot be told apart from one
    /// that publishes, so it is read as one, and [`Shim::collect`] names the
    /// option.
    fn carries_a_body(&self, argv: &[String]) -> bool {
        self.api_rest(argv).is_none_or(|rest| {
            ApiCall::of(&self.command, &rest).map_or(true, |call| call.publishes())
        })
    }

    /// One `api` call's subjects and its destination.
    ///
    /// `body_given` is true whatever was found: `gh api` opens no editor, so
    /// there is no checkpoint here to keep open and installing one would put
    /// this shim in front of an editor the command will never run.
    fn collect_api(&self, call: &ApiCall) -> Result<Collected> {
        let mut subjects = Vec::new();
        let mut stdin = None;
        // Every field as `gh` sends it, by its key, in whichever field form it
        // arrived: what a GraphQL merge's headline is read from once the whole
        // call is known, because a variable may be given before the query that
        // names it.
        let mut sent: Vec<(String, String)> = Vec::new();
        let placeholders = Placeholders::of(&self.command, &call.placeholders)?;
        let mut current = Current::default();
        for (flag, field) in &call.fields {
            // `key=value`: the key names the field and the value is what
            // reaches the forge. A field spelt without one is passed whole,
            // because guessing which half of it was meant is not this shim's to
            // guess.
            let (key, value) = field
                .split_once('=')
                .map_or(("", field.as_str()), |(key, rest)| (key, rest));
            // A raw field is sent as written, `@` and all, and so is a typed
            // one's file.
            if !API_TYPED_FIELD_FLAGS.contains(&flag.as_str()) || value.starts_with('@') {
                let value = if API_TYPED_FIELD_FLAGS.contains(&flag.as_str()) {
                    self.api_value(flag, value, &mut stdin)?
                } else {
                    value.to_owned()
                };
                sent.push((key.to_owned(), value.clone()));
                field_subjects(&mut subjects, key, value);
                continue;
            }
            // A typed value `gh` sends as a string -- an empty one is the
            // empty string -- is read as written; one it would send as a
            // number, a boolean or null is no subject text either way.
            sent.push((key.to_owned(), value.to_owned()));
            let what = format!("`{flag} {key}=...`");
            // `glab` decodes a typed value that starts as JSON does, and puts
            // the placeholders into each string and key of it, so a string
            // escaped as `\u....` is published as the character it spells.
            // Judged by its strings and keys, under the field's key the way
            // `--input` is judged. One this shim cannot decode is exit 2:
            // `glab`'s decoder takes what this one refuses (a lone surrogate,
            // a number past `f64`, nesting past 128), so "the command will
            // refuse it too" is not a reading this shim can stand behind.
            let document = if self.command == "glab" && value.starts_with(['[', '{']) {
                Some(
                    serde_json::from_str::<serde_json::Value>(value)
                        .map_err(|error| self.undecoded(&what, "glab", &error))?,
                )
            } else {
                None
            };
            let mut texts = Vec::new();
            match &document {
                Some(document) => json_texts(document, &mut texts),
                None => texts.push(value.to_owned()),
            }
            let branch = self.asked_branch(&placeholders, &texts, &what, &mut current)?;
            if let Some(sources) =
                self.asked_repositories(&placeholders, &texts, &what, &mut current)?
            {
                field_subjects(&mut subjects, key, sources);
            }
            let fill = |text: &str| placeholders.fill(text, branch.as_deref(), false);
            if let Some(document) = document {
                let filled = fill_json(&document, &fill);
                let mut walked = Walked::default();
                walk_strings(&filled, Some(key), &mut walked);
                json_keys(&filled, &mut walked.prose);
                walked_subjects(&mut subjects, walked);
            } else {
                field_subjects(&mut subjects, key, fill(value));
            }
        }
        // The endpoint's query string is sent as written, with the call's
        // placeholders put in, and a forge reads its parameters as it reads a
        // field: `projects/1/issues?title=:t --placeholder t=X` opens an issue
        // titled `X`. Judged as prose, and percent-decoded as well, since that
        // is how the forge reads it.
        if let Some((_, query)) = call
            .positional
            .first()
            .and_then(|endpoint| endpoint.split_once('?'))
        {
            let texts = [query.to_owned()];
            let what = "the endpoint's query string";
            let branch = self.asked_branch(&placeholders, &texts, what, &mut current)?;
            if let Some(sources) =
                self.asked_repositories(&placeholders, &texts, what, &mut current)?
            {
                field_subjects(&mut subjects, "", sources);
            }
            let filled = placeholders.fill(query, branch.as_deref(), false);
            let decoded = crate::scan::percent_decode(&filled.replace('+', " "));
            for value in [filled, decoded] {
                field_subjects(&mut subjects, "", value);
            }
        }
        if let Some(file) = &call.input {
            let text = self.api_file("--input", file, &mut stdin)?;
            // The query of a GraphQL request body, and the strings of its
            // `variables`, which is where the query's `$name` is given. A body
            // that is not a JSON object has neither.
            if let Ok(serde_json::Value::Object(fields)) =
                serde_json::from_str::<serde_json::Value>(&text)
            {
                let variables = fields
                    .get("variables")
                    .and_then(serde_json::Value::as_object)
                    .into_iter()
                    .flatten();
                for (key, value) in fields.iter().chain(variables) {
                    if let Some(value) = value.as_str() {
                        sent.push((key.clone(), value.to_owned()));
                    }
                }
            }
            match json_strings(&text) {
                Ok(Some(walked)) => walked_subjects(&mut subjects, walked),
                Ok(None) if self.command == "gh" || text.trim().is_empty() => {
                    subjects.push(Subject {
                        kind: "text",
                        value: text,
                        added: None,
                    });
                }
                // `glab` sends every `--input` body as JSON.
                Ok(None) => {
                    return Err(Fatal::new(format!(
                        "glab: `--input {file}` is sent as a JSON body, and it is not JSON, so \
                         what would be published could not be read. Nothing was published"
                    )));
                }
                Err(error) => {
                    return Err(self.undecoded(&format!("`--input {file}`"), "the forge", &error));
                }
            }
        }
        if self.command == "gh"
            && let Some(endpoint) = call.positional.first()
        {
            subjects.extend(graphql_headline_subjects(endpoint, &sent));
        }
        Ok(Collected {
            subjects,
            target: call.target(&placeholders),
            body_given: true,
            web: false,
            withheld: Withheld::Nothing,
            stdin,
            flagged: Vec::new(),
        })
    }

    /// The exit 2 for a value the command reads as JSON that this shim could
    /// not decode.
    fn undecoded(&self, what: &str, reader: &str, error: &serde_json::Error) -> Fatal {
        Fatal::new(format!(
            "{}: {what} is read as JSON by {reader}, and it could not be decoded here ({error}), \
             so what would be published could not be read. Nothing was published; write it as \
             plain JSON (no lone surrogate escape, no number too large for a double, nesting \
             under 128 deep)",
            self.command
        ))
    }

    /// The current branch, where one of `texts` asks for it, read once per
    /// call. None checked out is exit 2: the command cannot read one either,
    /// but what this shim cannot read it does not call clean.
    fn asked_branch(
        &self,
        placeholders: &Placeholders<'_>,
        texts: &[String],
        what: &str,
        current: &mut Current,
    ) -> Result<Option<String>> {
        if !texts.iter().any(|text| placeholders.asks_for_branch(text)) {
            return Ok(None);
        }
        if current.branch.is_none() {
            current.branch = git::try_run(
                Path::new("."),
                &["symbolic-ref", "--quiet", "--short", "HEAD"],
            )?
            .map(|branch| branch.trim().to_owned())
            .filter(|branch| !branch.is_empty());
        }
        current.branch.clone().map(Some).ok_or_else(|| {
            Fatal::new(format!(
                "{}: {what} puts the current branch into what it publishes, and no branch is \
                 checked out here to read, so what would be published could not be read. Nothing \
                 was published",
                self.command
            ))
        })
    }

    /// Everything the command may read a repository's names from, as one
    /// text to judge, where one of `texts` asks for those names; read once
    /// per call.
    ///
    /// The names are not worked out here. Which remote `gh` or `glab` picks,
    /// and how it reads a url, are each command's own rules -- a resolution
    /// it saved in git config, a push url where the fetch url names nothing,
    /// a percent escape it decodes -- and a copy of them here drifts from
    /// each release of the command. Every source is judged instead, so a
    /// name the command could put in fails the rule wherever it came from.
    /// No source at all is exit 2.
    fn asked_repositories(
        &self,
        placeholders: &Placeholders<'_>,
        texts: &[String],
        what: &str,
        current: &mut Current,
    ) -> Result<Option<String>> {
        if !texts
            .iter()
            .any(|text| placeholders.asks_for_repository(text))
        {
            return Ok(None);
        }
        if current.repositories.is_none() {
            current.repositories = Some(self.repository_sources()?);
        }
        let sources = current.repositories.clone().unwrap_or_default();
        if sources.is_empty() {
            return Err(Fatal::new(format!(
                "{}: {what} puts the current repository's name into what it publishes, and no \
                 remote here names a repository, so what would be published could not be read. \
                 Nothing was published",
                self.command
            )));
        }
        Ok(Some(sources))
    }

    /// Every `remote.<name>.url` and `pushurl`, every repository resolution
    /// `gh` or `glab` saved beside a remote, each remote's urls as `git
    /// remote -v` prints them (with `insteadOf` applied), and for `gh`
    /// `GH_REPO` -- each as written and percent-decoded, one per line.
    fn repository_sources(&self) -> Result<String> {
        let here = Path::new(".");
        let mut found: Vec<String> = Vec::new();
        if self.command == "gh" {
            found.extend(nonempty_env("GH_REPO"));
        }
        let saved = git::try_run(
            here,
            &[
                "config",
                "-z",
                "--get-regexp",
                r"^remote\..*\.(url|pushurl|gh-resolved|glab-resolved|glab-resolved-base|glab-resolved-head)$",
            ],
        )?
        .unwrap_or_default();
        found.extend(
            saved
                .split('\0')
                .filter_map(|entry| entry.split_once('\n'))
                .map(|(_, value)| value.to_owned()),
        );
        let listed = git::try_run(here, &["remote", "-v"])?.unwrap_or_default();
        found.extend(listed.lines().filter_map(|line| {
            let (_, rest) = line.split_once('\t')?;
            Some(
                rest.rsplit_once(" (")
                    .map_or(rest, |(url, _)| url)
                    .to_owned(),
            )
        }));
        let mut sources: Vec<String> = Vec::new();
        for source in found {
            let decoded = crate::scan::percent_decode(&source);
            for text in [source, decoded] {
                if !text.is_empty() && !sources.contains(&text) {
                    sources.push(text);
                }
            }
        }
        Ok(sources.join("\n"))
    }

    /// One field value, with `@` read the way a forge CLI reads it.
    fn api_value(&self, flag: &str, value: &str, stdin: &mut Option<Vec<u8>>) -> Result<String> {
        value.strip_prefix('@').map_or_else(
            || Ok(value.to_owned()),
            |name| self.api_file(flag, name, stdin),
        )
    }

    /// The text of a file a field or `--input` named, `-` being stdin.
    fn api_file(&self, flag: &str, name: &str, stdin: &mut Option<Vec<u8>>) -> Result<String> {
        if name == "-" {
            // Read once however many places name it, and kept whole: the
            // command still has to be handed the bytes it was submitted, which
            // is what `replayed` does with them on the way through. A guard
            // that silently eats the body it approved leaves the invocation
            // publishing nothing.
            if stdin.is_none() {
                let mut buffer = Vec::new();
                std::io::stdin().read_to_end(&mut buffer)?;
                *stdin = Some(buffer);
            }
            let bytes = stdin.as_deref().unwrap_or_default();
            return Ok(std::str::from_utf8(bytes)
                .map_err(|error| {
                    Fatal::new(format!(
                        "{}: {flag} named stdin, which is not UTF-8 text ({error}), so no \
                         checker could read what would be published",
                        self.command
                    ))
                })?
                .to_owned());
        }
        if !Path::new(name).is_file() {
            // Named and absent is not the same as not named. The invocation
            // says a body is coming from there, so running it with nothing
            // checked is the one answer this seam does not have.
            return Err(Fatal::new(format!(
                "{}: {flag} names {name:?}, which is not a file. Refusing to run the command \
                 with nothing checked when a body was named",
                self.command
            )));
        }
        std::fs::read_to_string(name).map_err(|error| Fatal::at(Path::new(name), error))
    }

    pub(crate) fn collect(&self, root: &Path, argv: &[String]) -> Result<Collected> {
        // The `api` verb reads its own grammar, and the branch is here rather
        // than beside the `collect` arms because it is a property of the
        // INVOCATION and not of the table: one `[[shim]]` stands in front of
        // `gh pr create` and `gh api` both, and only argv says which this is.
        if let Some(rest) = self.api_rest(argv) {
            let call = ApiCall::of(&self.command, &rest).map_err(|unknown| {
                Fatal::new(format!(
                    "{0}: `{0} api` was given {unknown:?}, an option this shim does not know on \
                     that verb, so whether the call publishes, and what, could not be read and \
                     nothing was checked. Check the spelling, or report the {0} version this is. \
                     Nothing was published",
                    self.command
                ))
            })?;
            return self.collect_api(&call);
        }
        // Every arm walks the flags first: the target flag and any stdin the
        // shim consumed belong to the invocation rather than to one collector,
        // and a collector that dropped the stdin it had already read would
        // leave the command publishing an empty body.
        // The verb's own vocabulary where it has one. `self` still answers
        // everything that is a property of the command rather than of the verb
        // -- the editor variable, the target, the scope, the collector.
        let effective = self.for_verb(argv);
        let mut collected = effective.collect_flags(argv)?;
        self.drop_unsent(argv, &mut collected);
        match self.collect {
            // The status read is a forge round trip, asked after the
            // credential and the scopes are judged and only where a rule will
            // read the answer: see [`head_status::read`].
            Collect::Flags | Collect::HeadStatus => {}
            Collect::GitRefs => {
                collected.subjects = self.collect_git_refs(argv)?;
                if self.target == Target::GitRemote && collected.target.is_none() {
                    collected.target = self.push_destination(root, argv)?;
                }
                // Never hand git an editor: a message written in one passes
                // through commit-msg already.
                collected.body_given = true;
                collected.web = false;
            }
            Collect::NpmPackage => {
                let dry_run = argv.iter().any(|argument| argument == "--dry-run");
                // A dry run publishes nothing, and refusing one would stop the
                // very command somebody runs to find out what they are about to
                // publish.
                collected.subjects = if dry_run {
                    Vec::new()
                } else {
                    self.collect_npm(root)?
                };
                collected.body_given = true; // npm opens no editor
                collected.web = false;
            }
        }
        if effective.argv_subject {
            collected.subjects.push(Subject {
                kind: Subject::ARGV,
                value: argv.join(" "),
                added: None,
            });
        }
        Ok(collected)
    }
}

/// What one invocation is about to publish.
#[derive(Debug, Clone, Default)]
pub(crate) struct Collected {
    pub subjects: Vec<Subject>,
    pub target: Option<String>,
    pub body_given: bool,
    pub web: bool,
    /// What the flags given take away from the command's editor path.
    pub withheld: Withheld,
    /// The bytes this shim read off its own stdin to make a subject of them.
    ///
    /// Kept whole rather than as the subject's `String`, because what the
    /// command publishes must be what was submitted to it byte for byte, and
    /// the subject is a decoded copy.
    pub stdin: Option<Vec<u8>>,
    /// The flag each flag-collected subject came through, by its index in
    /// `subjects`.
    pub flagged: Vec<(usize, String)>,
}

/// The forges whose questions this tool knows how to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Forge {
    GitHub,
    GitLab,
}

impl Forge {
    /// Which forge a url is on, where its host says.
    ///
    /// Shared with `guard::push`, which asks the same thing about a push's
    /// destination: whether there is a client that can be asked about it at
    /// all. One classifier rather than two, because two would be free to
    /// disagree about the same url and only one of them could be right.
    ///
    /// The host and only the host. The path is the owner's to name, so
    /// `github.com/acme/gitlab-tools` is on GitHub and
    /// `example.com:org/github-mirror` is on neither. A self-hosted forge still
    /// counts by its name: `gitlab.example.com` is GitLab.
    ///
    /// GitHub is github.com and nothing else, by [`git::is_github_host`]. A
    /// GitHub Enterprise host such as `github.acme.com` is a different forge,
    /// and `gh api` asked without `--hostname` answers about github.com: the
    /// visibility and ownership it reported would be a same-named stranger's.
    /// So an enterprise host is a host no client is asked about.
    pub(crate) fn of_url(url: &str) -> Option<Self> {
        let host = git::host(url)?;
        if git::is_github_host(&host) {
            Some(Self::GitHub)
        } else if host.contains("gitlab") {
            Some(Self::GitLab)
        } else {
            // Not a guess. An unrecognised host means no client applies, and
            // the caller says so rather than reporting an answer nobody read.
            None
        }
    }
}

/// Why a forge CLI gave no answer, told apart by what it printed.
///
/// One classifier rather than three. `guard::names::lookup`, `guard::push` and
/// [`forge_field`] all ask a forge a question that can fail four ways, and all
/// three used to draw their own line -- or, at this seam, none at all: a
/// non-zero exit was one indistinguishable `None`, so a rate limit, an
/// unauthenticated `gh` and a deleted repository arrived at the user as the same
/// sentence about a 404. Three classifiers would be free to disagree about one
/// `Output` and only one of them could be right.
///
/// The line is in stderr, because `gh api` writes the API's error BODY to
/// stdout: `gh: Not Found (HTTP 404)` for a name it will not show us, `gh: Bad
/// credentials (HTTP 401)` for a client it will not talk to, and an "API rate
/// limit exceeded" for a client it has stopped talking to for now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Silence {
    /// The forge answered, and the answer was that it will show us no
    /// repository by this name. A fact about the name -- though not ONE fact:
    /// private, deleted, renamed, mistyped, and a request that carried no
    /// credentials all land here.
    NotFound,
    /// The client is over its budget. Not a fact about the name at all, and the
    /// one silence that ends by itself -- so it carries the wait where the forge
    /// would say.
    RateLimited { resets_in_minutes: Option<u64> },
    /// Anything else: no credentials, no network, no `gh`, a 5xx, a status line
    /// that is not there. The first line of what the tool said, because a
    /// message that names the cause is the difference between a check somebody
    /// fixes and a check somebody bypasses.
    Refused(String),
}

impl Silence {
    /// Classify a failed run of `program`.
    ///
    /// The rate-limit arm asks one further question, and it is the only question
    /// in this binary asked in reply to a failure: `gh api rate_limit` is the
    /// endpoint GitHub exempts from the limit it is reporting, so the ask cannot
    /// deepen the hole it is describing. `None` for the wait where even that did
    /// not answer -- the limit is still the fact, and the clock is the courtesy.
    pub(crate) fn of(program: &str, output: &std::process::Output) -> Self {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("(HTTP 404)") {
            return Self::NotFound;
        }
        if stderr.to_lowercase().contains("rate limit") {
            return Self::RateLimited {
                resets_in_minutes: rate_limit_minutes(program),
            };
        }
        Self::Refused(first_line(&stderr).unwrap_or_else(|| {
            format!(
                "`{program}` exited {}",
                output
                    .status
                    .code()
                    .map_or_else(|| String::from("on a signal"), |code| code.to_string())
            )
        }))
    }

    /// The forge could not be run at all -- no `gh` on PATH, no permission to
    /// exec it. Distinct from a `gh` that ran and refused, and reported that way.
    pub(crate) fn unreachable(program: &str, error: &std::io::Error) -> Self {
        Self::Refused(format!("`{program}` could not be run ({error})"))
    }

    /// The clause a caller puts after "the forge did not say ...".
    ///
    /// One sentence per cause, and the point of having them is that they are
    /// not interchangeable: a rate limit is waited out, an unauthenticated
    /// client is fixed, a 404 is five different repositories at once. A caller
    /// with a better sentence for its own question is free to write one --
    /// `guard::visibility` does, because "no repository by that name" means
    /// something specific when the name is your own `origin`.
    pub(crate) fn sentence(&self) -> String {
        match self {
            Self::NotFound => String::from(
                "The forge will show no repository by that name, which is a private one, a \
                 deleted one, a renamed one, and a request that carried no credentials.",
            ),
            Self::RateLimited { resets_in_minutes } => resets_in_minutes.map_or_else(
                || {
                    String::from(
                        "The forge is rate-limiting this client. This is not an answer about \
                         the repository -- it is the same silence for a public one and a \
                         private one.",
                    )
                },
                |minutes| {
                    format!(
                        "The forge is rate-limiting this client; the budget resets in about \
                         {minutes} minute{}. This is not an answer about the repository -- it \
                         is the same silence for a public one and a private one.",
                        if minutes == 1 { "" } else { "s" }
                    )
                },
            ),
            Self::Refused(what) => format!("The forge was asked and said: {what}"),
        }
    }
}

/// Minutes until the client's forge budget resets, where the forge will say.
fn rate_limit_minutes(program: &str) -> Option<u64> {
    if program != "gh" {
        return None;
    }
    let output = inner_tool(program)
        .args(["api", "rate_limit", "--jq", ".rate.reset"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let reset: u64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    // Rounded UP, so a wait somebody still has to sit through is never reported
    // as no wait at all. A reset already in the past is a clock that disagrees
    // with the forge's, and a wait nobody should be told to take.
    Some(reset.saturating_sub(now).div_ceil(60)).filter(|minutes| *minutes > 0)
}

/// The first non-empty line of what a tool printed, trimmed.
fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

/// Run a forge CLI and read one word out of what it printed.
///
/// `field` names a JSON key to pull out where the CLI cannot be asked to do it;
/// `None` means the whole of stdout is the answer.
fn forge_field(
    program: &str,
    args: &[&str],
    field: Option<&str>,
) -> std::result::Result<String, Silence> {
    let output = match inner_tool(program).args(args).output() {
        Ok(output) => output,
        Err(error) => return Err(Silence::unreachable(program, &error)),
    };
    if !output.status.success() {
        return Err(Silence::of(program, &output));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value = field.map_or_else(
        || Some(text.trim().to_owned()),
        |field| json_string_field(&text, field),
    );
    let value = value.unwrap_or_default().trim().to_lowercase();
    // An empty answer is not an answer. `--jq` on a field that is not there
    // prints a blank line and exits 0, and treating that as a visibility would
    // be a lookup that did not happen wearing the face of one that did. It is
    // its own silence rather than a refusal, because a run that SUCCEEDED and
    // said nothing is not a forge that would not talk to us.
    if value.is_empty() || value == "null" {
        return Err(Silence::Refused(format!(
            "`{program}` exited 0 and printed no visibility"
        )));
    }
    Ok(value)
}

/// What the forge already holds of the text one verb publishes.
///
/// Two verbs publish text that is not all on the command line, and in opposite
/// directions. `gh issue edit --body` RESUBMITS a body the forge stores, so
/// argv carries more than the edit adds: an old body that already held an
/// invisible character could not be edited at all without `UPHOLD_ALLOW`,
/// because the line somebody typed months ago was judged as if it were being
/// typed now. `gh pr merge --squash` with no `--subject` or `--body` carries
/// LESS than it publishes: the forge composes the rest, and that commit message
/// reached the base branch with nothing reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// The edit replaces a stored body; the invisible-character guard judges
    /// the lines it adds.
    StoredBody,
    /// The forge composes whatever part of the merge message was not given;
    /// ask it for that part and judge it.
    ComposedMerge,
    /// GitLab composes the squash commit of a `--squash` merge from its own
    /// template wherever `--squash-message` is not given -- `-m` is the merge
    /// commit's message, not that one. Nothing here can ask it for the text,
    /// so that it was not checked is said.
    ComposedSquash,
}

/// One forge verb's whole option grammar, and what the forge holds of its text.
///
/// Grammar rather than policy, beside [`FORGE_API_COMMANDS`] and for the same
/// reason: that `-l` takes a value on `gh issue create`, that `gh issue edit
/// --body` replaces a stored body, and that `gh pr merge --squash` publishes a
/// message GitHub composes, are facts about `gh`, and no repository should have
/// to write them into its table to be guarded.
///
/// Both lists are written out, switches and value-taking options alike, from
/// `gh` 2.102's own help and the option reference `glab` 1.123.0 generates from
/// its source, and an option in neither is refused rather than guessed at. The
/// lists are compared with those pages, checked in under
/// `tests/fixtures/forge-help`, by a test that fails on an option a list lacks.
///
/// Whole, because a partial list cannot tell a letter it lacks from a value.
/// Splitting `-Bmain` with a list that knew `-n` and not `-B` read `-B`, `-m`,
/// `-a`, `-i` and `-n`, and the `-n` took the `-t` after it for its value, so
/// the title went out unread. Guessing an unlisted switch to take a value
/// swallowed the selector after it, so `gh issue edit 5 --remove-type 6 --body
/// ...` asked about issue 5 alone while `gh` wrote the body to 5 and 6. A forge
/// CLI that grows an option a list lacks is exit 2 until the list learns it,
/// which is a release of this tool and not a body published unread.
struct Grammar {
    command: &'static str,
    /// `verb:noun` in the spelling a table's `match` uses; `api` for the verb
    /// whose second word is an endpoint; `verb:noun:sub` for a subcommand of a
    /// verb, which [`Grammar::subcommands`] names.
    verb: &'static str,
    switches: &'static [&'static str],
    values: &'static [&'static str],
    /// Whether the verb inherits `-R`/`--repo`. `gh api` and `gh gist create`
    /// do not, and `gh` refuses either there.
    repo: bool,
    /// The operands that name a subcommand with a grammar of its own, where it
    /// stands first: `glab mr note create` is not read with `glab mr note`'s
    /// options. One listed with no grammar of its own leaves the invocation
    /// read without one.
    subcommands: &'static [&'static str],
    /// The other names the command's parser takes for this verb's last word:
    /// `cobra`'s `Aliases`, so `gh pr new` is `gh pr create` and `glab mr
    /// accept` is `glab mr merge`. An alias is written back as the name it
    /// stands for before any table is matched (see [`Shim::canonical`]), so a
    /// `match` entry, a `[[shim.verbs]]` entry and a rule's `command.before`
    /// that name the verb name its alias too.
    aliases: &'static [&'static str],
    /// Whether the operands after the first are files the verb uploads, each
    /// spelt `file#label`: `gh release create|upload <tag> <file>...`. The label
    /// and the file's name are published beside the release.
    assets: bool,
    /// What the forge holds of this verb's text, where it holds any.
    held: Option<Held>,
    /// Where the verb takes its body off stdin when no message was given.
    stdin_body: Option<StdinBody>,
}

/// A verb that reads its body off stdin when stdin is not a terminal and no
/// message was given: `glab`'s `NoteBodyFromStdinOrEditor`, which `mr note`,
/// `mr note create|update` and `mr note draft create|update` call.
///
/// A message is given only where the last `-m`/`--message` holds something
/// other than white space: each caller trims it, and a blank one goes to
/// stdin or the editor as no message does. `printf X | glab mr note draft
/// create 1` published `X` while the shim, seeing no body flag, stood in as
/// an editor that never opened; with `-m ' '` it closed the path as well.
#[derive(Debug, Clone, Copy)]
struct StdinBody {
    /// Options that, given at all, keep the body off stdin: `--attach`, whose
    /// file may itself be what is on stdin.
    unless_given: &'static [&'static str],
    /// Options that keep it off stdin when their value is a number other than
    /// zero: `glab mr note --resolve 12` resolves a thread and writes no note.
    unless_nonzero: &'static [&'static str],
}

/// The note verbs that read their body off stdin, and what keeps them from it.
const GLAB_NOTE_BODY: StdinBody = StdinBody {
    unless_given: &["--attach"],
    unless_nonzero: &[],
};
const GLAB_MR_NOTE_BODY: StdinBody = StdinBody {
    unless_given: &[],
    unless_nonzero: &["--resolve", "--unresolve"],
};
/// The option a note's message is given with, on every verb above.
const GLAB_NOTE_MESSAGE: &[&str] = &["-m", "--message"];

/// The options both forge CLIs take on every verb: `-h`/`--help` everywhere,
/// and `-R`/`--repo` wherever [`Grammar::repo`] says.
const FORGE_GLOBAL_SWITCHES: &[&str] = &["-h", "--help"];
const FORGE_GLOBAL_VALUES: &[&str] = &["-R", "--repo"];
/// `gh`'s body options on the verbs that store or merge one. A title on the
/// same command line is not that body, whatever the table calls it -- `uphold
/// init`'s table reads `--title` as text.
const GH_BODY_FLAGS: &[&str] = &["-b", "--body", "-F", "--body-file"];

/// A verb's grammar with the defaults most verbs take.
const fn grammar(
    command: &'static str,
    verb: &'static str,
    switches: &'static [&'static str],
    values: &'static [&'static str],
) -> Grammar {
    Grammar {
        command,
        verb,
        switches,
        values,
        repo: true,
        subcommands: &[],
        aliases: &[],
        assets: false,
        held: None,
        stdin_body: None,
    }
}

/// `gh pr comment` and `gh issue comment` take the same options.
const GH_COMMENT_SWITCHES: &[&str] = &[
    "--create-if-none",
    "--delete-last",
    "--edit-last",
    "-e",
    "--editor",
    "-w",
    "--web",
    "--yes",
];
const GH_COMMENT_VALUES: &[&str] = &["--attach", "-b", "--body", "-F", "--body-file"];

/// Every verb the shipped tables match, each with its whole grammar.
const FORGE_GRAMMAR: &[Grammar] = &[
    Grammar {
        aliases: &["new"],
        ..grammar(
            "gh",
            "pr:create",
            &[
                "-d",
                "--draft",
                "--dry-run",
                "-e",
                "--editor",
                "-f",
                "--fill",
                "--fill-first",
                "--fill-verbose",
                "--no-maintainer-edit",
                "-w",
                "--web",
            ],
            &[
                "-a",
                "--assignee",
                "--attach",
                "-B",
                "--base",
                "-b",
                "--body",
                "-F",
                "--body-file",
                "-H",
                "--head",
                "-l",
                "--label",
                "-m",
                "--milestone",
                "-p",
                "--project",
                "--recover",
                "-r",
                "--reviewer",
                "-T",
                "--template",
                "-t",
                "--title",
            ],
        )
    },
    Grammar {
        held: Some(Held::StoredBody),
        ..grammar(
            "gh",
            "pr:edit",
            &["--remove-milestone"],
            &[
                "--add-assignee",
                "--add-label",
                "--add-project",
                "--add-reviewer",
                "--attach",
                "-B",
                "--base",
                "-b",
                "--body",
                "-F",
                "--body-file",
                "-m",
                "--milestone",
                "--remove-assignee",
                "--remove-label",
                "--remove-project",
                "--remove-reviewer",
                "-t",
                "--title",
            ],
        )
    },
    grammar("gh", "pr:comment", GH_COMMENT_SWITCHES, GH_COMMENT_VALUES),
    grammar(
        "gh",
        "pr:review",
        &[
            "-a",
            "--approve",
            "-c",
            "--comment",
            "-r",
            "--request-changes",
        ],
        &["-b", "--body", "-F", "--body-file"],
    ),
    Grammar {
        held: Some(Held::ComposedMerge),
        ..grammar(
            "gh",
            "pr:merge",
            &[
                "--admin",
                "--auto",
                "-d",
                "--delete-branch",
                "--disable-auto",
                "-m",
                "--merge",
                "-r",
                "--rebase",
                "-s",
                "--squash",
            ],
            &[
                "-A",
                "--author-email",
                "-b",
                "--body",
                "-F",
                "--body-file",
                "--match-head-commit",
                "-t",
                "--subject",
            ],
        )
    },
    grammar(
        "gh",
        "pr:close",
        &["-d", "--delete-branch"],
        &["-c", "--comment"],
    ),
    grammar("gh", "pr:reopen", &[], &["-c", "--comment"]),
    Grammar {
        aliases: &["new"],
        ..grammar(
            "gh",
            "issue:create",
            &["-e", "--editor", "-w", "--web"],
            &[
                "-a",
                "--assignee",
                "--attach",
                "--blocked-by",
                "--blocking",
                "-b",
                "--body",
                "-F",
                "--body-file",
                "-l",
                "--label",
                "-m",
                "--milestone",
                "--parent",
                "-p",
                "--project",
                "--recover",
                "-T",
                "--template",
                "-t",
                "--title",
                "--type",
            ],
        )
    },
    Grammar {
        held: Some(Held::StoredBody),
        ..grammar(
            "gh",
            "issue:edit",
            &["--remove-milestone", "--remove-parent", "--remove-type"],
            &[
                "--add-assignee",
                "--add-blocked-by",
                "--add-blocking",
                "--add-label",
                "--add-project",
                "--add-sub-issue",
                "--attach",
                "-b",
                "--body",
                "-F",
                "--body-file",
                "-m",
                "--milestone",
                "--parent",
                "--remove-assignee",
                "--remove-blocked-by",
                "--remove-blocking",
                "--remove-label",
                "--remove-project",
                "--remove-sub-issue",
                "-t",
                "--title",
                "--type",
            ],
        )
    },
    grammar(
        "gh",
        "issue:comment",
        GH_COMMENT_SWITCHES,
        GH_COMMENT_VALUES,
    ),
    grammar(
        "gh",
        "issue:close",
        &[],
        &["-c", "--comment", "--duplicate-of", "-r", "--reason"],
    ),
    grammar("gh", "issue:reopen", &[], &["-c", "--comment"]),
    Grammar {
        aliases: &["new"],
        assets: true,
        ..grammar(
            "gh",
            "release:create",
            &[
                "-d",
                "--draft",
                "--fail-on-no-commits",
                "--generate-notes",
                "--latest",
                "--notes-from-tag",
                "-p",
                "--prerelease",
                "--verify-tag",
            ],
            &[
                "--discussion-category",
                "-n",
                "--notes",
                "-F",
                "--notes-file",
                "--notes-start-tag",
                "--target",
                "-t",
                "--title",
            ],
        )
    },
    Grammar {
        assets: true,
        ..grammar("gh", "release:upload", &["--clobber"], &[])
    },
    grammar(
        "gh",
        "release:edit",
        &["--draft", "--latest", "--prerelease", "--verify-tag"],
        &[
            "--discussion-category",
            "-n",
            "--notes",
            "-F",
            "--notes-file",
            "--tag",
            "--target",
            "-t",
            "--title",
        ],
    ),
    Grammar {
        repo: false,
        aliases: &["new"],
        ..grammar(
            "gh",
            "gist:create",
            &["-p", "--public", "-w", "--web"],
            &["-d", "--desc", "-f", "--filename"],
        )
    },
    Grammar {
        repo: false,
        ..grammar(
            "gh",
            "api",
            &[
                "--allow-escape-sequences",
                "-i",
                "--include",
                "--paginate",
                "--silent",
                "--slurp",
                "--verbose",
            ],
            &[
                "--cache",
                "-F",
                "--field",
                "-H",
                "--header",
                "--hostname",
                "--input",
                "-q",
                "--jq",
                "-X",
                "--method",
                "-p",
                "--preview",
                "-f",
                "--raw-field",
                "-t",
                "--template",
            ],
        )
    },
    Grammar {
        aliases: &["new"],
        ..grammar(
            "glab",
            "mr:create",
            &[
                "--allow-collaboration",
                "--auto-merge",
                "--copy-issue-labels",
                "--create-source-branch",
                "--draft",
                "-f",
                "--fill",
                "--fill-commit-body",
                "--no-editor",
                "--push",
                "--recover",
                "--remove-source-branch",
                "--signoff",
                "--squash-before-merge",
                "-w",
                "--web",
                "--wip",
                "-y",
                "--yes",
            ],
            &[
                "-a",
                "--assignee",
                "--attach",
                "-d",
                "--description",
                "--description-file",
                "-H",
                "--head",
                "-l",
                "--label",
                "-m",
                "--milestone",
                "-i",
                "--related-issue",
                "--reviewer",
                "-s",
                "--source-branch",
                "-b",
                "--target-branch",
                // Hidden and deprecated in favour of `--repo`, and still read.
                "--target-project",
                "--template",
                "-t",
                "--title",
            ],
        )
    },
    grammar(
        "glab",
        "mr:update",
        &[
            "--draft",
            "-f",
            "--fill",
            "--fill-commit-body",
            "--lock-discussion",
            "-r",
            "--ready",
            "--remove-source-branch",
            "--squash-before-merge",
            "--unassign",
            "--unlock-discussion",
            "--wip",
            "-y",
            "--yes",
        ],
        &[
            "-a",
            "--assignee",
            "--attach",
            "-d",
            "--description",
            "--description-file",
            "-l",
            "--label",
            "-m",
            "--milestone",
            "--reviewer",
            "--target-branch",
            "-t",
            "--title",
            "-u",
            "--unlabel",
        ],
    ),
    // `glab mr note` creates a note itself, through options its help no
    // longer lists because they are deprecated in favour of `mr note create`
    // -- and still read.
    Grammar {
        subcommands: &[
            "create", "delete", "draft", "list", "reopen", "resolve", "update",
        ],
        aliases: &["comment"],
        stdin_body: Some(GLAB_MR_NOTE_BODY),
        ..grammar(
            "glab",
            "mr:note",
            &["--unique"],
            &["-m", "--message", "--resolve", "--unresolve"],
        )
    },
    Grammar {
        stdin_body: Some(GLAB_NOTE_BODY),
        ..grammar(
            "glab",
            "mr:note:create",
            &["--internal", "--resolvable", "--unique"],
            &[
                "--attach",
                "--file",
                "--line",
                "-m",
                "--message",
                "--old-line",
                "--reply",
            ],
        )
    },
    Grammar {
        stdin_body: Some(GLAB_NOTE_BODY),
        ..grammar(
            "glab",
            "mr:note:update",
            &[],
            &["--attach", "-m", "--message"],
        )
    },
    grammar("glab", "mr:note:delete", &["-y", "--yes"], &[]),
    grammar(
        "glab",
        "mr:note:list",
        &[],
        &[
            "--file", "--jq", "-F", "--output", "--state", "-t", "--type",
        ],
    ),
    grammar("glab", "mr:note:reopen", &[], &[]),
    grammar("glab", "mr:note:resolve", &[], &[]),
    // A pending review comment: written now, published by `draft publish`
    // with whatever summary note that carries.
    Grammar {
        subcommands: &["create", "delete", "list", "publish", "update"],
        ..grammar("glab", "mr:note:draft", &[], &[])
    },
    Grammar {
        stdin_body: Some(GLAB_NOTE_BODY),
        ..grammar(
            "glab",
            "mr:note:draft:create",
            &[],
            &[
                "--attach",
                "--file",
                "--line",
                "-m",
                "--message",
                "--old-line",
                "--reply",
            ],
        )
    },
    Grammar {
        stdin_body: Some(GLAB_NOTE_BODY),
        ..grammar(
            "glab",
            "mr:note:draft:update",
            &[],
            &["--attach", "-m", "--message"],
        )
    },
    grammar("glab", "mr:note:draft:delete", &["-y", "--yes"], &[]),
    grammar(
        "glab",
        "mr:note:draft:list",
        &[],
        &["--file", "--jq", "-F", "--output"],
    ),
    grammar(
        "glab",
        "mr:note:draft:publish",
        &["--internal", "-y", "--yes"],
        &["-m", "--message", "--reviewer-state"],
    ),
    Grammar {
        held: Some(Held::ComposedSquash),
        aliases: &["accept"],
        ..grammar(
            "glab",
            "mr:merge",
            &[
                "--auto-merge",
                "-r",
                "--rebase",
                "-d",
                "--remove-source-branch",
                "-s",
                "--squash",
                // Hidden and deprecated in favour of `--auto-merge`.
                "--when-pipeline-succeeds",
                "-y",
                "--yes",
            ],
            &["-m", "--message", "--sha", "--squash-message"],
        )
    },
    Grammar {
        aliases: &["new"],
        ..grammar(
            "glab",
            "issue:create",
            &[
                "-c",
                "--confidential",
                "--no-editor",
                "--recover",
                "--web",
                "-y",
                "--yes",
            ],
            &[
                "-a",
                "--assignee",
                "--attach",
                "-d",
                "--description",
                "--description-file",
                "--due-date",
                "--epic",
                "-l",
                "--label",
                "--link-type",
                "--linked-issues",
                "--linked-mr",
                "-m",
                "--milestone",
                "--template",
                "-e",
                "--time-estimate",
                "-s",
                "--time-spent",
                "-t",
                "--title",
                "-w",
                "--weight",
            ],
        )
    },
    grammar(
        "glab",
        "issue:update",
        &[
            "-c",
            "--confidential",
            "--lock-discussion",
            "-p",
            "--public",
            "--remove-estimate",
            "--remove-time-spent",
            "--unassign",
            "--unlock-discussion",
        ],
        &[
            "-a",
            "--assignee",
            "--attach",
            "-d",
            "--description",
            "--description-file",
            "--due-date",
            "--estimate",
            "-l",
            "--label",
            "-m",
            "--milestone",
            "--spend",
            "-t",
            "--title",
            "-u",
            "--unlabel",
            "-w",
            "--weight",
        ],
    ),
    Grammar {
        aliases: &["comment"],
        ..grammar("glab", "issue:note", &[], &["--attach", "-m", "--message"])
    },
    grammar(
        "glab",
        "work-items:create",
        &["-c", "--confidential"],
        &[
            "--attach",
            "-d",
            "--description",
            "--description-file",
            "-g",
            "--group",
            "--jq",
            "-F",
            "--output",
            "-t",
            "--title",
            "-T",
            "--type",
        ],
    ),
    grammar(
        "glab",
        "work-items:update",
        &[],
        &[
            "-a",
            "--assignee",
            "--attach",
            "-d",
            "--description",
            "--description-file",
            "--duedate",
            "-g",
            "--group",
            "--jq",
            "-m",
            "--milestone",
            "-F",
            "--output",
            "--startdate",
            "-t",
            "--title",
            "-w",
            "--weight",
        ],
    ),
    Grammar {
        repo: false,
        ..grammar(
            "glab",
            "api",
            &["-i", "--include", "--paginate", "--silent"],
            &[
                "-F",
                "--field",
                "--form",
                "-H",
                "--header",
                "--hostname",
                "--input",
                "-X",
                "--method",
                "--output",
                "--placeholder",
                "-f",
                "--raw-field",
            ],
        )
    },
];

/// The option that uploads a file and writes a reference to it into the text,
/// on every verb of either command that takes one.
const ATTACH_FLAGS: &[&str] = &["--attach"];

/// The switches that make a verb publish text from a source this shim never
/// reads, by command, with the options that put the same text on the command
/// line instead.
///
/// `gh release create --notes-from-tag` publishes the tag's annotation as the
/// notes, and `glab mr create --recover` and `glab issue create --recover`
/// load the title and description from a recovery file `glab` keeps. Neither
/// is on the command line, so neither is judged, and the switch is refused
/// rather than read: a copy of where `git` keeps a tag's message, or of
/// `glab`'s recovery file format, would be one more reading of the command's
/// internals inside the guard. Each verb's grammar decides where the switch
/// is one.
const UNREAD_SOURCE_SWITCHES: &[(&str, &str, &str)] = &[
    ("gh", "--notes-from-tag", "`--notes`/`-n`"),
    (
        "glab",
        "--recover",
        "`--title`/`-t` and `--description`/`-d`",
    ),
];

/// A file's name as `filepath.Base` gives it, where it has one.
fn base_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
}

/// What one `--attach` publishes besides the file itself.
///
/// `gh` writes an image as `![alt](url)`: the alt is what follows the `#`
/// after the longest prefix of the value that names a file, and where there
/// is none, the file's name without its extension and with each `.` a space
/// (`internal/attachments`, `parseArg` and `newImageAsset`). A comment that
/// attaches a file needs no body, so that text was the whole of what it
/// published. `glab` uploads the file under its own name, and GitLab writes
/// the name into the reference; `-` is uploaded as `upload` and an extension.
/// The file's name is judged on both, because both send it.
fn attached_subjects(command: &str, value: &str) -> Vec<Subject> {
    let text = |published: String| Subject {
        kind: "text",
        value: published,
        added: None,
    };
    if command == "glab" {
        return if value == "-" {
            Vec::new()
        } else {
            base_name(value).map(text).into_iter().collect()
        };
    }
    let (file, alt) = attach_parts(value);
    let name = base_name(file);
    let alt = if alt.is_empty() {
        name.as_deref().map_or_else(String::new, |name| {
            let stem = name
                .rfind('.')
                .map_or(name, |dot| name.get(..dot).unwrap_or_default());
            stem.replace('.', " ")
        })
    } else {
        alt.to_owned()
    };
    let mut subjects: Vec<Subject> = name.into_iter().map(text).collect();
    if !alt.is_empty() {
        subjects.push(text(alt));
    }
    subjects
}

/// `gh`'s split of `path#alt text`: an existing file wins over the `#`, and
/// of the prefixes before a `#` that name one, the longest does.
fn attach_parts(value: &str) -> (&str, &str) {
    if Path::new(value).exists() {
        return (value, "");
    }
    let mut end = value.len();
    while let Some(hash) = value.get(..end).and_then(|head| head.rfind('#')) {
        if hash == 0 {
            break;
        }
        let file = value.get(..hash).unwrap_or_default();
        if Path::new(file).exists() {
            return (file, value.get(hash + 1..).unwrap_or_default());
        }
        end = hash;
    }
    match value.rfind('#') {
        Some(hash) if hash > 0 => (
            value.get(..hash).unwrap_or_default(),
            value.get(hash + 1..).unwrap_or_default(),
        ),
        _ => (value, ""),
    }
}

/// What one release asset operand publishes besides the file: its label and
/// its name, which the release lists it by.
///
/// `gh`'s `AssetsFromArgs`: an operand holding a `#` is `file#label`, split at
/// the first `#` past the start, and any other operand is a pattern `gh`
/// expands itself. The names a pattern matches are not on the command line,
/// so one that holds a pattern character is refused rather than read as one
/// file: let the shell expand it, and the names are the operands.
fn asset_subjects(command: &str, on: &str, operand: &str) -> Result<Vec<Subject>> {
    let text = |value: &str| Subject {
        kind: "text",
        value: value.to_owned(),
        added: None,
    };
    let (file, label) = match operand.find('#') {
        Some(hash) if hash > 0 => (
            operand.get(..hash).unwrap_or_default(),
            operand.get(hash + 1..).unwrap_or_default(),
        ),
        None if operand.contains(['*', '?', '[', '\\']) => {
            return Err(Fatal::new(format!(
                "{command}: `{on}` expands {operand:?} itself, and the names of the files it \
                 matches are published with the release, so what would be published could not be \
                 read. Nothing was published; let the shell expand the pattern"
            )));
        }
        // A `#` that opens the operand names a file of that name.
        Some(_) | None => (operand, ""),
    };
    let mut subjects: Vec<Subject> = base_name(file).iter().map(|name| text(name)).collect();
    if !label.is_empty() {
        subjects.push(text(label));
    }
    Ok(subjects)
}

impl Grammar {
    /// The grammar written down for one command's verb, where there is one.
    fn of(command: &str, verb: &str) -> Option<&'static Self> {
        FORGE_GRAMMAR
            .iter()
            .find(|grammar| grammar.command == command && grammar.verb == verb)
    }

    /// The grammar of the verb one level below `parent` that `word` names, by
    /// its name or by one of its aliases, as `cobra` finds a subcommand.
    fn under(command: &str, parent: &str, word: &str) -> Option<&'static Self> {
        FORGE_GRAMMAR.iter().find(|grammar| {
            grammar.command == command
                && grammar.verb.rsplit_once(':').is_some_and(|(above, name)| {
                    above == parent && (name == word || grammar.aliases.contains(&word))
                })
        })
    }

    /// Whether an option takes a value: `Some(false)` a switch, `Some(true)`
    /// a value, `None` an option this grammar does not know.
    fn arity(&self, flag: &str) -> Option<bool> {
        if self.switches.contains(&flag) || FORGE_GLOBAL_SWITCHES.contains(&flag) {
            Some(false)
        } else if self.values.contains(&flag) || (self.repo && FORGE_GLOBAL_VALUES.contains(&flag))
        {
            Some(true)
        } else {
            None
        }
    }
}

/// The words `cobra` reads as the command path and its arguments, by index:
/// its `stripFlags`, which every `gh` and `glab` verb is found with.
///
/// An option without `=` -- long, or a two-character short one -- that
/// `switch` does not name takes the word after it, whether the level knows the
/// option or not; a cluster, an `=` form, `-` and an empty word take nothing
/// and are no command. `--` ends the walk. The words at `taken` are the path
/// levels above this one, which `cobra` removes before it looks
/// (`argsMinusFirstX`).
///
/// It is not pflag's rule, and the difference is a hole: `gh pr -d 1 close`
/// is `pr close`, because `pr` does not know `-d` and passes `1` over with it,
/// while a reading that took `-d` for a switch found the pair `pr:1`, matched
/// no grammar and no `[[shim.verbs]]` entry, and read the comment after it
/// with neither.
fn strip_flags(argv: &[String], switch: impl Fn(&str) -> bool, taken: &[usize]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut index = 0;
    while let Some(argument) = argv.get(index) {
        index += 1;
        if taken.contains(&(index - 1)) {
            continue;
        }
        if argument == "--" {
            break;
        }
        if argument.is_empty() || argument.starts_with('-') {
            let spelt = argument.starts_with("--") || argument.len() == 2;
            if spelt && !argument.contains('=') && !switch(argument) {
                // The next word that is still there, as `cobra` sees the
                // arguments once the path above has been taken out of them.
                while taken.contains(&index) {
                    index += 1;
                }
                index += 1;
            }
            continue;
        }
        found.push(index - 1);
    }
    found
}

/// Where in argv a forge CLI finds its verb and noun: `stripFlags` at the
/// root, then again at the verb with the verb taken out. Both levels know only
/// the help and version switches, so every other option there takes a word.
fn forge_path(command: &str, argv: &[String]) -> Vec<usize> {
    let switch = |flag: &str| {
        FORGE_GLOBAL_SWITCHES.contains(&flag)
            || flag == "--version"
            || (command == "glab" && flag == "-v")
    };
    let mut path = Vec::new();
    for _ in 0..2 {
        let Some(next) = strip_flags(argv, switch, &path).first().copied() else {
            break;
        };
        path.push(next);
    }
    path
}

/// One option word, read under a verb's whole grammar: the switches it turns
/// on, and the one value-taking option it ends with, if any, with its value
/// where the same word carries it.
#[derive(Debug, Default, PartialEq, Eq)]
struct OptionWord {
    /// Each switch and how it was spelt: `--squash=false` is `--squash` with
    /// `false` paired to it; a letter of a cluster is never paired, because
    /// [`read_cluster`] drops one spelt off.
    switches: Vec<(String, Option<String>)>,
    valued: Option<(String, Option<String>)>,
}

impl OptionWord {
    /// Read one word that starts with `-`, or name the option the grammar does
    /// not know.
    fn read(argument: &str, grammar: &Grammar) -> std::result::Result<Self, String> {
        let mut word = Self::default();
        if argument.starts_with("--") {
            let (flag, inline) = match argument.split_once('=') {
                Some((flag, value)) => (flag.to_owned(), Some(value.to_owned())),
                None => (argument.to_owned(), None),
            };
            match grammar.arity(&flag) {
                None => return Err(flag),
                Some(false) => word.switches.push((flag, inline)),
                Some(true) => word.valued = Some((flag, inline)),
            }
            return Ok(word);
        }
        let cluster = read_cluster(argument, |flag| grammar.arity(flag));
        if let Some(unknown) = cluster.unknown.into_iter().next() {
            return Err(unknown);
        }
        word.switches = cluster
            .switches
            .into_iter()
            .map(|switch| (switch, None))
            .collect();
        word.valued = cluster.valued;
        Ok(word)
    }
}

/// The GraphQL fields GitHub answers "what would this merge write" with. They
/// are what `gh pr merge` itself reads to seed "Edit commit message", so the
/// message judged here is the message the forge would write, composed by the
/// forge under the repository's own squash and merge settings -- not a guess
/// at its composition rule.
const MERGE_TEXT_QUERY: &str = "query($id: ID!, $method: PullRequestMergeMethod!) { node(id: $id) \
     { ... on PullRequest { viewerMergeHeadlineText(mergeType: $method) \
     viewerMergeBodyText(mergeType: $method) } } }";

/// One verb's argv, read for what [`Held`] needs: the operands after the verb
/// and noun, the switches given, and the repository it names.
#[derive(Debug, Default, PartialEq, Eq)]
struct Operands {
    /// The words that are neither an option nor an option's value, after the
    /// command's own two (`pr merge`).
    selectors: Vec<String>,
    /// Every switch spelt on, in its own spelling: `-s`, `--squash`. A short
    /// cluster `-sd` is read the way the command reads it, as `-s` and `-d`.
    switches: Vec<String>,
    /// What `-R`/`--repo` named. Read here, off `gh`'s own grammar, rather
    /// than off the table's `target_flags`: the forge has to be asked about
    /// the repository the command will act on, and a table that does not
    /// declare the flag does not stop `gh` reading it.
    repo: Option<String>,
}

impl Operands {
    /// Read argv under one verb's grammar, or name the option it does not
    /// know.
    /// `path` is where the command's own words are -- `pr merge` -- which are
    /// no selector wherever they stand.
    fn of(argv: &[String], grammar: &Grammar, path: &[usize]) -> std::result::Result<Self, String> {
        let mut positional = Vec::new();
        let mut operands = Self::default();
        let mut index = 0;
        while let Some(argument) = argv.get(index) {
            index += 1;
            if argument == "--" {
                positional.extend(argv.get(index..).unwrap_or_default().iter().cloned());
                break;
            }
            if !argument.starts_with('-') || argument == "-" {
                if !path.contains(&(index - 1)) {
                    positional.push(argument.clone());
                }
                continue;
            }
            let word = OptionWord::read(argument, grammar)?;
            for (switch, paired) in word.switches {
                if switched_on(paired.is_some(), paired.as_deref().unwrap_or_default()) {
                    operands.switches.push(switch);
                }
            }
            let Some((flag, inline)) = word.valued else {
                continue;
            };
            let value = inline.or_else(|| {
                let next = argv.get(index).cloned();
                index += usize::from(next.is_some());
                next
            });
            if FORGE_GLOBAL_VALUES.contains(&flag.as_str()) {
                operands.repo = value.filter(|repo| !repo.is_empty());
            }
        }
        operands.selectors = positional;
        Ok(operands)
    }

    fn switched(&self, spellings: &[&str]) -> bool {
        self.switches
            .iter()
            .any(|switch| spellings.contains(&switch.as_str()))
    }
}

/// The text the forge holds of this invocation: the stored body an edit
/// resubmits, and the merge message the forge composes where none was given.
/// After the scope questions and before any checker, because both change WHAT
/// is judged -- and only where a rule that is not switched off will read it.
fn held_text(
    shim: &Shim,
    name: &str,
    words: &[String],
    checkers: &[&Rule],
    any_applies: bool,
    collected: &mut Collected,
) -> Result<bool> {
    if !any_applies || checkers.iter().all(|rule| crate::guard::bypassed(&rule.id)) {
        return Ok(false);
    }
    let path = if shim.editor_env.is_some() {
        editor_path(
            shim.for_verb(words).editor,
            collected,
            can_prompt(collected),
        )
    } else {
        EditorPath::Forge
    };
    shim.read_held(name, words, collected, path)
}

/// The bidirectional embeddings, overrides and isolates: a character that
/// reorders what follows it until it is closed, on its own line and past it.
const fn is_bidi_control(character: char) -> bool {
    matches!(character, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The lines of `edited` that `stored` does not already hold, counted: a line
/// the stored body carries once and the edit carries twice is added once.
/// Every other line is left in place and empty, so a finding in what the edit
/// adds is reported by its line in the body and not in an extract of it.
///
/// The line is the unit because it is the unit a person edits a body in, and
/// the comparison ignores a trailing carriage return because the forge stores
/// a body typed in its web editor with CRLF and hands one written by a CLI
/// back with LF. A line an edit changed is a line it added, whole -- so an
/// invisible character on the line being edited is still read.
///
/// A line carrying a bidi control is kept whether the edit added it or not.
/// Its effect is not confined to the line: an override left open reorders
/// whatever is placed after it, so an edit that moves such a line, or writes a
/// new line beneath it, changes what the old character does, and judging only
/// the new line would miss exactly that.
fn added_lines(stored: &str, edited: &str) -> String {
    let mut held: BTreeMap<&str, usize> = BTreeMap::new();
    for line in stored.split('\n') {
        *held.entry(line.trim_end_matches('\r')).or_default() += 1;
    }
    edited
        .split('\n')
        .map(|line| {
            let bare = line.trim_end_matches('\r');
            if bare.chars().any(is_bidi_control) {
                return line;
            }
            match held.get_mut(bare) {
                Some(count) if *count > 0 => {
                    *count -= 1;
                    ""
                }
                _ => line,
            }
        })
        .collect::<Vec<&str>>()
        .join("\n")
}

/// Run `gh` and read what it printed as JSON.
fn gh_json(args: &[&str]) -> std::result::Result<serde_json::Value, Silence> {
    let output = match inner_tool("gh").args(args).output() {
        Ok(output) => output,
        Err(error) => return Err(Silence::unreachable("gh", &error)),
    };
    if !output.status.success() {
        return Err(Silence::of("gh", &output));
    }
    json_value(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| Silence::Refused(String::from("`gh` exited 0 and printed no JSON")))
}

impl Shim {
    /// What the forge holds of this invocation's text, folded into what it
    /// collected. True where the message the forge composes was read, so the
    /// notice that it was not is not printed over it.
    ///
    /// Asked only where some rule will read the answer: a forge round trip
    /// for a subject no checker looks at is a network call made for nothing,
    /// and a forge that is down would then refuse a command nothing checks.
    /// Where it IS asked and cannot answer, the answer is exit 2 -- the text
    /// the command would publish could not be established, which is not a
    /// pass.
    fn read_held(
        &self,
        name: &str,
        argv: &[String],
        collected: &mut Collected,
        path: EditorPath,
    ) -> Result<bool> {
        let words = self.verb_words(argv);
        let Some((grammar, held, at)) = self
            .grammar_at(argv)
            .and_then(|(grammar, at)| Some((grammar, grammar.held?, at)))
        else {
            return Ok(false);
        };
        // Read only once the answer is needed, so an option this grammar does
        // not know refuses only an invocation whose text depends on it.
        let operands = || {
            Operands::of(argv, grammar, &at).map_err(|flag| {
                Fatal::new(format!(
                    "{name}: `{name} {} {}` was given {flag:?}, an option this shim does not know \
                     on that verb, so which {} the forge would be asked about could not be \
                     established and nothing was checked. Nothing was published",
                    words.verb,
                    words.noun,
                    match held {
                        Held::StoredBody => "issue or pull request, and which stored body,",
                        Held::ComposedMerge => "pull request and which merge method",
                        Held::ComposedSquash => "merge method",
                    }
                ))
            })
        };
        match held {
            Held::StoredBody => {
                // Only the body an edit resubmits is narrowed, and only a body
                // flag asks the forge: a title-only edit costs no round trip.
                let bodies: Vec<usize> = collected
                    .flagged
                    .iter()
                    .filter(|(_, flag)| GH_BODY_FLAGS.contains(&flag.as_str()))
                    .map(|(index, _)| *index)
                    .collect();
                if bodies.is_empty() {
                    return Ok(false);
                }
                Self::narrow_to_added(name, &words, &operands()?, collected, &bodies)?;
                Ok(false)
            }
            Held::ComposedMerge => {
                // An editor the shim stands in as reads the message the
                // command seeds it with; `--web` and an inert flag merge
                // nothing here.
                if matches!(path, EditorPath::Opens | EditorPath::Offered)
                    || collected.web
                    || collected.withheld == Withheld::Everything
                {
                    return Ok(false);
                }
                // `gh` 2.102, pkg/cmd/pr/merge: `commitHeadline` is sent only
                // where `--subject` is not empty (`http.go`, `if
                // payload.commitSubject != ""`), while `commitBody` is sent
                // whenever `--body` or `--body-file` was given (`merge.go`
                // sets `BodySet` on either flag; `http.go` sends it on
                // `setCommitBody`), empty or not. So an empty subject is the
                // forge's to compose, and an empty body is the body.
                let headline = !collected
                    .subjects
                    .iter()
                    .any(|subject| subject.kind == Subject::HEADLINE && !subject.value.is_empty());
                let body = !collected.body_given;
                if !headline && !body {
                    return Ok(false);
                }
                Self::read_composed(name, &operands()?, collected, headline, body)
            }
            Held::ComposedSquash => {
                // With no message at all, the notice that the forge composes
                // the message is the editor path's to give, and it covers both
                // commits; here one was given and the other was not.
                if !collected.body_given || collected.withheld == Withheld::Everything {
                    return Ok(false);
                }
                let given = |spellings: &[&str]| {
                    collected
                        .flagged
                        .iter()
                        .any(|(_, flag)| spellings.contains(&flag.as_str()))
                };
                let verb = format!("{name} {} {}", words.verb, words.noun);
                if operands()?.switched(&["-s", "--squash"]) && !given(&["--squash-message"]) {
                    eprintln!(
                        "{name}: `{verb} --squash` was given no `--squash-message`, so the squash \
                         commit message the forge composes for it was not checked."
                    );
                }
                if !given(&["-m", "--message"]) {
                    eprintln!(
                        "{name}: `{verb}` was given no `--message`, so the merge commit message \
                         the forge composes for it, where it writes one, was not checked."
                    );
                }
                Ok(false)
            }
        }
    }

    /// Mark every body subject with the lines it adds to the body stored under
    /// each issue or pull request the edit names.
    fn narrow_to_added(
        name: &str,
        words: &Words,
        operands: &Operands,
        collected: &mut Collected,
        bodies: &[usize],
    ) -> Result<()> {
        // `gh pr edit` with no selector edits the current branch's pull
        // request, and `gh pr view` with none answers about the same one.
        let selectors: Vec<Option<&str>> = if operands.selectors.is_empty() {
            vec![None]
        } else {
            operands
                .selectors
                .iter()
                .map(|selector| Some(selector.as_str()))
                .collect()
        };
        let mut stored = Vec::new();
        for selector in &selectors {
            let mut args = vec![words.verb.as_str(), "view"];
            args.extend(selector.iter());
            if let Some(repo) = operands.repo.as_deref() {
                args.extend(["-R", repo]);
            }
            args.extend(["--json", "body"]);
            let body = gh_json(&args).and_then(|answer| {
                answer
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        Silence::Refused(String::from("`gh` answered without a body field"))
                    })
            });
            stored.push(body.map_err(|silence| {
                Fatal::new(format!(
                    "{name}: `{name} {}` could not be asked for the body this edit replaces, so \
                     which lines it adds could not be established and nothing was checked. {} \
                     Nothing was published",
                    args.join(" "),
                    silence.sentence()
                ))
            })?);
        }
        // One subject per stored body, each carrying the whole text every
        // checker reads and the added lines the invisible-character guard
        // reads: the edit writes the same body to each, and what it adds
        // differs per body.
        let mut narrowed = Vec::new();
        for (index, subject) in std::mem::take(&mut collected.subjects)
            .into_iter()
            .enumerate()
        {
            if !bodies.contains(&index) {
                narrowed.push(subject);
                continue;
            }
            for body in &stored {
                narrowed.push(Subject {
                    kind: subject.kind,
                    added: Some(added_lines(body, &subject.value)),
                    value: subject.value.clone(),
                });
            }
        }
        collected.subjects = narrowed;
        Ok(())
    }

    /// Ask the forge for the parts of a squash or merge commit message nobody
    /// gave, and add them as the subjects they are.
    fn read_composed(
        name: &str,
        operands: &Operands,
        collected: &mut Collected,
        headline: bool,
        body: bool,
    ) -> Result<bool> {
        // A rebase writes no message of the forge's, and with no method at
        // all there is no merge here to compose one for: `gh` refuses the
        // invocation itself off a terminal.
        let method = if operands.switched(&["-s", "--squash"]) {
            "SQUASH"
        } else if operands.switched(&["-m", "--merge"]) {
            "MERGE"
        } else {
            return Ok(false);
        };
        let missing = match (headline, body) {
            (true, true) => "subject or body",
            (true, false) => "subject",
            _ => "body",
        };
        let mut view = vec!["pr", "view"];
        view.extend(operands.selectors.first().map(String::as_str));
        if let Some(repo) = operands.repo.as_deref() {
            view.extend(["-R", repo]);
        }
        view.extend(["--json", "id"]);
        let unasked = |what: &str, silence: &Silence| {
            Fatal::new(format!(
                "{name}: no {missing} was given, so the forge composes it, and `{name} {what}` \
                 could not ask the forge what it would compose. {} Nothing was published",
                silence.sentence()
            ))
        };
        let id = gh_json(&view)
            .and_then(|answer| {
                answer
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| Silence::Refused(String::from("`gh` answered without an id")))
            })
            .map_err(|silence| unasked(&view.join(" "), &silence))?;
        let query = format!("query={MERGE_TEXT_QUERY}");
        let id_field = format!("id={id}");
        let method_field = format!("method={method}");
        let ask = [
            "api",
            "graphql",
            "-f",
            &query,
            "-f",
            &id_field,
            "-f",
            &method_field,
        ];
        let node = gh_json(&ask)
            .and_then(|answer| {
                answer
                    .pointer("/data/node")
                    .cloned()
                    .filter(serde_json::Value::is_object)
                    .ok_or_else(|| {
                        Silence::Refused(String::from(
                            "the forge answered without the pull request's merge text",
                        ))
                    })
            })
            .map_err(|silence| unasked("api graphql", &silence))?;
        let field = |key: &str| -> Result<String> {
            node.get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    unasked(
                        "api graphql",
                        &Silence::Refused(format!("the forge answered without {key}")),
                    )
                })
        };
        if headline {
            collected.subjects.push(Subject {
                kind: Subject::HEADLINE,
                value: field("viewerMergeHeadlineText")?,
                added: None,
            });
        }
        if body {
            collected.subjects.push(Subject {
                kind: "text",
                value: field("viewerMergeBodyText")?,
                added: None,
            });
        }
        eprintln!(
            "{name}: no {missing} was given, so the {} message the forge composes was read from \
             it and checked.",
            method.to_lowercase()
        );
        Ok(true)
    }
}

/// Parse the document and read a TOP-LEVEL key, rather than scan for a needle.
///
/// These two were `text.find("\"field\"")` and a walk forwards from there, which
/// answers with the first textual occurrence of the name anywhere in the
/// document -- inside a nested object, inside a string value, inside a
/// description that happens to quote the word. On the visibility question that
/// is a `public-target` decision made from somebody else's field, and the shim
/// stands in front of publication on the strength of it. Read by the JSON
/// parser and not the YAML one: a forge answers in JSON, and reading it through
/// YAML's superset admits spellings no forge sends and a YAML reader's own
/// resolution rules over the ones it does.
fn json_value(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(text).ok()
}

fn json_string_field(text: &str, field: &str) -> Option<String> {
    let parsed = json_value(text)?;
    let value = parsed.get(field)?;
    // A number or a bool spelled where a string was expected is still an answer
    // the caller can use; a nested object is not.
    match value {
        serde_json::Value::String(found) => Some(found.clone()),
        serde_json::Value::Number(found) => Some(found.to_string()),
        serde_json::Value::Bool(found) => Some(found.to_string()),
        _ => None,
    }
}

fn json_bool_field(text: &str, field: &str) -> bool {
    json_value(text)
        .as_ref()
        .and_then(|parsed| parsed.get(field))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// What a file IS, not where it sits: device and inode. `canonicalize` sees
/// through symlinks but a hard link canonicalizes to its own path, so a path
/// comparison would call a hard-linked shim "the real command". Metadata
/// follows symlinks, so both spellings of a link land on the same identity.
#[cfg(unix)]
fn file_identity(path: &Path) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<Identity> {
    path.canonicalize().ok()
}

#[cfg(unix)]
type Identity = (u64, u64);
#[cfg(not(unix))]
type Identity = PathBuf;

/// How this process was reached, which is the only thing that differs when
/// nothing here declares the command.
///
/// Both are the same seam and the same reading. One is a command being run --
/// through a link named for it, on a PATH that spans the whole machine -- and
/// the other is a question asked about this repository, typed with the answer
/// in mind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Invoked {
    /// Through a link named for the command: argv[0] decided.
    AsTheCommand,
    /// As `uphold shim <command>`, with the command named as an argument.
    ByName,
    /// As the command's own EDITOR, re-entered through the variable this shim
    /// put itself in. argv here is an editor's argv -- one file path -- and the
    /// text to check is what the editor leaves in that file.
    ///
    /// A word on the command line rather than a variable in the environment, and
    /// the difference is not cosmetic. An environment is inherited by every
    /// descendant, and the checkers this pass consults run `git` and `gh` --
    /// which, on a machine that installed the shim the way `README.md` describes,
    /// ARE this binary under a link. Each of those children read the marker,
    /// decided it was somebody's editor, opened the user's editor on whatever
    /// its last argument happened to be, consulted the same checkers, and ran
    /// `git` again: a fork bomb that reached this repository's own test suite and
    /// wedged it for sixty seconds, and that on a consumer's machine sits between
    /// `gh pr create` and every process on it. A process is re-entered as an
    /// editor because it was invoked as one, and only argv can say that.
    AsEditor,
}

/// The marker one uphold process sets on the `git`, `gh` and `glab` children it
/// spawns to answer its own questions.
///
/// The shim resolves the command it stands in front of through PATH, and PATH
/// is where the shim itself is installed -- so every probe this tool makes on
/// the way to a verdict is a command that resolves back to this binary. On
/// 2026-09-02 that closed: `visibility` ran `gh api repos/<owner>/<repo> --jq
/// .visibility` to answer a `public-target` scope, the tree's policy listed
/// `api:*` in the `gh` shim's match table, and the probe matched itself. Each
/// pass asked the question again, roughly two hundred and fifty processes a
/// second, and the run ended at a load average of three thousand under
/// `kill -9` on the process group.
///
/// The trigger of that particular round is gone -- a bodyless GET is exempt
/// from the api match now -- but nothing about the shape was fixed by that: any
/// match entry, any binary and policy that disagree about which entries exist,
/// reopens it. So the loop is closed at the seam rather than at one entry. A
/// child that carries this marker is uphold asking uphold a question, and the
/// entry point hands it straight to the real command instead of judging it.
///
/// It is NOT a bypass anyone should reach for: see the notice
/// `inner_passthrough` prints, and the reference documentation beside
/// `UPHOLD_ALLOW`.
pub(crate) const INNER: &str = "UPHOLD_SHIM_INNER";

/// How many probes deep this process already is, where it is inside one at all.
///
/// The value is a depth rather than a flag, so the second layer of the fix has
/// something to count. A value that is set but is not a number is read as depth
/// one: a person exporting `UPHOLD_SHIM_INNER=1` and a person exporting
/// `UPHOLD_SHIM_INNER=yes` mean the same thing and are told the same thing.
fn inner_depth() -> Option<u32> {
    let value = nonempty_env(INNER)?;
    Some(value.trim().parse().unwrap_or(1))
}

/// How deep a probe may go before the depth itself is the finding.
///
/// Two is one more than any legitimate chain needs. A shim probes, the probe
/// execs the real command, and the real command does not probe -- so depth one
/// is the whole of the ordinary case, and depth two is the margin for a hook
/// that re-enters this tool. Past that, something is calling itself.
const INNER_LIMIT: u32 = 2;

/// A `git`, `gh` or `glab` this process is about to run to answer its OWN
/// question, marked as such -- by name, or by the path a PATH walk resolved
/// the name to.
///
/// Every internal spawn of those three goes through here, because the marker
/// has to be on the child rather than in this process's environment: setting it
/// on ourselves would hand it to the real command at the exec too, and a `git
/// push` that runs a hook that runs this tool would arrive already excused.
pub(crate) fn inner_tool(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env(
        INNER,
        (inner_depth().unwrap_or(0).saturating_add(1)).to_string(),
    );
    command
}

/// The marker one shim sets on the exec of the real command, so that the exec
/// coming back to this binary is recognised as the same hand-off and not as a
/// new invocation.
///
/// `real_command` walks PATH past this binary's own file and past any link that
/// lands on another uphold, and a third kind of file is neither: a shim that
/// belongs to somebody else and resolves the command the same way, by walking
/// PATH. mise installs one named for every tool it has ever heard of, a link
/// to a binary called `mise`, and it walks PATH skipping only its own
/// directory. On 2026-09-20, with that directory ahead of the shim's, the walk
/// returned it as the real `gh` and exec'd it; it found the uphold link first
/// and exec'd that; and every arrival was a fresh invocation, because nothing
/// in the loop was an uphold probe and `INNER` was never set. Each round ran
/// the checks again, and the alias probe each round made spawned the same loop
/// under itself: about twenty-nine thousand `gh alias list` processes in one
/// process group when it was killed by hand.
///
/// The value is keyed on what the loop repeats and a genuine nested use cannot:
/// the process id. An exec keeps the pid, so the shim, the foreign shim and the
/// shim again are one process, while a hook that the real command runs, which
/// runs this command again, is a fork and arrives under a pid of its own. So a
/// marker that names this process's own pid, under this command's name, is the
/// hand-off having come back around -- and the identities it carries are the
/// files the walk already tried, to be stepped past on the next walk. The name
/// is part of the key because a wrapper exec'd as `gh` that turns around and
/// execs `git` keeps the pid too, and that `git` is a new command that has not
/// been checked.
///
/// Read only where the pid matches, so a value inherited by any descendant of
/// the real command is inert there. A pid that wraps around to the same number
/// inside one descendant's lifetime is the bound on that, and it is not a bound
/// this tool can tighten from the environment alone.
pub(crate) const HANDED: &str = "UPHOLD_SHIM_HANDED";

/// One hand-off as its marker records it.
#[derive(Debug, PartialEq, Eq)]
struct HandOff {
    pid: u32,
    name: String,
    tried: Vec<Identity>,
}

impl HandOff {
    /// The marker's text: the pid and the name on the first line, then one
    /// identity per line. Newlines, because a file identity is two numbers on
    /// Unix and a path everywhere else, and a path can carry any separator but
    /// this one.
    fn marker(&self) -> String {
        let mut text = format!("{} {}", self.pid, self.name);
        for identity in &self.tried {
            text.push('\n');
            text.push_str(&identity_token(identity));
        }
        text
    }

    fn parse(text: &str) -> Option<Self> {
        let (head, tried) = text.split_once('\n').unwrap_or((text, ""));
        let (pid, name) = head.split_once(' ')?;
        Some(Self {
            pid: pid.parse().ok()?,
            name: name.to_owned(),
            tried: tried.lines().filter_map(identity_of_token).collect(),
        })
    }

    /// Whether this is the hand-off THIS process made, for `name`.
    fn came_back_here(&self, name: &str) -> bool {
        self.pid == std::process::id() && self.name == name
    }
}

/// The files this process already handed `name` off to, where this invocation
/// IS that hand-off having come back.
///
/// `None` is the ordinary case: no marker, a marker some other process set, or
/// a marker this process set for a different command.
fn handed_back(name: &str) -> Option<Vec<Identity>> {
    let handed = HandOff::parse(&nonempty_env(HANDED)?)?;
    handed.came_back_here(name).then_some(handed.tried)
}

/// The real command, as the command about to be exec'd: built on the path the
/// walk found, and marked so that the file at that path is stepped past if it
/// hands the command back to this process.
fn handing_off(real: &Path, name: &str) -> Command {
    let mut tried = handed_back(name).unwrap_or_default();
    tried.extend(file_identity(real));
    let handed = HandOff {
        pid: std::process::id(),
        name: name.to_owned(),
        tried,
    };
    let mut command = Command::new(real);
    command.env(HANDED, handed.marker());
    command
}

#[cfg(unix)]
fn identity_token(identity: &Identity) -> String {
    format!("{}.{}", identity.0, identity.1)
}

#[cfg(unix)]
fn identity_of_token(token: &str) -> Option<Identity> {
    let (device, inode) = token.split_once('.')?;
    Some((device.parse().ok()?, inode.parse().ok()?))
}

#[cfg(not(unix))]
fn identity_token(identity: &Identity) -> String {
    identity.to_string_lossy().into_owned()
}

#[cfg(not(unix))]
fn identity_of_token(token: &str) -> Option<Identity> {
    Some(PathBuf::from(token))
}

/// The answer for an invocation that is uphold's own rather than a user's
/// command, where it is one: a probe this tool made, or the hand-off it already
/// made coming back to it.
///
/// `Ok(None)` means neither marker names this invocation and the ordinary path
/// applies.
///
/// The hand-off is asked first, because it is the more exact claim: this very
/// process checked the command, exec'd what PATH said was the real one, and is
/// here again. The checks are not run twice -- the editor variable this
/// process installed would now name itself, and the stdin it read is the file
/// it replayed -- and the walk that follows steps past the file that sent it
/// back.
///
/// The probe has two layers, and the second is only ever reached if the first
/// has been undone. The first is the passthrough: the command runs with
/// nothing standing in front of it, which is the whole point -- a probe that
/// is checked is a probe that probes. The second is the depth: if the marker
/// says this process is further inside itself than any real chain reaches, the
/// loop is named and nothing runs, because a probe that got that far is not
/// answering a question.
///
/// `unchecked` answers whether the shim is sure it would check nothing in
/// this invocation, and is asked only of a hand-off that came back. See below
/// for why.
pub(crate) fn inner_passthrough(
    name: &str,
    argv: &[OsString],
    unchecked: impl FnOnce() -> bool,
) -> Result<Option<Exit>> {
    // uphold's own probe, or its own hand-off coming back: not the operator's
    // invocation, so it writes no record of its own.
    //
    // A marker is believed only where the walk will step past a file it
    // lists. The pid is the whole key, and `$$` before an `exec` is that pid,
    // so a caller can write the marker; one that lists nothing the walk meets
    // first was not written by a hand-off, and is judged like any invocation.
    // A caller that lists that file's identity too is believed, and that is
    // the bound: where the invocation is one the shim checks, the step past
    // prints the file's path every time, so a run that publishes unchecked is
    // announced rather than silent, and a caller able to write all of this
    // could as well run the real binary by its absolute path.
    //
    // Where the shim would check nothing -- `gh pr list` -- this pass skips
    // nothing, and the line says nothing a reader needs. Printed on every such
    // call, it read as the error behind a run that printed nothing else, and
    // the run was fine. Anything short of sure is said: a reading that could
    // not find the subcommand, and a question that could not be answered.
    //
    // A pass that also carries `INNER` is always said, and asks nothing. It is
    // uphold's own probe coming back, and uphold reads a probe's stderr rather
    // than showing it, so the line costs nobody anything there. Asking would
    // cost: the answer expands aliases, which is a probe of its own, through
    // the same foreign shim. And the pair is what a caller writing both
    // variables by hand looks like, whose alias would read as nothing at all
    // if the expansion were skipped instead.
    if let Some(shim) = handed_back(name).and_then(|tried| steps_past(name, &tried)) {
        if inner_depth().is_some() || !unchecked() {
            eprintln!(
                "uphold shim: the PATH walk for {name} stepped past {}, a shim that handed \
                 {name} back to this one. This pass runs {name} without checking it again: the \
                 pass that handed it off is the one that checked it",
                shim.display()
            );
        }
        return exec_through(name, argv, &mut Record::unrequested()).map(Some);
    }
    let Some(depth) = inner_depth() else {
        return Ok(None);
    };
    if depth > INNER_LIMIT {
        return Err(Fatal::new(format!(
            "{name}: {INNER}={depth}, which is uphold standing in front of a command uphold \
             itself ran, {depth} levels down. A shim probes the forge through PATH and PATH is \
             where the shim lives, so a probe that reaches its own shim asks the same question \
             forever; past {INNER_LIMIT} that is what this is. Nothing was published"
        )));
    }
    eprintln!(
        "uphold shim: {name} ran unchecked, by {INNER}={depth}. Nothing here looked at what it \
         publishes. uphold sets this on the {name} it runs for its own probes; exported by hand \
         it is UPHOLD_ALLOW=all under another name."
    );
    exec_through(name, argv, &mut Record::unrequested()).map(Some)
}

/// The marker a shim sets when it hands a command to the uphold the repository
/// pins, so the binary that receives it never hands it on again.
///
/// The receiver is asked its version before the exec and runs only when it is
/// the pinned one, so it has no reason to hand off. This is for the receiver
/// that answers one version and is another: without the marker two such
/// binaries would pass a command between them, and with it the second runs the
/// command as itself.
pub(crate) const PINNED: &str = "UPHOLD_SHIM_PINNED";

/// Whether the policy file declares a shim for `name`, read as TOML and not
/// through the loader.
///
/// The loader of this binary cannot read a policy written for a newer one,
/// which is one of the two cases the hand-off exists for. The by-name entry
/// the hand-off uses refuses a command no shim declares, where a link lets it
/// run, so the hand-off is made only where this answers yes.
fn declares_shim(policy_path: &Path, name: &str) -> bool {
    std::fs::read_to_string(policy_path)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
        .and_then(|table| table.get("shim").and_then(toml::Value::as_array).cloned())
        .is_some_and(|shims| {
            shims
                .iter()
                .any(|shim| shim.get("command").and_then(toml::Value::as_str) == Some(name))
        })
}

/// The first `uphold` on PATH that is not this file.
fn other_uphold(path: &OsStr, own: Option<&Path>) -> Option<PathBuf> {
    let ourselves = own.and_then(file_identity);
    let file = format!("uphold{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(path)
        .map(|directory| directory.join(&file))
        .find(|candidate| {
            crate::probe::executable_file(candidate)
                && (ourselves.is_none() || file_identity(candidate) != ourselves)
        })
}

/// The version `candidate --version` prints, where it prints one.
fn version_printed_by(candidate: &Path) -> Option<String> {
    let output = Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().strip_prefix("uphold ").map(str::to_owned)
}

/// The uphold this repository pins, where this binary is another version and
/// the pinned one is on PATH.
///
/// A link named for a command is one file for the whole machine, and each
/// repository pins its own uphold. A shim older than the pin cannot load a
/// policy that names a newer built-in; one newer than the pin carries another
/// catalog than the one the repository's citations are checked against. So
/// where the two differ and PATH's `uphold` is the pinned version -- a
/// per-directory resolver such as mise puts it there -- the command is handed
/// to that one.
///
/// `None` is every case with nothing to hand to, and the shim then runs as the
/// binary it is, as it did before this existed: no single pinned version, the
/// pinned version is this one, no shim declared for the command, no other
/// `uphold` on PATH, or one that is not the pinned version.
pub(crate) fn pinned_elsewhere(root: &Path, policy_path: &Path, name: &str) -> Option<PathBuf> {
    if nonempty_env(PINNED).is_some() {
        return None;
    }
    let pinned = crate::pins::own_pinned_version(root)?;
    if pinned == crate::pins::OWN_VERSION || !declares_shim(policy_path, name) {
        return None;
    }
    let own = std::env::current_exe().ok();
    let candidate = other_uphold(&std::env::var_os("PATH")?, own.as_deref())?;
    (version_printed_by(&candidate)? == pinned).then_some(candidate)
}

/// Hand the command to the pinned uphold: `uphold shim <name> <argv>`.
///
/// By name and not under the command's name, because the file PATH holds may
/// be a resolver's own shim, which chooses what to run by the name it is
/// called under. Nothing was read from stdin and nothing is replayed.
pub(crate) fn exec_pinned(
    pinned: &Path,
    name: &str,
    argv: &[OsString],
    record: &mut Record,
) -> Result<Exit> {
    record.write(false)?;
    let mut command = Command::new(pinned);
    command.arg("shim").arg(name).args(argv).env(PINNED, "1");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        Err(Fatal::new(format!("{name}: {}: {error}", pinned.display())))
    }
    #[cfg(not(unix))]
    {
        let status = command
            .status()
            .map_err(|error| Fatal::new(format!("{name}: {}: {error}", pinned.display())))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Run the command with nothing standing in front of it.
///
/// The transparent path, for the two answers that are not "check this": no
/// policy where the command was typed, and a policy that declares no shim for
/// it. Both are readings rather than failures to read, and a shim installed for
/// the whole machine meets them constantly -- every directory outside a
/// participating repository is one of them.
///
/// No stdin is replayed because none was collected: reading it belongs to the
/// checking path, and a command whose text nothing here reads must be handed
/// the descriptor it was given rather than a copy of what this process drained
/// out of it.
///
/// `record` is written before the hand-off, since nothing runs after it: a
/// run that judged nothing writes a suite of no rules, which says it ran.
pub(crate) fn exec_through(name: &str, argv: &[OsString], record: &mut Record) -> Result<Exit> {
    let own = std::env::current_exe().ok();
    let Some(real) = real_command(name, own.as_deref()) else {
        return Err(Fatal::new(format!(
            "nothing here stands in front of {name}, and there is no {name} on PATH to run"
        )));
    };
    let mut command = handing_off(&real, name);
    command.args(argv);
    hand_off(&mut command, name, None, record)
}

/// What the policy built for a command typed where none is in reach is called
/// in every refusal it gives. Not a path: nothing reads it back.
const UNPOLICED: &str = "<no policy in reach: judged by destination>";

/// The policy a command is read under where no policy is in reach, or `None`
/// where nothing is read at all.
///
/// `gh` alone, because it is the one command whose destination this binary can
/// name off argv -- `--repo`, or the `repos/<owner>/<repo>` path of `gh api` --
/// and ask a forge about. Its table is the one `uphold init` writes, so which
/// verbs publish is not a second list here. One rule stands behind it: the
/// set's `no-private-repo-names`, against the user-level owner list a
/// participating repository's `private-names` set reads by default. The other
/// published-text rules are not here, because each needs a fact only a policy
/// states -- an owner, a literal list, a guard to consult.
///
/// Two answers differ from that table. A destination that could not be
/// resolved runs, said out loud: refusing it is refusing `gh` wherever the
/// forge is unreachable from a directory that never opted into anything. And
/// an owner list that cannot be read is refused rather than reported, because
/// here the list IS the policy -- with no file in reach to say the absence is
/// expected, a public destination with nothing to check against publishes
/// nothing.
pub(crate) fn without_policy(root: &Path, name: &str) -> Result<Option<Policy>> {
    if name != "gh" {
        return Ok(None);
    }
    let text = format!(
        "private_owners_file = \"xdg:principles/private-owners\"\n\n\
         {}\n\
         [rule.no-published-private-repo-names]\n\
         builtin = \"no-private-repo-names\"\n\
         visibility = \"public\"\n\
         command.before = [\"gh\"]\n\n\
         [rule.no-published-host-identity]\n\
         builtin = \"text-literals\"\n\
         command.before = [\"gh\"]\n",
        crate::init::GH_SHIM
    );
    let mut policy = crate::config::load_text(root, Path::new(UNPOLICED), &text)?;
    for shim in &mut policy.shims {
        shim.unresolved = Unresolved::Run;
    }
    policy.owners_unreadable = Some(format!(
        "No policy is in reach of {}, so this invocation was judged by its destination, \
         which is public, against the user-level owner list -- and that list is the only \
         policy there is here. Nothing was published. Write the private owners there, one \
         per line, or run this from a repository whose policy declares its own checks",
        root.display()
    ));
    Ok(Some(policy))
}

/// Run a command typed where no policy is in reach.
///
/// An invocation the no-policy table does not name as publishing text runs
/// exactly as [`exec_through`] runs it: no process spent, nothing printed. That
/// includes an alias for a publishing verb -- expanding one is a process per
/// `gh` call on the whole machine, and a lookup that failed would refuse a
/// command in a directory that declared nothing, which is what the pass-through
/// exists to avoid. What the table names goes through [`run`], scope and all, so a
/// private destination stands down there exactly as it does in a repository
/// that declared the same table.
pub(crate) fn run_without_policy(
    root: &Path,
    name: &str,
    argv: &[OsString],
    record: &mut Record,
) -> Result<Exit> {
    let Some(policy) = without_policy(root, name)? else {
        return exec_through(name, argv, record);
    };
    if checks(root, &policy, name, argv, Aliases::Unread)? != Checks::Checked {
        return exec_through(name, argv, record);
    }
    run(root, &policy, name, argv, Invoked::AsTheCommand, record)
}

/// Whether [`checks`] reads the aliases the command expands.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Aliases {
    /// Expanded, as [`run`] expands them: a process where no table entry
    /// names the verb.
    Expanded,
    /// Left as typed, as [`run_without_policy`] leaves them.
    Unread,
}

/// What [`checks`] found the shim would make of one invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Checks {
    /// A table entry names the verb and finds a body in it: the rules read it.
    Checked,
    /// The subcommand could not be located, so nothing ran and nothing can
    /// say no check was due. [`run`] says so out loud and runs it.
    Unclear,
    /// Nothing here reads it: no table, a verb no entry names, or one that
    /// carries no body.
    Unchecked,
}

/// Whether `policy` checks this invocation of `name` at all: a `[[shim]]`
/// for the command whose table names the verb and finds a body in it. The
/// question [`run`] asks before it collects anything, and the only door to the
/// checks it runs, so `Unchecked` is a run that judges nothing.
pub(crate) fn checks(
    root: &Path,
    policy: &Policy,
    name: &str,
    argv: &[OsString],
    aliases: Aliases,
) -> Result<Checks> {
    // The last, as `run` keys its table: a later `[[shim]]` for one command
    // replaces an earlier one there.
    let Some(shim) = policy.shims.iter().rfind(|shim| shim.command == name) else {
        return Ok(Checks::Unchecked);
    };
    let words: Vec<String> = argv
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let words = shim.canonical(&words);
    let words = match aliases {
        Aliases::Expanded => shim.expand_aliases(root, words)?,
        Aliases::Unread => words,
    };
    Ok(match shim.reading(&words) {
        Reading::Named if shim.carries_a_body(&words) => Checks::Checked,
        Reading::Unclear(_) => Checks::Unclear,
        Reading::Named | Reading::Absent => Checks::Unchecked,
    })
}

/// The real command, found by walking PATH past ourselves.
///
/// "Past ourselves" is a question about the FILE, not about the directory. A
/// shim is installed as a link, and a link resolves to the binary while living
/// somewhere else entirely -- so a directory comparison skips nothing, finds
/// the link, and execs it, which is this program again. The result is not a
/// wrong answer; it is a fork bomb that ends in EAGAIN.
///
/// Past ourselves, past any other uphold, and past whatever this process
/// already handed the command to: a file that took the hand-off and exec'd its
/// way back here is a shim of somebody else's, and the walk that returned it
/// once does not return it again. See `HANDED`.
fn real_command(name: &str, own: Option<&Path>) -> Option<PathBuf> {
    real_command_in(&std::env::var_os("PATH")?, name, own)
}

/// `real_command` over a given PATH. A file that cannot run is passed over, as
/// `execvp` and a shell pass it over: taking it would exec nothing and fail
/// with "Permission denied" where the command a later directory holds works.
///
/// A shim stepped past is said on stderr only where the walk then finds
/// nothing, because that is the run the line explains. Where it goes on to
/// find the command, the step is the hand-off working as designed, and a line
/// printed on every `gh` call read as the error behind whatever the call did
/// not print. The pass that skips the checks says so itself, where it skips
/// one that matters: see `inner_passthrough`.
fn real_command_in(path: &OsStr, name: &str, own: Option<&Path>) -> Option<PathBuf> {
    let ourselves = own.and_then(file_identity);
    let tried = handed_back(name).unwrap_or_default();
    let mut stepped_past: Vec<PathBuf> = Vec::new();
    for directory in std::env::split_paths(path) {
        let candidate = directory.join(name);
        if !crate::probe::executable_file(&candidate) {
            continue;
        }
        let identity = file_identity(&candidate);
        // Same identity means this is us, however the name is spelt --
        // symlink, hard link, or the binary under its own name.
        if ourselves.is_some() && identity == ourselves {
            continue;
        }
        if lands_on_uphold(&candidate) {
            continue;
        }
        if identity.is_some_and(|identity| tried.contains(&identity)) {
            stepped_past.push(candidate);
            continue;
        }
        return Some(candidate);
    }
    for candidate in stepped_past {
        eprintln!(
            "uphold shim: the PATH walk for {name} stepped past {}, a shim that handed {name} \
             back to this one",
            candidate.display()
        );
    }
    None
}

/// The file in `tried` the PATH walk for `name` meets before any other
/// candidate, if it meets one first: what a hand-off that really came back
/// looks like, since the file it was handed to is what handed it back.
fn steps_past(name: &str, tried: &[Identity]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let ourselves = std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(file_identity);
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if !crate::probe::executable_file(&candidate) {
            continue;
        }
        let identity = file_identity(&candidate);
        if (ourselves.is_some() && identity == ourselves) || lands_on_uphold(&candidate) {
            continue;
        }
        return identity
            .is_some_and(|identity| tried.contains(&identity))
            .then_some(candidate);
    }
    None
}

/// A link named for the command that lands on ANOTHER copy of this binary.
///
/// Identity answers for one installation and cannot answer for two. A second
/// copy -- a `cargo install` beside a packaged one, a release binary beside a
/// `target/debug` build under test, a link left by an older version -- is a
/// different file, so the identity check above passes it through as "the real
/// git". That copy then walks the same PATH, finds the first link, sees a file
/// that is not ITSELF either, and execs back. Two shims each holding the door
/// for the other is not a wrong answer that gets reported: it is an exec loop,
/// and every guard that shells out to `git` on the way round leaves a process
/// behind it. Measured, on a machine with exactly this pair installed: the run
/// stopped when the kernel ran out of process ids.
///
/// Judged by where the link LANDS, which is the shape the install documents: a
/// link named for the command, pointing at a binary named `uphold`. A copy
/// renamed to something else is not caught here and cannot be -- the honest
/// bound on this check, and the reason a shim is installed as a link rather than
/// as a copy.
///
/// `install` asks the same question of a name it is about to write, so a link
/// this tool declines to touch is a link the shim declines to exec: one answer
/// to "is that file one of ours", rather than two that agree until they do not.
///
/// A link whose target is GONE is still ours, and it has to be: `canonicalize`
/// alone answered "no" the moment the binary moved -- a `cargo install` over an
/// older path, a `target/debug` build that was cleaned -- and the whole of what
/// this tool would then say about a directory of its own dead links is that it
/// did not put them there. `--install` would refuse to repair them and
/// `--uninstall` would refuse to remove them, while every shimmed command fell
/// through to whatever PATH resolved next with nothing reporting it. So the
/// unresolved target is read when the resolved one cannot be. Nothing in the
/// exec path changes: `real_command` requires an executable file before it asks, and a
/// dangling link is not a file.
pub(crate) fn lands_on_uphold(candidate: &Path) -> bool {
    std::fs::canonicalize(candidate)
        .or_else(|_| std::fs::read_link(candidate))
        .is_ok_and(|target| {
            target
                .file_stem()
                .is_some_and(|stem| stem.eq_ignore_ascii_case("uphold"))
        })
}

/// The command this process was re-entered for, when it was re-entered as that
/// command's editor.
///
/// A flag and not a variable: see `Invoked::AsEditor` for what an inherited one
/// did to every `git` this pass runs.
pub(crate) const EDITOR_FLAG: &str = "--as-editor";
/// The editor the user actually has, remembered while this shim stands in the
/// variable that used to name it.
const EDITOR_REAL: &str = "UPHOLD_SHIM_EDITOR_REAL";
/// The command line the editor was opened for, so the checkers consulted on the
/// way back are the ones that stand in front of THAT command line.
const EDITOR_ARGV: &str = "UPHOLD_SHIM_EDITOR_ARGV";

/// An environment variable that is set to something, which is not the same as
/// set. `EDITOR=` is how a person turns one off.
fn nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// The command line an editor was opened for, as the words `install_editor`
/// packed.
///
/// The inverse of the `shell_words::join` there, and refused rather than
/// guessed at when it is not one: these words are collected again, a target
/// flag among them picks the repository the forge is asked about, and a split
/// that disagrees with the packing is a destination nobody gave. An empty list
/// is no better a guess -- it is the checkers of no command line at all. An
/// absent variable is a different case and keeps the reading it always had:
/// nothing was packed, so there is nothing a split could have misread.
fn unpacked_argv(name: &str, packed: Option<&str>) -> Result<Vec<String>> {
    let Some(packed) = packed else {
        return Ok(Vec::new());
    };
    shell_words::split(packed).map_err(|_| {
        Fatal::new(format!(
            "{name}: the command line this editor was opened for ({packed:?}, in \
             {EDITOR_ARGV}) could not be split back into its words, so which checkers stand \
             in front of it and where the body is going could not be established. Nothing was \
             published"
        ))
    })
}

/// The stdin this shim consumed, in something the real command can inherit.
///
/// A pipe cannot carry it. The bytes have to be written by somebody, and after
/// `exec` there is no somebody -- this process IS the command by then, and a
/// thread left behind to feed it does not survive the call. A file holds them
/// already, seeks back to the start, and needs nobody alive. It is unlinked the
/// moment it is open, so what the child inherits is the descriptor and the disk
/// keeps nothing, however the process ends.
///
/// Between the open and the unlink the file has a name, and anyone on the
/// machine can open a name in a shared temporary directory. On unix it is
/// created readable by its owner alone, so that window hands the body to
/// nobody else; elsewhere the platform's default applies.
fn replayed(bytes: &[u8]) -> Result<std::fs::File> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let path =
        std::env::temp_dir().join(format!("uphold-shim-stdin-{}-{stamp}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    // Never adopt a file somebody else left on this path: a shared temporary
    // directory is writable by everyone on the machine, and a file planted
    // here first -- or a link pointing somewhere else -- would be where the
    // body of a publishing command was written.
    options.create_new(true).read(true).write(true);
    // And never create one somebody else can read. The default is 0666 less
    // the umask, which on most machines is world-readable, and the open above
    // leaves a window before the unlink in which the name can be opened.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&path)
        .map_err(|error| Fatal::at(&path, error))?;
    drop(std::fs::remove_file(&path));
    file.write_all(bytes)
        .map_err(|error| Fatal::at(&path, error))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|error| Fatal::at(&path, error))?;
    Ok(file)
}

/// Become the command's editor, so the body typed into it is read after all.
///
/// This is the one case a flag table cannot see: no body in argv, no `--web`,
/// and a command about to open an editor, which is how most bodies are actually
/// written. Warning about it -- all this did before -- leaves the text
/// unchecked and tells somebody who did nothing wrong to do it differently.
/// cmd-shims installed itself in the command's own editor variable, ran the
/// user's real editor, then read the file back and consulted the same checkers;
/// that is the checkpoint `commit-msg` is for a commit, and none of it survived
/// the port. It does now.
fn install_editor(
    command: &mut Command,
    name: &str,
    variable: &str,
    own: Option<&Path>,
    argv: &[String],
    path: EditorPath,
) -> Result<()> {
    let Some(exe) = own else {
        // Refused, not warned. This printed the sentence below and then returned,
        // and the caller went on to exec the command -- so the one path the
        // editor re-entry exists to close stayed open, and the run that could
        // not check the text still published it. The warning even said "This is
        // not a pass" while exiting 0, which is the shape `explicit-unknown`
        // names. There is no safe way to continue: the body does not exist yet,
        // so it cannot be checked now, and after the hand-off there is no
        // process left here to check it later.
        return Err(Fatal::new(format!(
            "{name}: the body will be composed in an editor, and this shim could not find its \
             own path to stand in front of that editor. Nothing was published, because \
             nothing could be checked."
        )));
    };
    let editor = nonempty_env(variable)
        .or_else(|| nonempty_env("GIT_EDITOR"))
        .or_else(|| nonempty_env("VISUAL"))
        .or_else(|| nonempty_env("EDITOR"))
        .unwrap_or_else(|| String::from("vi"));
    command.env(EDITOR_REAL, editor);
    // The command line the editor is being opened for, quoted so that it comes
    // back as the words it went in as. The editor pass does more with them than
    // pick checkers: it collects them again, and a target flag among them
    // decides which repository the forge is asked about. Joined with bare
    // spaces, a title of `ok -R acme/private` came back as four words naming a
    // target the real command never had, the forge answered for that one, and
    // a body bound somewhere public stood every `public-target` rule down. The
    // words are never executed; the quoting is there so `unpacked_argv` is the
    // exact inverse of this.
    command.env(EDITOR_ARGV, shell_words::join(argv));
    // These two are data the editor pass reads, and neither one routes anything:
    // a `git` that inherits them is a `git` that does nothing with them. What
    // says "you are the editor" is the flag below, which only the process the
    // command actually launches as its editor is given. See `Invoked::AsEditor`.
    // The editor variable holds a command LINE rather than a path -- `code
    // --wait` and `emacsclient -nw` are ordinary values -- so the command runs
    // it through a shell, and this binary's own path would otherwise arrive as
    // two words the first time somebody installs it under a directory with a
    // space in it. `shell_words::quote` is the quoting `EDITOR_ARGV` uses too.
    command.env(
        variable,
        format!(
            "{} shim {EDITOR_FLAG} {}",
            shell_words::quote(&exe.to_string_lossy()),
            shell_words::quote(name)
        ),
    );
    // Said only where it is true. An offered editor opens if the person picks
    // it at the prompt and not otherwise, so the sentence says which.
    if path == EditorPath::Offered {
        eprintln!(
            "{name}: if the prompt opens an editor, the editor is the checkpoint: what it leaves \
             in the file is checked when it closes."
        );
    } else {
        eprintln!(
            "{name}: the body will be composed in an editor, so the editor is the checkpoint: \
             what it leaves in the file is checked when it closes."
        );
    }
    Ok(())
}

/// Run the user's editor, then judge what it produced.
///
/// Refusing here is what makes it a checkpoint rather than a report: `gh` and
/// `glab` abandon what they were doing when their editor exits non-zero,
/// exactly as git abandons a commit when `commit-msg` does.
fn edit_and_check(
    root: &Path,
    policy: &Policy,
    name: &str,
    argv: &[String],
    record: &mut Record,
) -> Result<Exit> {
    // The command appends the file it wants written to the editor command line,
    // so the last word is that path however this process was routed back here.
    let Some(file) = argv.last() else {
        return Err(Fatal::new(format!(
            "{name}: re-entered as an editor with no file to edit"
        )));
    };
    // Read before the editor opens rather than after it closes: a command line
    // that cannot be read back is a checkpoint that already knows it cannot
    // judge what is about to be typed into it.
    let opened_for = unpacked_argv(name, nonempty_env(EDITOR_ARGV).as_deref())?;
    let editor = nonempty_env(EDITOR_REAL).unwrap_or_else(|| String::from("vi"));
    // Through a shell, exactly the way the command would have run it, and with
    // the marker removed: the child here is the user's own editor, and a second
    // pass through this function is not what it is being asked for.
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("{editor} \"$1\""))
        .arg("sh")
        .arg(file)
        .current_dir(root)
        .env_remove(EDITOR_REAL)
        .env_remove(EDITOR_ARGV)
        .status()
        .map_err(|error| Fatal::new(format!("{name}: editor: {error}")))?;
    if !status.success() {
        // The editor is how the text was going to be written, so an editor that
        // failed is neither a clean pass nor a violation: nothing was looked at,
        // and the command aborts on any non-zero anyway.
        eprintln!("{name}: the editor exited without success, so nothing was checked.");
        return Ok(Exit::Broken);
    }
    let path = Path::new(file);
    if !path.is_file() {
        // No file means nothing was written, which is nothing to publish.
        return Ok(Exit::Clean);
    }
    let text = std::fs::read_to_string(path).map_err(|error| Fatal::at(path, error))?;
    if text.trim().is_empty() {
        return Ok(Exit::Clean);
    }

    let subject = Subject {
        kind: "text",
        value: text,
        added: None,
    };
    // The same kinds `run` consults, and for the reason the dispatch there
    // gives: a guard cannot judge a body typed into an editor one way and the
    // same body given with `--body` another under one id. Reading only `exec`
    // here meant a policy whose checker for this command is a BUILT-IN had a
    // checkpoint that opened an editor, read the file back, consulted nobody and
    // exited 0.
    //
    // Asked of `consulted_by_a_shim` rather than spelled out, which is
    // the fourth reader of that question and the reason it is one function: this
    // list and the one in `run` were the same four arms written twice, and a
    // kind added to one of them is a checker the editor checkpoint does not
    // consult -- the editor pass then reads the body back and finds nobody
    // standing at it.
    let named: Vec<&Rule> = policy
        .before_command(name, &opened_for)
        .filter(|rule| rule.consulted_by_a_shim())
        .collect();
    if named.is_empty() {
        // Nothing to consult, and the text exists now: this is a checkpoint
        // with nobody standing at it. Exit 2 rather than 0, because the command
        // abandons what it was doing on any non-zero -- and a body that reached
        // an editor installed by this shim and was then read by nothing must not
        // leave here looking like a body that passed.
        return Err(Fatal::new(format!(
            "{name}: the editor closed on a body to publish, and no rule stands in front of \
             `{}` -- no `command.before` names it. Nothing was published, because nothing \
             would have been checked",
            opened_for.join(" ")
        )));
    }
    // The same per-rule scopes the argv pass judges under. The editor was
    // installed because SOME rule's scope held; which ones consult the text is
    // answered here again, so a rule whose scope is the table's `public-target`
    // is not asked about a body bound for a private repository just because a
    // wider rule kept the checkpoint open.
    // Kept past the filter below, because the consultations ask it too: a
    // `text-guards` rule whose own scope held runs other rules, and each of
    // those is judged under its own scope off this same memo.
    let mut scoping = match policy.shims.iter().find(|shim| shim.command == name) {
        Some(shim) => {
            let collected = shim.collect(root, &opened_for)?;
            Some((
                shim,
                CommandContext::new(shim, root, &collected, &opened_for),
            ))
        }
        None => None,
    };
    let checkers: Vec<&Rule> = match &mut scoping {
        Some((shim, scopes)) => {
            let shim = *shim;
            let mut kept: Vec<&Rule> = Vec::new();
            for rule in &named {
                let holds = crate::text::asked(
                    &mut record.ledger,
                    rule,
                    Some(subject.kind),
                    scopes.holds(effective_scope(rule, shim), policy),
                )?;
                if holds {
                    kept.push(*rule);
                } else {
                    record
                        .ledger
                        .push(Judgment::of(rule, Some(subject.kind), Answer::OutOfScope));
                }
            }
            if kept.is_empty() {
                // The policy answered: none of these checks applies to this
                // destination. That is a decision, not a gap.
                return Ok(Exit::Clean);
            }
            kept
        }
        // Cloned rather than moved: `named` is read again below, to tell a
        // rule this command names from one a consultation merely reaches.
        None => named.clone(),
    };
    // Where the body is going, read the way `run` reads it. No `[[shim]]` for
    // this command means no destination either, and the text guards judge
    // against `origin` as every seam without one does.
    let destination = match &scoping {
        Some((_, context)) => context.destination()?.target.clone(),
        None => None,
    };
    let invocation = Invocation::command(name, std::slice::from_ref(&subject));
    let mut refusals: Vec<String> = Vec::new();
    for rule in checkers {
        if let Some(allowed) = crate::guard::allowed(&rule.id) {
            record.ledger.push(Judgment::of(
                rule,
                Some(subject.kind),
                Answer::Bypass(allowed),
            ));
            continue;
        }
        if !rule.selects_subject(subject.kind) {
            continue;
        }
        // The same dispatch the argv pass runs, off the same table. It was two
        // hand-written chains, and they had already drifted: this one tested
        // `regexp` and `require_regexp` and left a `prose_regexp` rule to fall
        // through to the `exec` consultation, which refused it as a dispatch
        // hole -- a body that reached an editor and was then read by nobody.
        let Some(kind) = crate::text::Judged::of(rule) else {
            continue;
        };
        if !rule.judged_at(invocation.seam) {
            continue;
        }
        let start = record.ledger.len();
        match kind {
            crate::text::Judged::Prose | crate::text::Judged::Patterns => {
                answered(
                    &mut record.ledger,
                    rule,
                    subject.kind,
                    pattern_refusal(rule, &subject),
                )?;
            }
            crate::text::Judged::Guards => {
                // As in `run`: a rule this consultation reaches keeps its own
                // effective scope, answered off the memo the filter above
                // already used.
                let mut in_scope = |inner: &Rule| match &mut scoping {
                    // As in `run`: only a rule this command names carries a
                    // scope written about it here.
                    _ if !named.iter().any(|stands| stands.id == inner.id) => Ok(true),
                    Some((shim, scopes)) => scopes.holds(effective_scope(inner, shim), policy),
                    // No `[[shim]]` table names this command, so there is no
                    // scope to judge under and nothing to stand down for.
                    None => Ok(true),
                };
                crate::guard::text_refusal(
                    root,
                    policy,
                    rule,
                    destination.as_deref(),
                    &subject.published(),
                    &mut in_scope,
                    &mut record.ledger,
                )?;
            }
            crate::text::Judged::Consultation => {
                answered(
                    &mut record.ledger,
                    rule,
                    subject.kind,
                    consult(root, rule, &subject)
                        .map(|found| found.map(|refusal| format!("{refusal}\n{}", rule.message()))),
                )?;
            }
            // Not consulted here, and skipped above: a policy reaches the
            // literal rules from this seam through the `text-literals`
            // built-in, which arrives as `Guards`.
            crate::text::Judged::Literals => {}
        }
        if let Some(refusal) =
            crate::guard::told(policy, rule, record.ledger.get(start..).unwrap_or_default())
        {
            refusals.push(refusal.report);
        }
    }
    if crate::text::refusals(&record.ledger) == 0 {
        return Ok(Exit::Clean);
    }
    for refusal in &refusals {
        eprintln!("{name}: {refusal}");
    }
    eprintln!(
        "Nothing was published, and what you wrote is still in {file}. Fix it there, or \
         override once with UPHOLD_ALLOW."
    );
    Ok(Exit::Violations)
}

/// One rule's answer about one subject, put in the list: a pass, or a
/// refusal carrying the report the shim prints for it. The kinds the shim
/// renders itself -- a pattern, a program it consults -- arrive here already
/// worded; a guard's answer goes in through `guard::text_refusal`.
fn answered(
    ledger: &mut Vec<Judgment>,
    rule: &Rule,
    subject: &str,
    found: Result<Option<String>>,
) -> Result<()> {
    let found = crate::text::asked(ledger, rule, Some(subject), found)?;
    ledger.push(Judgment::of(
        rule,
        Some(subject),
        found.map_or(Answer::Pass, |report| {
            Answer::Refused(Verdict::Guard(crate::guard::Refusal {
                id: rule.id.clone(),
                report,
            }))
        }),
    ));
    Ok(())
}

/// Hand the process over to the real command.
///
/// A real `exec`, not a spawn and a wait. The shim is not a supervisor: exec
/// keeps the pid, the process group, terminal control and every signal
/// disposition the command was started with, and the status the caller reads is
/// the command's own. Waiting on a child and calling
/// `exit(status.code().unwrap_or(1))` loses all of it -- `code()` is `None` for
/// every death by a signal, so a command killed by SIGINT reported a plain exit
/// 1, which in this tool's own vocabulary is a policy violation.
///
/// The record is written first, because after `exec` there is no process left
/// to write it.
#[cfg(unix)]
fn hand_off(
    command: &mut Command,
    name: &str,
    stdin: Option<&[u8]>,
    record: &mut Record,
) -> Result<Exit> {
    use std::os::unix::process::CommandExt;
    record.write(false)?;
    // A file rather than a pipe, and only here. After `exec` there is no process
    // left to feed a pipe, so the bytes have to be somewhere the kernel can hand
    // over on its own -- and the file is unlinked while still open, which leaves
    // the contents reachable through the descriptor and through no name at all.
    if let Some(bytes) = stdin {
        command.stdin(Stdio::from(replayed(bytes)?));
    }
    // `arg0` so the command sees the name it was invoked under rather than the
    // path this shim found it at.
    let error = command.arg0(name).exec();
    Err(Fatal::new(format!("{name}: {error}")))
}

#[cfg(not(unix))]
fn hand_off(
    command: &mut Command,
    name: &str,
    stdin: Option<&[u8]>,
    record: &mut Record,
) -> Result<Exit> {
    // Before the spawn, for the reason the Unix branch writes before `exec`:
    // this branch leaves by `process::exit`, and nothing after it runs.
    record.write(false)?;
    // A pipe rather than a file, and for a reason that is not symmetry: this
    // branch does not exec, it spawns and waits, so there IS a process left to
    // write the bytes -- and unlink-on-open is a Unix property. Windows refuses
    // to remove a file while a handle is open, so the temp file the Unix branch
    // relies on would survive the run holding the exact body the command
    // published, in a directory every account on the machine can read.
    let fed = stdin.is_some();
    if fed {
        command.stdin(Stdio::piped());
    }
    let mut child = command
        .spawn()
        .map_err(|error| Fatal::new(format!("{name}: {error}")))?;
    if let (true, Some(bytes)) = (fed, stdin) {
        let mut sink = child
            .stdin
            .take()
            .ok_or_else(|| Fatal::new(format!("{name}: no stdin to replay the body into")))?;
        let owned = bytes.to_vec();
        std::thread::spawn(move || {
            sink.write_all(&owned).ok();
        });
    }
    // No exec to hand off to, so the closest thing: run it and carry its code
    // out. What this platform cannot preserve, it cannot preserve.
    let status = child
        .wait()
        .map_err(|error| Fatal::new(format!("{name}: {error}")))?;
    std::process::exit(status.code().unwrap_or(1));
}

/// What a refused run's closing line tells the reader to fix.
///
/// Told apart because a reader sent to reread a body that is fine leaves the
/// real cause as it was.
#[derive(Clone, Copy)]
enum Fix {
    /// The credential: an invocation guard refused the account it runs as,
    /// and nothing else was asked.
    Credential,
    /// The text, the destination, the head commit's status, or several, by
    /// how many of the refusals were about the destination and how many about
    /// a status: a gate that did not pass is not fixed by rewording the body.
    Counted { destination: usize, status: usize },
}

/// Report every refusal one run collected, and the line that says what to fix.
fn refused(name: &str, refusals: &[String], fix: Fix) -> Exit {
    for refusal in refusals {
        eprintln!("{name}: {refusal}");
    }
    let what = match fix {
        Fix::Credential => String::from("the credential"),
        Fix::Counted {
            destination,
            status,
        } => {
            let text = refusals.len().saturating_sub(destination + status);
            let parts: Vec<&str> = [
                (text, "the text"),
                (status, "the head commit's status"),
                (destination, "the destination"),
            ]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(_, part)| part)
            .collect();
            match parts.as_slice() {
                [] => String::from("the text"),
                [only] => (*only).to_owned(),
                [first @ .., last] => format!("{} and {last}", first.join(", ")),
            }
        }
    };
    eprintln!("Nothing was published. Fix {what}, or override once with UPHOLD_ALLOW.");
    Exit::Violations
}

/// Ask every invocation guard this invocation names about it, and answer with
/// the refusals each gave, named the way a hook names one.
///
/// Once per run and outside the subject loop, as the destination is: `gh pr
/// merge --squash` may carry no subject and is a write. Which verbs are writes
/// is the `match` list the caller already read -- the table is the one
/// statement of it, and `carries_a_body` reads a `gh api` call with a field or
/// a method other than GET as one.
fn invocation_judged(
    shim: &Shim,
    policy: &Policy,
    words: &[String],
    checkers: &[&Rule],
    scopes: &mut CommandContext<'_>,
    record: &mut Record,
) -> Result<Vec<String>> {
    let guards: Vec<&Rule> = checkers
        .iter()
        .filter(|rule| {
            rule.builtin()
                .is_some_and(|builtin| crate::guard::INVOCATION_GUARDS.contains(&builtin))
        })
        .copied()
        .collect();
    if guards.is_empty() {
        return Ok(Vec::new());
    }
    // The host `gh` will reach, in the order `gh` resolves it. `gh api` never
    // infers one from the checkout: `--hostname`, then `GH_HOST`, then
    // github.com. Every other verb reads the repository's host first -- the
    // destination resolver every other guard here reads, so this cannot
    // disagree with them about which forge an invocation is on, and one that
    // could not be resolved ends the run here, in the resolver's own
    // sentence, rather than being read as github.com.
    let named = if shim.api_rest(words).is_some() {
        shim.api_hostname(words)
    } else {
        scopes.destination()?.hostname.clone()
    };
    let host = named
        .or_else(|| nonempty_env("GH_HOST"))
        .unwrap_or_else(|| String::from("github.com"));
    let command = shim.attempted(words);
    let attempt = crate::guard::actor::Attempt {
        command: &command,
        host: &host,
    };
    let mut refusals = Vec::new();
    for rule in guards {
        if crate::guard::bypassed(&rule.id) {
            continue;
        }
        if !scopes.holds(effective_scope(rule, shim), policy)? {
            continue;
        }
        let start = record.ledger.len();
        crate::guard::invocation_refusal(rule, &attempt, &mut record.ledger)?;
        if let Some(refusal) =
            crate::guard::told(policy, rule, record.ledger.get(start..).unwrap_or_default())
        {
            refusals.push(format!(
                "{}: {}",
                crate::guard::refused_by(policy, &refusal),
                refusal.report
            ));
        }
    }
    Ok(refusals)
}

/// Stand in front of one command.
///
/// argv arrives as bytes and LEAVES as bytes. On Unix an argument is an
/// arbitrary byte string -- a file named in latin-1 is a perfectly good
/// argument to `git add` -- and this binary is installed in front of `git`,
/// `gh` and `npm` precisely where such paths are typed. Converting the whole of
/// argv to text on the way in meant one of two failures: a panic at exit 101 on
/// a code path designed to be transparent, or a lossy conversion that execs a
/// command DIFFERENT from the one that was typed. So the words below are a
/// lossy copy used only to decide things -- which subcommand this is, which
/// flags were given -- while `command.args(argv)` hands the original bytes to
/// the exec. The two cannot disagree about a decision, because every string
/// this shim compares against is ASCII, and lossy conversion only ever replaces
/// a sequence that was not text to begin with.
///
/// Every rule's answer goes into `record`, and the refusals printed and the
/// exit are read back off that list, so the report on stderr and the file a
/// publisher renders are two readings of one thing.
pub(crate) fn run(
    root: &Path,
    policy: &Policy,
    name: &str,
    argv: &[OsString],
    invoked: Invoked,
    record: &mut Record,
) -> Result<Exit> {
    let words: Vec<String> = argv
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();

    // Re-entered as the command's own editor, which is answered before anything
    // else: in this pass argv is an editor's argv -- one file path -- and none
    // of the flag reading below applies to it.
    if invoked == Invoked::AsEditor {
        return edit_and_check(root, policy, name, &words, record);
    }

    let shims: BTreeMap<&str, &Shim> = policy
        .shims
        .iter()
        .map(|shim| (shim.command.as_str(), shim))
        .collect();
    let Some(shim) = shims.get(name) else {
        // Nothing here declares this command. The reading is the same either
        // way -- an absent declaration is a place the rule does not run, the
        // same way an absent `[git]` table is, and it is not a could-not-look,
        // so it is not exit 2 by the rule that governs those. What differs is
        // what was asked.
        //
        // Run AS the command, the answer lets it run. The link is on PATH for
        // the whole machine while a `[[shim]]` is a line in one repository's
        // policy, so refusing an undeclared command meant `git` exiting 2 in
        // every repository that had not declared one, and in every directory
        // that is not a repository at all. What gets installed after that is
        // nothing, which loses the seam everywhere rather than where it was
        // undeclared.
        //
        // Asked for BY NAME, the answer is an error: `uphold shim faux ...`
        // names a shim this repository does not have, nothing is standing in
        // front of anything, and the caller is entitled to hear that rather
        // than watch a typo run.
        return match invoked {
            Invoked::AsTheCommand => exec_through(name, argv, record),
            Invoked::ByName => Err(Fatal::new(format!(
                "no shim declares the command {name:?}; this policy declares {}",
                if shims.is_empty() {
                    String::from("none")
                } else {
                    shims.keys().copied().collect::<Vec<&str>>().join(", ")
                }
            ))),
            // The editor pass answered at the top of this function and never
            // reaches the shim table. Stated as a refusal rather than as an
            // `unreachable!`, because the two are only kept in step by the early
            // return above, and a panic here would be a shim killing a command.
            Invoked::AsEditor => Err(Fatal::new(format!(
                "{name}: an editor pass reached the shim table, which is answered \
                 before it. Nothing was published"
            ))),
        };
    };

    // A verb the parser runs by a built-in alias is the verb it stands for,
    // to every reader below: `gh pr new` is `gh pr create`.
    let words = shim.expand_aliases(root, shim.canonical(&words))?;

    // Only the rules that name THIS command line. Selecting a checker by
    // anything coarser -- a `kind` saying it stands in front of some command,
    // without saying which -- asks a check written for a pull-request body
    // about a branch name on `git push` and a tarball on `npm publish`.
    // Two kinds stand in front of a command, and both are scoped by the same
    // `command.before`. An `exec` checker is a program this repository names.
    // A text-capable BUILT-IN is one the binary already carries -- and a
    // repository that wanted `no-private-repo-names` over a pull-request body
    // had no way to say so: the guard reads a commit message at every git hook,
    // which refuses the issue citations a repository's own prose is full of, so
    // the seam it belongs at is this one and only this one. Three repositories
    // wrote `command.before` on the built-in independently and the loader
    // refused all three, on the true-but-unhelpful grounds that a built-in is
    // not an `exec`. The field means what they meant now.
    //
    // One predicate, and `validate` refuses `command.before` on every rule
    // whose kind it answers no for -- so filtering here drops nothing a policy
    // was allowed to load but the rules whose `seams` leaves the shim out.
    let checkers: Vec<&Rule> = policy
        .before_command(name, &words)
        .filter(|rule| rule.consulted_by_a_shim())
        .collect();
    let mut refusals: Vec<String> = Vec::new();
    // Whether any refusal below is about WHERE this would publish rather than
    // what it would say. The closing line tells the reader what to fix, and
    // telling someone to fix the text when the text was never the problem
    // sends them to reread a body that is fine while the destination stays
    // wrong. Counted rather than flagged, because a single run can refuse at
    // both seams, and a reader told only one of the two goes and fixes half of
    // what is holding the command.
    let mut destination_refusals = 0usize;
    // And how many were about the state of the commit a merge lands.
    let mut status_refusals = 0usize;

    let mut collected = Collected::default();
    let mut any_applies = false;
    // Whether the message the forge composes was asked for and judged, which
    // makes the notice that it was not untrue.
    let mut composed_read = false;
    let reading = shim.reading(&words);
    if let Reading::Unclear(flag) = &reading {
        // Said out loud, and for the same reason the unresolvable-target arm in
        // `scope_holds` says its piece: the decision to run the command anyway is
        // deliberate, and making it in silence is not available. Refusing here
        // would stop every invocation carrying an option a release added to a
        // command this shim stands in front of machine-wide; running one whose
        // subcommand was never identified without a word about it is the shape
        // of failure this tool refuses.
        eprintln!(
            "uphold shim: {name}: {flag} sits before the subcommand and nothing here says \
             whether it takes the word after it, so which subcommand this is could not be \
             established and no checker ran. This is not a pass."
        );
    }
    // A `match` entry names the verb; whether THIS invocation of it publishes
    // anything is a second question, and exactly one verb has to be asked it --
    // see [`Shim::carries_a_body`]. Asked here rather than folded into
    // `reading`, because a matched verb that publishes nothing must stay
    // `Named`: an `Absent` reading sends the shim off to expand aliases, which
    // is a process per `gh api` GET and a refusal wherever the lookup fails.
    if matches!(reading, Reading::Named) && shim.carries_a_body(&words) {
        // The one place the bytes have to be text. This invocation is one the
        // shim reads values out of, and a value that is not UTF-8 cannot be
        // read as text -- checking the lossy copy would report a pass over
        // U+FFFD where the bytes were. Exit 2 rather than a lossy check, and
        // rather than a refusal: nothing was found, the subject could not be
        // looked at. An invocation the shim has nothing to say about is not
        // affected, which is what keeps `git add <latin1-name>` working.
        if let Some(bytes) = argv.iter().find(|argument| argument.to_str().is_none()) {
            return Err(Fatal::new(format!(
                "{name}: the argument {:?} is not UTF-8 text, and this invocation is one whose \
                 text is checked before it is published. No checker can read bytes that are not \
                 text, so nothing here can be called clean",
                bytes.to_string_lossy()
            )));
        }
        collected = shim.collect(root, &words)?;
        let mut scopes = CommandContext::new(shim, root, &collected, &words);
        // Whose credential this write runs under, where a rule declares whose
        // it must be. Asked before anything else that reaches the forge -- the
        // table's own scope included, since `public-target` asks the forge
        // whether the destination is public, with the very credential in
        // question -- and a refusal ends the run here: a lookup that failed
        // would bury it under its own exit 2, and nothing the text or the
        // destination could say lets a write run as the wrong account. The
        // actor rule's own scope is `always`, which the loader requires, so
        // asking it reaches no forge.
        let credential = invocation_judged(shim, policy, &words, &checkers, &mut scopes, record)?;
        if !credential.is_empty() {
            return Ok(refused(name, &credential, Fix::Credential));
        }
        let in_scope = scopes.holds(&shim.scope, policy)?;
        for rule in &checkers {
            let holds = crate::text::asked(
                &mut record.ledger,
                rule,
                None,
                scopes.holds(effective_scope(rule, shim), policy),
            )?;
            if holds {
                any_applies = true;
            }
            // Recorded here, once per rule, for the two reasons a rule below
            // is passed over without being asked: switched off, or stood down
            // at this destination. Neither is a pass and neither is an
            // absence -- the rule was seen and set aside, and a reader asking
            // whether the private-name check ran on this body is owed that.
            if let Some(allowed) = crate::guard::allowed(&rule.id) {
                record
                    .ledger
                    .push(Judgment::of(rule, None, Answer::Bypass(allowed)));
            } else if !holds {
                record
                    .ledger
                    .push(Judgment::of(rule, None, Answer::OutOfScope));
            }
        }
        // A `[[shim]]` that named this invocation and a policy with no rule
        // standing in front of it: the shim collects the body, consults nobody,
        // execs the command and exits 0 -- which is indistinguishable from a
        // body every checker approved, and is the one outcome this tool exists
        // to make impossible. `[[shim]]` says which command lines are checked
        // before they are published; `command.before` says who checks them, and
        // neither implies the other. The load refuses a `[[shim]]` whose command
        // no rule names at all; this is the same reading one invocation later,
        // where the rules that name the command do not name THIS command line.
        //
        // Out of scope is not this case: there the policy answered, and the
        // answer was that these checks do not apply to this destination.
        if in_scope && checkers.is_empty() {
            return Err(Fatal::new(format!(
                "{name}: `{}` is an invocation this repository's `[[shim]]` says is checked \
                 before it is published, and no rule stands in front of it -- no \
                 `command.before` names it. Nothing was published, because nothing would have \
                 been checked",
                words.join(" ")
            )));
        }
        // What the forge holds of this text, before anything judges it.
        composed_read = held_text(shim, name, &words, &checkers, any_applies, &mut collected)?;
        // The state of the commit a merge lands, where the table names the
        // contexts to read.
        head_status::read(shim, &words, &checkers, &mut scopes, policy, &mut collected)?;
        // Where a checker judges the DESTINATION rather than the text.
        //
        // This is the seam's other question, and for a long time it had no
        // asker: `[[shim]]` answered "is this text safe to publish?" and
        // `prevent-public-push` answered "may this push go to this owner?",
        // while a forge CLI told to publish clean prose to a repository this
        // workspace does not own satisfied both and published. An agent did
        // exactly that. The destination is a property of the INVOCATION and not
        // of any subject it carries, so it is asked once per run, outside the
        // subject loop, and asked even where the invocation collected no
        // subject at all.
        //
        // Read from the invocation's one observation, before the loop, where
        // some rule judges a
        // destination. The context reads the collected `--repo`/`-R` target,
        // otherwise `GH_REPO` for gh, then `git remote get-url origin`; it
        // asks no forge. An ordinary invocation still pays no round trip: the
        // visibility lookup is not called from here at all, and the forge question
        // inside `target_refusal` is reached only for a destination the
        // allow-list has ALREADY refused -- a call that was about to be stopped
        // either way. Nothing that would have run waits on somebody's service.
        // That is worth stating precisely, because this repository's own
        // argument against a check is that it makes every invocation wait, and
        // a seam that does is a seam somebody takes off PATH.
        //
        // Which forge, and the memo for what it was asked, are made here rather
        // than inside the loop: the destination is one destination however many
        // rules judge it, so it is asked about at most once.
        if checkers.iter().any(|rule| {
            rule.builtin()
                .is_some_and(|builtin| crate::guard::TARGET_GUARDS.contains(&builtin))
        }) {
            let destination = scopes.destination()?;
            let target = destination.target.clone();
            // A qualified override or origin carries its own host, which
            // takes precedence over gh's ambient default for both probes.
            let hostname = destination.hostname.clone();
            let forge = destination.forge;
            let mut asked = BTreeMap::new();
            for rule in &checkers {
                if crate::guard::bypassed(&rule.id) {
                    continue;
                }
                // The rule's own scope where it wrote one, the table's where it
                // did not -- the same reading the text path takes, answered
                // from the same memo.
                if !scopes.holds(effective_scope(rule, shim), policy)? {
                    continue;
                }
                let start = record.ledger.len();
                crate::guard::target_refusal(
                    root,
                    policy,
                    rule,
                    target.as_deref(),
                    forge,
                    hostname.as_deref(),
                    &mut asked,
                    &mut record.ledger,
                )?;
                if let Some(refusal) =
                    crate::guard::told(policy, rule, record.ledger.get(start..).unwrap_or_default())
                {
                    destination_refusals += 1;
                    // Named the way a hook names a refusal, set and all. This
                    // rule ships in `published-text`, so the reader who greps
                    // their policy for the id that refused them finds nothing
                    // -- the set name is what tells them where to look.
                    refusals.push(format!(
                        "{}: {}",
                        crate::guard::refused_by(policy, &refusal),
                        refusal.report
                    ));
                }
            }
        }

        if any_applies {
            // Where this text is going, for the text guards whose verdict
            // depends on it: `no-private-repo-names` exempts the destination's
            // own name, and the destination is what `--repo` or a `gh api`
            // path says rather than whatever checkout the command was typed
            // in. The resolver the `public-target` scope and the destination
            // guard read, so the three cannot disagree about one invocation.
            let destination = scopes.destination()?.target.clone();
            let invocation = Invocation::command(name, &collected.subjects);
            for subject in invocation.command_subjects()? {
                // An empty subject is not a subject a checker can read: a
                // program handed "" on stdin, or a text guard asked whether ""
                // names a private repository, is being asked to judge text that
                // was never published. So the skip stands -- but it used to
                // stand out here, in front of every kind of checker, and it was
                // written when `exec` was the only kind there was.
                //
                // A pattern is the one kind an empty subject is an answer for,
                // and `require_regexp` is why. Its whole claim is that the
                // subject MUST look a certain way, and "" looks no way at all,
                // so skipping it turns the one check that would have refused
                // into one that reports clean: `--title ""` walked past a
                // release-title policy and published a release with no title.
                // An absent flag is genuinely different and stays different --
                // no subject of that kind is collected at all, so no rule is
                // asked, and the command supplies whatever default it has. This
                // is the case where the flag WAS given and what it named is
                // empty, which is a published subject like any other.
                //
                // Empty of ASCII blanks only. `trim` also strips U+000B and
                // U+0085, which are what a guard is there to see, so an alt
                // text made of nothing else read as empty and went unjudged.
                let empty = subject.value.trim_ascii().is_empty();
                for rule in &checkers {
                    if crate::guard::bypassed(&rule.id) {
                        continue;
                    }
                    // The rule's own scope where it wrote one, the table's
                    // where it did not -- answered from the memo, so a
                    // destination is looked up once however many rules ask.
                    if !scopes.holds(effective_scope(rule, shim), policy)? {
                        continue;
                    }
                    // `subjects` narrows every kind of checker the same way:
                    // a rule about titles is not asked about a body, whichever
                    // field does its checking.
                    if !rule.selects_subject(subject.kind) {
                        continue;
                    }
                    // What kind of rule this is, and whether this seam consults
                    // it, both answered from the one table in `text` -- so a
                    // rule kind cannot be added to three seams and left dark in
                    // the fourth, which is how the prose rules missed `hook`.
                    let Some(kind) = crate::text::Judged::of(rule) else {
                        continue;
                    };
                    if !rule.judged_at(invocation.seam) {
                        continue;
                    }
                    let start = record.ledger.len();
                    match kind {
                        crate::text::Judged::Prose | crate::text::Judged::Patterns => {
                            answered(
                                &mut record.ledger,
                                rule,
                                subject.kind,
                                pattern_refusal(rule, subject),
                            )?;
                        }
                        // A subject that was named and left empty is still a
                        // published subject, and a pattern rule judges it above
                        // -- `require_regexp` is about what is NOT there. There
                        // is nothing in it for a guard or a checker to read.
                        _ if empty => {}
                        // The same dispatch `uphold guard --text` runs, so a
                        // guard cannot judge a commit message one way and a
                        // pull-request body another under one id.
                        crate::text::Judged::Guards => {
                            // The consultation gets the same memo the loop
                            // above asks: a rule this guard runs on its behalf
                            // is judged under its own effective scope, exactly
                            // as if `command.before` had brought the shim to it
                            // directly. So a `public-target` rule behind an
                            // `always` consultation is asked about a public
                            // destination and no other.
                            let mut inner_in_scope = |inner: &Rule| {
                                // Only a rule this invocation's own
                                // `command.before` names has a scope written
                                // about it here. A guard the consultation
                                // reaches that stands at a git hook and
                                // nowhere else -- or that names another
                                // command -- was never a rule the table's
                                // scope spoke for, and reading the table at it
                                // would stand down a check nobody scoped.
                                if !checkers.iter().any(|named| named.id == inner.id) {
                                    return Ok(true);
                                }
                                scopes.holds(effective_scope(inner, shim), policy)
                            };
                            crate::guard::text_refusal(
                                root,
                                policy,
                                rule,
                                destination.as_deref(),
                                &subject.published(),
                                &mut inner_in_scope,
                                &mut record.ledger,
                            )?;
                        }
                        crate::text::Judged::Consultation => {
                            answered(
                                &mut record.ledger,
                                rule,
                                subject.kind,
                                consult(root, rule, subject).map(|found| {
                                    found.map(|refusal| format!("{refusal}\n{}", rule.message()))
                                }),
                            )?;
                        }
                        // See the editor pass: reached from here through the
                        // `text-literals` built-in, which arrives as `Guards`.
                        crate::text::Judged::Literals => {}
                    }
                    // The report is read back off what this rule just answered,
                    // so it cannot say anything the record does not.
                    if let Some(refusal) = crate::guard::told(
                        policy,
                        rule,
                        record.ledger.get(start..).unwrap_or_default(),
                    ) {
                        if subject.kind == head_status::KIND {
                            status_refusals += 1;
                        }
                        refusals.push(refusal.report);
                    }
                }
            }
        }
    }

    if crate::text::refusals(&record.ledger) > 0 {
        return Ok(refused(
            name,
            &refusals,
            Fix::Counted {
                destination: destination_refusals,
                status: status_refusals,
            },
        ));
    }

    // Exec through. A shim that checked and then did not run the command is a
    // shim that broke the command.
    let own = std::env::current_exe().ok();
    let Some(real) = real_command(name, own.as_deref()) else {
        return Err(Fatal::new(format!(
            "checked {name} and then could not find the real one on PATH"
        )));
    };
    let mut command = handing_off(&real, name);
    command.args(argv);
    // Everything the command needs that this shim took from it, arranged before
    // the hand-off because after it there is no arranging anything: the body
    // read off stdin, and the editor it is about to open.
    // `any_applies`, not the table's answer: the editor exists to be read by
    // the rules, and what decides whether anything will read it is whether any
    // rule's scope holds -- a rule that applies on every egress keeps the
    // checkpoint open where the table alone would have stood down.
    //
    // Whether an editor opens at all is the verb's to say -- `pr close` opens
    // none, `pr merge --squash` opens none, and a shim that announced a
    // checkpoint over either was announcing a check that never ran.
    if let (Some(variable), true) = (shim.editor_env.as_deref(), any_applies) {
        let path = editor_path(
            shim.for_verb(&words).editor,
            &collected,
            can_prompt(&collected),
        );
        match path {
            EditorPath::Opens | EditorPath::Offered => {
                install_editor(&mut command, name, variable, own.as_deref(), &words, path)?;
            }
            // Read above where the forge can say what it composes -- a squash
            // or a merge on `gh pr merge`. Anywhere else it was not, and that
            // is said, so nobody takes the silence for a pass.
            EditorPath::Forge if composed_read => {}
            EditorPath::Forge => {
                let verb = shim.verb_words(&words);
                eprintln!(
                    "{name}: no body was given and `{} {}` opens no editor here, so the message \
                     the forge composes for it was not checked.",
                    verb.verb, verb.noun
                );
            }
            EditorPath::Closed => {}
        }
    }
    hand_off(&mut command, name, collected.stdin.as_deref(), record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Check, CheckKind};

    fn gh() -> Shim {
        Shim {
            command: String::from("gh"),
            match_: vec!["pr:create".into(), "issue:*".into()],
            text_flags: vec!["-t".into(), "--title".into(), "-b".into(), "--body".into()],
            title_flags: Vec::new(),
            message_flags: Vec::new(),
            file_flags: vec!["-F".into(), "--body-file".into()],
            path_flags: Vec::new(),
            target_flags: vec!["-R".into(), "--repo".into()],
            skip_flags: vec!["--fill".into()],
            web_flags: vec!["-w".into(), "--web".into()],
            argv_subject: false,
            editor_env: Some(String::from("GH_EDITOR")),
            editor: Editor::WithoutBody,
            editor_unless: Vec::new(),
            inert_flags: Vec::new(),
            target: Target::ForgeRepo,
            scope: Scope::PublicTarget,
            // The default, which is what the shipped policy leaves it at.
            unresolved: Unresolved::Refuse,
            collect: Collect::Flags,
            contexts: Vec::new(),
            // No verb differs from the table here; every shim written
            // before `[[shim.verbs]]` existed is this case.
            verbs: Vec::new(),
        }
    }

    /// A `git` shim as the shipped policy declares it: positional text, and
    /// none of git's global grammar written into the table.
    fn git_push() -> Shim {
        Shim {
            command: String::from("git"),
            match_: vec!["push:*".into()],
            text_flags: Vec::new(),
            title_flags: Vec::new(),
            message_flags: Vec::new(),
            file_flags: Vec::new(),
            path_flags: Vec::new(),
            target_flags: Vec::new(),
            skip_flags: Vec::new(),
            web_flags: Vec::new(),
            argv_subject: false,
            editor_env: None,
            editor: Editor::WithoutBody,
            editor_unless: Vec::new(),
            inert_flags: Vec::new(),
            target: Target::GitRemote,
            scope: Scope::PublicTarget,
            // The default, which is what the shipped policy leaves it at.
            unresolved: Unresolved::Refuse,
            collect: Collect::GitRefs,
            contexts: Vec::new(),
            // No verb differs from the table here; every shim written
            // before `[[shim.verbs]]` existed is this case.
            verbs: Vec::new(),
        }
    }

    fn argv(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// A policy that declares nothing, which is the state every case that is
    /// not about a declaration is in: `public-target` then asks the forge
    /// exactly as it always did.
    fn undeclared() -> Policy {
        Policy::default()
    }

    /// A policy that says what this repository is, the way `principles.toml`
    /// says it.
    fn declaring(visibility: &str) -> Policy {
        Policy {
            visibility: Some(String::from(visibility)),
            ..Policy::default()
        }
    }

    fn named(shim: &Shim, line: &str) -> bool {
        matches!(shim.reading(&argv(line)), Reading::Named)
    }

    #[test]
    fn a_named_subcommand_matches_and_an_unnamed_one_does_not() {
        // Named rather than pattern-matched: a shim that guesses which
        // subcommands carry text is one release away from missing a new one in
        // silence.
        assert!(named(&gh(), "pr create"));
        assert!(named(&gh(), "issue comment"));
        assert!(!named(&gh(), "pr checkout"));
        assert!(!named(&gh(), "repo clone"));
    }

    #[test]
    fn a_git_global_option_does_not_switch_the_push_shim_off() {
        // The grammar a `[[shim]]` table does not carry and should not have to.
        // Skipping only the flags the table names, `git -c user.name=x push
        // origin topic` reads `user.name=x` as the verb -- no `match` entry
        // contains that, so a push to a public forge exec'd unexamined, silently
        // and with an exit code of 0.
        for line in [
            "-c user.name=x push origin topic",
            "-C /somewhere/else push origin topic",
            "--git-dir /elsewhere/.git push",
            "--git-dir=/elsewhere/.git push",
            "--no-pager push origin topic",
            "-c a=b -C /elsewhere --no-pager push",
        ] {
            assert!(named(&git_push(), line), "{line}");
        }
        // And the half a looser matcher would lose. `Absent` rather than merely
        // unnamed: knowing git's grammar is what makes this a decision instead
        // of an ambiguity, so `-c` swallowing a value spelled like a subcommand
        // is answered rather than warned about.
        for line in ["-c user.name=push status", "-C /elsewhere log"] {
            assert!(
                matches!(git_push().reading(&argv(line)), Reading::Absent),
                "{line}"
            );
        }
    }

    #[test]
    fn an_option_nothing_can_classify_is_unclear_rather_than_absent() {
        // A guard that could not tell which subcommand it was looking at has
        // not established that this is none of its business. Both readings are
        // tried first -- one of them matching IS an answer -- and only a line
        // no reading names lands here.
        //
        // TWO unclassified options, because that is what makes the two readings
        // a sample rather than the space. `words` applies `unknown_takes_value`
        // uniformly, so N of them have 2^N readings and exactly two are tried.
        // Here `--fic-a --fic-b` reads `x`/`y` bare and `status` valued, and
        // neither is named, but the two readings not tried were never asked.
        assert!(matches!(
            git_push().reading(&argv("--fic-a x --fic-b y status")),
            Reading::Unclear(flag) if flag == "--fic-a"
        ));
        // And ONE is the whole space, so both readings missing is a conclusion
        // rather than a doubt. A git shim declaring `push:*` must leave
        // unrelated commands alone and check the push itself. A
        // warning printed over every command this shim exists to stay out of
        // the way of trains the reader to ignore the one invocation where the
        // doubt is real, which is the failure the whole arm was written to
        // avoid. Nothing about safety moved: `Unclear` runs no checker and
        // collects nothing, so it and `Absent` differ in the message alone.
        assert!(matches!(
            git_push().reading(&argv("--fictional-option value status")),
            Reading::Absent
        ));
        // A word that follows nothing took nothing, whatever its grammar says:
        // `gh --version` is not an invocation whose subcommand went missing.
        assert!(matches!(
            gh().reading(&argv("--fictional-option")),
            Reading::Absent
        ));
        // And an option a reading DOES resolve into a match is a match, not an
        // ambiguity: erring towards checking is the direction this seam exists
        // to err in.
        assert!(named(
            &git_push(),
            "--fictional-option value push origin topic"
        ));
    }

    #[test]
    fn an_option_after_the_subcommand_does_not_make_the_subcommand_unclear() {
        // The doubt an unclassifiable option raises is doubt about WHICH WORD
        // the subcommand is. An option that cannot move it -- because the
        // subcommand was already read, or because swallowing the next word
        // leaves the same pair -- raises none, and saying otherwise puts a
        // could-not-look line on the terminal for `git log -1 --oneline`. A
        // refusal a reader sees on every ordinary command is a refusal they
        // stop reading, which costs the one invocation where it was true.
        for line in [
            "log -1 --oneline",
            "status --short --branch",
            "diff --stat --cached",
            "log --format=%H -5",
            // The argv `gitleaks git --staged` runs, which moves the noun and
            // not the verb: no entry names `diff` with anything.
            "-C . diff -U0 --no-ext-diff --staged .",
            "diff -U0 --no-ext-diff --staged .",
        ] {
            assert!(
                matches!(git_push().reading(&argv(line)), Reading::Absent),
                "{line}"
            );
        }
        // A verb an entry DOES pair with a noun keeps the doubt, because there
        // the word that moved is the one the match turns on.
        let push_to_main = Shim {
            match_: vec!["push:main".into()],
            ..git_push()
        };
        assert!(matches!(
            push_to_main.reading(&argv("push --fic-a --fic-b --fic-c x")),
            Reading::Unclear(flag) if flag == "--fic-a"
        ));
    }

    #[test]
    fn a_flag_is_read_in_both_spellings() {
        let collected = gh()
            .collect(Path::new("."), &argv("pr create --title=Hello -b Body"))
            .unwrap();
        let values: Vec<&str> = collected
            .subjects
            .iter()
            .map(|subject| subject.value.as_str())
            .collect();
        assert_eq!(values, vec!["Hello", "Body"]);
    }

    #[test]
    fn the_target_flag_overrides_the_resolver() {
        let collected = gh()
            .collect(Path::new("."), &argv("pr create -R acme/widget -t x"))
            .unwrap();
        assert_eq!(collected.target.as_deref(), Some("acme/widget"));
    }

    #[test]
    fn a_skip_flag_supplies_the_body_without_becoming_a_subject() {
        // `--fill` takes the body from commit messages, which commit-msg
        // already guarded on the way in. Checking it again would refuse text
        // that is already published and cannot be edited.
        let collected = gh()
            .collect(Path::new("."), &argv("pr create --fill"))
            .unwrap();
        assert!(collected.subjects.is_empty(), "{:?}", collected.subjects);
        assert!(collected.body_given);
    }

    #[test]
    fn a_valueless_flag_does_not_swallow_the_flag_after_it() {
        // `--fill` takes no value. A walker that consumed one anyway would
        // step over `--title`, and the one string this shim exists to check
        // would exec through unread.
        let collected = gh()
            .collect(Path::new("."), &argv("pr create --fill --title Hello"))
            .unwrap();
        let values: Vec<&str> = collected
            .subjects
            .iter()
            .map(|subject| subject.value.as_str())
            .collect();
        assert_eq!(values, vec!["Hello"]);

        let web_collected = gh()
            .collect(Path::new("."), &argv("pr create -w -t Hello"))
            .unwrap();
        assert!(web_collected.web);
        assert_eq!(web_collected.subjects.len(), 1);
    }

    #[test]
    fn a_hard_link_carries_the_identity_of_its_target() {
        // A hard link canonicalizes to its own path, so a path comparison
        // would exec it as "the real command" -- this program again, forever.
        let dir = crate::fixture::scratch("shim-link");
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("uphold");
        std::fs::write(&original, "binary").unwrap();
        let link = dir.join("gh");
        if link.is_file() {
            std::fs::remove_file(&link).unwrap();
        }
        std::fs::hard_link(&original, &link).unwrap();
        assert!(file_identity(&link).is_some());
        assert_eq!(file_identity(&link), file_identity(&original));
    }

    #[test]
    fn npm_is_out_of_scope_when_the_package_says_private() {
        // The reason `scope` is an enum and not a boolean: there is no
        // repository, no owner and no visibility endpoint in npm's question.
        let dir = crate::fixture::scratch("shim");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"private": true}"#).unwrap();
        let mut npm = gh();
        npm.command = String::from("npm");
        npm.scope = Scope::PublicRegistry;
        assert_eq!(
            npm.scope_holds(
                &Scope::PublicRegistry,
                &dir,
                &undeclared(),
                &Collected::default(),
                &argv("publish")
            )
            .unwrap(),
            Standing::DoesNotHold
        );
    }

    #[test]
    fn a_dry_run_publishes_nothing_and_is_out_of_scope() {
        // Refusing one would stop the very command somebody runs to find out
        // what they are about to publish.
        let mut npm = gh();
        npm.scope = Scope::PublicRegistry;
        assert_eq!(
            npm.scope_holds(
                &Scope::PublicRegistry,
                Path::new("."),
                &undeclared(),
                &Collected::default(),
                &argv("publish --dry-run")
            )
            .unwrap(),
            Standing::DoesNotHold
        );
    }

    #[test]
    fn a_global_option_does_not_shift_which_word_the_branch_is() {
        // One grammar, read once. `reading` learned that `-c` takes the word
        // after it -- which is what made `git -c user.name=x push` match at all
        // -- and the collector was still counting argv positions, so it read
        // `user.name=x` as the remote and `push` as the branch. The name being
        // published was checked nowhere, and the fallback that reads it off
        // HEAD was skipped by the word the misreading had collected.
        //
        // No destination here: the question is which word is the branch, and
        // `elsewhere` is no repository whose `origin` git could resolve.
        let mut push = git_push();
        push.target = Target::None;
        let names = |line: &str| -> Vec<String> {
            push.collect(Path::new("."), &argv(line))
                .unwrap()
                .subjects
                .into_iter()
                .map(|subject| subject.value)
                .collect()
        };
        for line in [
            "push origin topic",
            "-c user.name=x push origin topic",
            "-C elsewhere push origin topic",
            "--git-dir /elsewhere/.git push origin topic",
            "--no-pager push origin topic",
        ] {
            assert_eq!(names(line), vec![String::from("topic")], "{line}");
        }
    }

    #[test]
    fn a_refspec_publishes_both_halves_of_its_name() {
        let mut push = gh();
        push.collect = Collect::GitRefs;
        push.match_ = vec!["push:*".into()];
        let collected = push
            .collect(
                Path::new("."),
                &argv("push origin refs/heads/fix/thing:published"),
            )
            .unwrap();
        let values: Vec<&str> = collected
            .subjects
            .iter()
            .map(|subject| subject.value.as_str())
            .collect();
        assert_eq!(values, vec!["fix/thing", "published"]);
        assert!(
            collected
                .subjects
                .iter()
                .all(|subject| subject.kind == "ref")
        );
    }

    #[test]
    fn an_option_before_the_subcommand_does_not_disable_the_shim() {
        // The defect this pair exists for: read positionally, `gh --repo
        // acme/widget issue create` has the verb `--repo` and the noun
        // `acme/widget`, no `match` entry contains that pair, and a publishing
        // command execs unexamined with nothing printed and an exit code of 0.
        for line in [
            "--repo acme/widget issue create",
            "-R acme/widget pr create",
            "--repo=acme/widget pr create",
            "-w issue comment",
            "-- pr create",
        ] {
            assert!(named(&gh(), line), "{line}");
        }
        // And it still says no to what it has nothing to say about, which is
        // the half a looser matcher would lose.
        for line in [
            "--repo acme/widget pr checkout",
            "-R acme/widget repo clone",
        ] {
            assert!(!named(&gh(), line), "{line}");
        }
    }

    #[test]
    fn a_flags_value_is_never_read_as_a_subcommand() {
        // `--title pr` puts the word `pr` in argv without the invocation being
        // about a pull request, and only this table knows that `--title` took
        // it.
        let words = gh().words(&argv("--title pr create issue"), false);
        assert_eq!(
            (words.verb.as_str(), words.noun.as_str()),
            ("create", "issue")
        );
    }

    #[test]
    fn the_visibility_question_goes_to_the_forge_that_can_answer_it() {
        // Asking `gh` about a GitLab remote is why the shipped `glab` shim
        // could never resolve a target: `gh api repos/<owner>/<repo>` answers
        // about GitHub and about nothing else.
        let mut glab = gh();
        glab.command = String::from("glab");
        assert_eq!(glab.forge(Path::new(".")), Some(Forge::GitLab));
        assert_eq!(gh().forge(Path::new(".")), Some(Forge::GitHub));
    }

    #[test]
    fn the_forge_is_read_from_the_host_and_never_from_the_path() {
        // The path is the owner's to name: a GitHub repository named
        // `gitlab-tools` is asked of GitHub, and a `github-mirror` on some
        // other host is asked of nobody.
        for (url, want) in [
            (
                "https://github.com/acme/gitlab-tools.git",
                Some(Forge::GitHub),
            ),
            ("git@github.com:acme/gitlab-tools.git", Some(Forge::GitHub)),
            (
                "https://gitlab.com/acme/github-mirror.git",
                Some(Forge::GitLab),
            ),
            ("git@example.com:org/github-mirror", None),
            ("https://example.com/gitlab/widget.git", None),
            ("/srv/git/github-mirror.git", None),
            // A self-hosted forge is still known by its name.
            (
                "https://gitlab.example.com/acme/widget.git",
                Some(Forge::GitLab),
            ),
            (
                "ssh://git@gitlab.example.com:2222/acme/widget.git",
                Some(Forge::GitLab),
            ),
            ("http://github.com/acme/widget", Some(Forge::GitHub)),
            ("ssh://git@github.com/acme/widget.git", Some(Forge::GitHub)),
            ("git://github.com/acme/widget.git", Some(Forge::GitHub)),
            (
                "git+ssh://git@github.com/acme/widget.git",
                Some(Forge::GitHub),
            ),
            ("GIT@GitHub.COM:acme/widget.git", Some(Forge::GitHub)),
            // GitHub Enterprise is not GitHub: `gh api` without `--hostname`
            // would answer about a same-named github.com repository.
            ("https://github.acme.com/acme/widget.git", None),
            ("git@github.acme.com:acme/widget.git", None),
            ("ssh://git@github.acme.com:2222/acme/widget.git", None),
            ("https://notgithub.com/acme/widget.git", None),
            // An `@` after a query or fragment is not userinfo: git connects
            // to evil.com.
            ("https://evil.com#@github.com/acme/widget.git", None),
            ("https://evil.com?@github.com/acme/widget.git", None),
            // git url-decodes the authority, strips scp-like brackets, and
            // reads no host from file://, so none of these is github.com.
            ("ssh://evil.com%2F@github.com/acme/widget.git", None),
            ("[github.com:x@evil.com]:acme/widget.git", None),
            ("file://github.com/acme/widget.git", None),
        ] {
            assert_eq!(Forge::of_url(url), want, "{url}");
        }
    }

    #[test]
    fn a_word_with_a_quote_in_it_survives_the_shell_that_splits_it() {
        // The editor variable is handed to a shell, so this binary's own path
        // has to arrive as one word whatever is in it.
        for word in ["/opt/my tools/uphold", "it's", "/usr/bin/uphold", ""] {
            let quoted = shell_words::quote(word);
            assert_eq!(shell_words::split(&quoted).unwrap(), [word], "{quoted}");
        }
    }

    #[test]
    fn the_stdin_a_shim_ate_is_handed_back_whole() {
        // Well past a pipe's 64 KiB, because a pipe is exactly what cannot
        // carry this: after `exec` there is nobody left to write into one.
        let body: Vec<u8> = std::iter::repeat_n(b"ordinary text\n", 20_000)
            .flatten()
            .copied()
            .collect();
        let mut file = replayed(&body).unwrap();
        let mut read_back = Vec::new();
        std::io::copy(&mut file, &mut read_back).unwrap();
        assert_eq!(read_back, body);
    }

    #[cfg(unix)]
    #[test]
    fn the_stdin_a_shim_ate_is_readable_by_its_owner_alone() {
        // The file has a name in a shared temporary directory until the unlink,
        // and created at the default mode it was world-readable for that long.
        // Asked of the descriptor, which is what outlives the name.
        use std::os::unix::fs::PermissionsExt as _;
        let file = replayed(b"a body nobody else should read\n").unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    }

    #[test]
    fn a_private_field_that_is_false_does_not_make_a_package_private() {
        assert!(json_bool_field(r#"{"private": true}"#, "private"));
        assert!(!json_bool_field(r#"{"private": false}"#, "private"));
        assert!(!json_bool_field(r#"{"name": "x"}"#, "private"));
    }

    #[test]
    fn a_star_match_names_every_invocation_without_walking_argv() {
        // The answer a whole-command table gives, read before argv is walked at
        // all: a command whose every subcommand publishes has no pair to list,
        // and a `*` reached through the pair list would only ever match the
        // literal words `*` and nothing.
        let mut every = gh();
        every.match_ = vec!["*".into()];
        assert!(named(&every, "repo clone"));
        assert!(named(&every, "pr create"));
        assert!(named(&every, ""));
        // And the table that did not write it still says no to what it does not
        // name, which is the half a looser matcher would lose.
        assert!(!named(&gh(), "repo clone"));
    }

    #[test]
    fn two_unclassifiable_options_that_leave_the_same_pair_are_not_unclear() {
        // Past one unclassified option the two readings are a sample rather
        // than the space, so the older test stands: they leave the SUBCOMMAND
        // in doubt only where they DISAGREE about which word it is. Reporting
        // could-not-look on a pair both readings agree about puts the refusal
        // on ordinary commands, and a refusal a reader sees everywhere is one
        // they stop reading.
        assert!(matches!(
            gh().reading(&argv("--fic-a --fic-b pr checkout")),
            Reading::Absent
        ));
        // The same two options with a word between them do move the pair, and
        // that is the doubt this arm exists to say out loud.
        assert!(matches!(
            gh().reading(&argv("--fic-a x --fic-b y pr checkout")),
            Reading::Unclear(flag) if flag == "--fic-a"
        ));
    }

    #[test]
    fn a_path_flag_collects_a_path_rather_than_a_body() {
        // The kind is not decoration: a checker that greps prose for a private
        // name and one that judges a tree are not the same checker, and only
        // the kind tells them apart. Nor is a path a body -- marking one
        // `body_given` would close the editor checkpoint over the text the
        // command is about to open an editor for.
        // A verb `gh` has no `--path` on, so one with no written grammar,
        // which the table alone reads.
        let mut with_paths = gh();
        with_paths.path_flags = vec!["-p".into(), "--path".into()];
        let collected = with_paths
            .collect(
                Path::new("."),
                &argv("pr frob -p src/lib.rs --path=README.md"),
            )
            .unwrap();
        let subjects: Vec<(&str, &str)> = collected
            .subjects
            .iter()
            .map(|subject| (subject.kind, subject.value.as_str()))
            .collect();
        assert_eq!(
            subjects,
            vec![("path", "src/lib.rs"), ("path", "README.md")]
        );
        assert!(!collected.body_given);
    }

    #[test]
    fn a_body_file_that_is_not_there_is_refused_rather_than_run_unchecked() {
        // `body_given` is set before the file is read, so a `-F` naming a file
        // that is not there left the shim with a body it had been told about,
        // no subject to check and nothing to say: it collected nothing and
        // exec'd the command, which is a pass over text no checker saw.
        let missing = crate::fixture::scratch("shim-missing-body").join("body.md");
        let report = gh()
            .collect(
                Path::new("."),
                &argv(&format!("pr create -F {}", missing.display())),
            )
            .unwrap_err()
            .to_string();
        assert!(report.contains("which is not a file"), "{report}");
        assert!(report.contains("nothing checked"), "{report}");
    }

    /// The `npm` table as the shipped policy declares it: a tree rather than a
    /// flag value, and a registry rather than a repository.
    fn npm() -> Shim {
        let mut npm = gh();
        npm.command = String::from("npm");
        npm.match_ = vec!["publish:*".into()];
        npm.collect = Collect::NpmPackage;
        npm.scope = Scope::PublicRegistry;
        npm.target = Target::None;
        npm
    }

    #[test]
    fn an_npm_package_publishes_its_metadata_its_readme_and_its_tree() {
        // What `npm publish` sends is a FILE TREE, so the subject kinds are
        // `text` for the metadata and `path` for the tree. Read off the file
        // rather than out of `npm pkg get`: that runs npm, and this shim is
        // what npm is currently behind.
        let dir = crate::fixture::scratch("shim-npm");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name": "widget", "description": "a widget"}"#,
        )
        .unwrap();
        std::fs::write(dir.join("README.md"), "the readme\n").unwrap();

        let collected = npm().collect(&dir, &argv("publish")).unwrap();
        let subjects: Vec<(&str, &str)> = collected
            .subjects
            .iter()
            .map(|subject| (subject.kind, subject.value.as_str()))
            .collect();
        assert_eq!(
            subjects,
            vec![
                ("text", "widget"),
                ("text", "a widget"),
                ("text", "the readme\n"),
                ("path", dir.to_string_lossy().as_ref()),
            ]
        );
        // npm opens no editor and has no web form, so neither seam is left
        // open behind this collector.
        assert!(collected.body_given);
        assert!(!collected.web);

        // A dry run publishes nothing, and refusing one would stop the very
        // command somebody runs to find out what they are about to publish.
        let dry = npm().collect(&dir, &argv("publish --dry-run")).unwrap();
        assert!(dry.subjects.is_empty(), "{:?}", dry.subjects);
    }

    #[test]
    fn an_argv_subject_carries_the_whole_command_line() {
        // For the rule whose subject is the invocation itself rather than
        // anything it names, and it is collected BESIDE the flag values rather
        // than instead of them.
        let mut whole = gh();
        whole.argv_subject = true;
        let collected = whole
            .collect(Path::new("."), &argv("pr create -t Hello"))
            .unwrap();
        let last = collected.subjects.last().unwrap();
        assert_eq!(
            (last.kind, last.value.as_str()),
            ("argv", "pr create -t Hello")
        );
        assert_eq!(collected.subjects.len(), 2);
    }

    #[test]
    fn a_scope_of_always_holds_without_asking_anything() {
        // The right default for a command with no destination. Asked directly,
        // because every other caller reaches it through the memo, which
        // answers `always` before the predicate is consulted at all.
        assert_eq!(
            gh().scope_holds(
                &Scope::Always,
                Path::new("."),
                &undeclared(),
                &Collected::default(),
                &argv("pr create")
            )
            .unwrap(),
            Standing::Holds
        );
    }

    #[test]
    fn a_target_that_could_not_be_resolved_is_not_a_pass() {
        // No answer is not "public": refusing a push because a lookup was
        // unavailable would make the guard the reason work stops. Falling open
        // is the decision; doing it in SILENCE was not, and silence looks
        // exactly like a checker that ran and approved.
        let mut nowhere = gh();
        // Neither forge CLI, so nothing here reaches a network.
        nowhere.command = String::from("faux");
        nowhere.target = Target::None;
        assert!(matches!(
            nowhere
                .scope_holds(
                    &Scope::PublicTarget,
                    Path::new("."),
                    &undeclared(),
                    &Collected::default(),
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why) if why.contains("no target could be resolved")
        ));
    }

    #[test]
    fn a_target_on_a_host_no_resolver_knows_is_not_a_pass_either() {
        // `-R acme/widget` answers WHICH repository without answering whose
        // forge it is, and an unrecognised host means no resolver applies. The
        // caller says so rather than reporting a pass over a visibility nobody
        // read.
        let dir = crate::fixture::scratch("shim-no-forge");
        std::fs::create_dir_all(&dir).unwrap();
        let mut unknown_host = gh();
        // Not `gh` or `glab`: those name their forge by being run at all, and
        // asking one would reach the network.
        unknown_host.command = String::from("faux");
        let collected = Collected {
            target: Some(String::from("acme/widget")),
            ..Collected::default()
        };
        assert_eq!(unknown_host.forge(&dir), None);
        assert!(matches!(
            unknown_host
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &undeclared(),
                    &collected,
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why) if why.contains("did not say whether acme/widget is public")
        ));
    }

    /// A repository whose `origin` points at `url`, and whose forge no resolver
    /// knows.
    ///
    /// The host is deliberately unrecognised, which is what makes "the forge
    /// was not asked" an assertion rather than a hope: the only answer the
    /// lookup can give here is [`Standing::CouldNotTell`], so a definite
    /// standing coming back out is proof that the declaration answered and
    /// nothing was spawned. The `gh` marker file the CLI tests use asserts the
    /// same thing from outside; this asserts it where a stray `gh` on the
    /// runner's PATH cannot reach.
    fn repository_pointing_at(kind: &str, url: &str) -> PathBuf {
        let dir = crate::fixture::scratch(kind);
        std::fs::create_dir_all(&dir).unwrap();
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["remote", "add", "origin", url][..],
        ] {
            crate::fixture::git(&dir, args);
        }
        dir
    }

    /// A shim whose command names no forge, so nothing here can reach one.
    fn no_forge_cli() -> Shim {
        let mut shim = gh();
        shim.command = String::from("faux");
        shim
    }

    #[test]
    fn a_declared_private_visibility_answers_without_asking_the_forge() {
        // The defect, as it was reported: a repository whose `principles.toml`
        // says `visibility = "private"` made a network call on every `git push`
        // to learn a fact the policy states offline, and when the account was
        // rate-limited the lookup failed and the default `unresolved` refused
        // every push in every tree.
        let dir = repository_pointing_at(
            "shim-declared-private",
            "https://forge.example/acme/widget.git",
        );
        assert_eq!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("private"),
                    &Collected::default(),
                    &argv("pr create")
                )
                .unwrap(),
            Standing::DoesNotHold
        );
        // And the same fixture with nothing declared, which is where that
        // answer would otherwise have had to come from.
        assert!(matches!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &undeclared(),
                    &Collected::default(),
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why) if why.contains("did not say whether acme/widget is public")
        ));
    }

    #[test]
    fn a_declared_public_visibility_puts_the_checks_in_scope_offline() {
        // The other half, and it is the half that must not be lost: standing
        // the checks DOWN on a declaration nobody read would be the failure
        // this change could cause, so the `public` word has to reach `Holds`
        // without a forge exactly as `private` reaches `DoesNotHold`.
        let dir = repository_pointing_at(
            "shim-declared-public",
            "https://forge.example/acme/widget.git",
        );
        assert_eq!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("public"),
                    &Collected::default(),
                    &argv("pr create")
                )
                .unwrap(),
            Standing::Holds
        );
    }

    #[test]
    fn a_declaration_about_this_repository_says_nothing_about_another_one() {
        // Where the shim is stricter than the guard, and it has to be: `-R
        // other-owner/their-repo` is an explicit foreign destination, and this
        // policy's `visibility` is a statement about this tree. Reading it at
        // somebody else's repository would stand the checks down over a fact
        // about a different place entirely.
        let dir = repository_pointing_at(
            "shim-declared-foreign",
            "https://forge.example/acme/widget.git",
        );
        let elsewhere = Collected {
            target: Some(String::from("other-owner/their-repo")),
            ..Collected::default()
        };
        assert!(matches!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("private"),
                    &elsewhere,
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why)
                if why.contains("did not say whether other-owner/their-repo is public")
        ));
    }

    /// One failed run of `sh`, standing in for a forge CLI that said this.
    ///
    /// A real `Output` rather than a hand-built one, because the field this
    /// classifier reads is stderr and the thing worth asserting is that a
    /// process's stderr reaches it.
    fn said(stderr: &str, code: i32) -> std::process::Output {
        Command::new("sh")
            .args(["-c", &format!("printf '%s' \"$1\" >&2; exit {code}")])
            .arg("sh")
            .arg(stderr)
            .output()
            .expect("sh runs")
    }

    #[test]
    fn a_404_is_the_one_silence_that_is_about_the_name() {
        assert_eq!(
            Silence::of("glab", &said("glab: Not Found (HTTP 404)", 1)),
            Silence::NotFound
        );
    }

    #[test]
    fn a_rate_limit_is_not_reported_as_a_404() {
        // The report this came from: a rate-limited push was refused with a
        // paragraph explaining what a 404 means, which is neither what happened
        // nor anything the reader could act on. `glab` rather than `gh` so the
        // reset is not looked up -- the classification is what is under test.
        let silence = Silence::of(
            "glab",
            &said("glab: API rate limit exceeded for user ID 1. (HTTP 403)", 1),
        );
        assert_eq!(
            silence,
            Silence::RateLimited {
                resets_in_minutes: None
            }
        );
        assert!(
            silence.sentence().contains("rate-limiting this client"),
            "{}",
            silence.sentence()
        );
        assert!(
            !silence.sentence().contains("404"),
            "{}",
            silence.sentence()
        );
    }

    #[test]
    fn an_unauthenticated_client_is_reported_in_the_words_it_used() {
        let silence = Silence::of("glab", &said("glab: Bad credentials (HTTP 401)", 1));
        assert_eq!(
            silence,
            Silence::Refused(String::from("glab: Bad credentials (HTTP 401)"))
        );
        assert!(
            silence.sentence().contains("Bad credentials"),
            "{}",
            silence.sentence()
        );
    }

    #[test]
    fn a_forge_that_said_nothing_at_all_is_still_named_by_its_exit() {
        // A tool that fails silently used to arrive as an empty reason inside a
        // sentence that promised one. The exit code is the only fact there is,
        // so it is the fact reported.
        assert_eq!(
            Silence::of("glab", &said("", 7)),
            Silence::Refused(String::from("`glab` exited 7"))
        );
    }

    #[test]
    fn a_destination_somebody_typed_is_asked_about_even_where_it_names_this_repository() {
        // The narrowing, asserted at the case that looks safest. `-R
        // acme/widget` inside `acme/widget` names what appears to be this
        // repository, and two matching path segments are still not this
        // repository: a typed `owner/repo` carries no host, so under a
        // `--hostname` or a `GH_HOST` the same two names are a different forge's
        // repository with its own visibility. Nothing here can tell those apart,
        // so nothing here answers for either -- the forge does, as it always
        // did.
        let dir = repository_pointing_at(
            "shim-declared-named",
            "https://forge.example/acme/widget.git",
        );
        let named = Collected {
            target: Some(String::from("acme/widget")),
            ..Collected::default()
        };
        assert!(matches!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("private"),
                    &named,
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why) if why.contains("did not say whether acme/widget is public")
        ));
    }

    #[test]
    fn an_internal_declaration_is_not_a_public_one() {
        // `internal` is public to everyone with an account on the instance,
        // which is neither public to the internet nor private -- and only
        // `public` puts the `public-target` checks in scope here.
        let dir = repository_pointing_at(
            "shim-declared-internal",
            "git@forge.example:acme/widget.git",
        );
        assert_eq!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("internal"),
                    &Collected::default(),
                    &argv("pr create")
                )
                .unwrap(),
            Standing::DoesNotHold
        );
    }

    #[test]
    fn a_declaration_needs_an_origin_to_be_about_anything() {
        // No `origin` is nothing to compare the target against, so there is no
        // establishing that the declaration speaks for this destination and the
        // forge is where the question goes -- unchanged from before.
        let dir = crate::fixture::scratch("shim-declared-no-origin");
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = Collected {
            target: Some(String::from("acme/widget")),
            ..Collected::default()
        };
        assert!(matches!(
            no_forge_cli()
                .scope_holds(
                    &Scope::PublicTarget,
                    &dir,
                    &declaring("private"),
                    &elsewhere,
                    &argv("pr create")
                )
                .unwrap(),
            Standing::CouldNotTell(why) if why.contains("did not say whether acme/widget is public")
        ));
    }

    #[test]
    fn a_package_that_is_not_private_is_judged_by_the_registry_it_names() {
        // Two independent reasons npm's question is nobody's business, and
        // either one is enough. `"private": false` is not one of them -- the
        // field is WRITTEN, so a scan for the word alone would stand the whole
        // check down -- so the registry decides.
        let dir = crate::fixture::scratch("shim-registry");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name": "widget", "private": false}"#,
        )
        .unwrap();
        assert_eq!(
            npm()
                .scope_holds(
                    &Scope::PublicRegistry,
                    &dir,
                    &undeclared(),
                    &Collected::default(),
                    &argv("publish")
                )
                .unwrap(),
            Standing::Holds
        );
        // A registry that is not the public one is somebody's internal
        // infrastructure, whatever the package says about itself.
        let internal = Collected {
            target: Some(String::from("https://npm.acme.example/")),
            ..Collected::default()
        };
        assert_eq!(
            npm()
                .scope_holds(
                    &Scope::PublicRegistry,
                    &dir,
                    &undeclared(),
                    &internal,
                    &argv("publish")
                )
                .unwrap(),
            Standing::DoesNotHold
        );
    }

    #[test]
    fn all_destination_consumers_share_the_first_observation() {
        let root = crate::fixture::scratch("shim-destination-context");
        std::fs::create_dir_all(&root).unwrap();
        crate::fixture::git(&root, &["init", "-q"]);
        crate::fixture::git(
            &root,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/example-user/first",
            ],
        );
        let mut shim = gh();
        // This adapter does not interpret ambient gh environment variables.
        shim.command = String::from("faux");
        let words = argv("pr create");
        let context = CommandContext::new(&shim, &root, &Collected::default(), &words);
        assert_eq!(
            context.destination().unwrap().target.as_deref(),
            Some("example-user/first")
        );
        crate::fixture::git(
            &root,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/example-user/second",
            ],
        );
        assert_eq!(
            context.destination().unwrap().target.as_deref(),
            Some("example-user/first")
        );
        let next = CommandContext::new(&shim, &root, &Collected::default(), &words);
        assert_eq!(
            next.destination().unwrap().target.as_deref(),
            Some("example-user/second")
        );
    }

    #[test]
    fn one_scope_predicate_is_asked_once_however_many_rules_ask_it() {
        // `public-target` asks a forge, and three rules behind one table would
        // ask it three times -- and the could-not-resolve arm says its piece on
        // stderr, which said three times reads as three failures.
        let dir = crate::fixture::scratch("shim-memo");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"private": true}"#).unwrap();
        let asked = dir.join("asked");
        let scope = Scope::Command {
            command: format!("echo asked >> {}", asked.display()),
        };
        let shim = npm();
        let words = argv("publish");
        let mut memo = CommandContext::new(&shim, &dir, &Collected::default(), &words);
        for _ in 0..3 {
            assert!(memo.holds(&scope, &undeclared()).unwrap());
            // Different predicates retain separate answers in one context.
            assert!(!memo.holds(&Scope::PublicRegistry, &undeclared()).unwrap());
        }
        assert_eq!(
            std::fs::read_to_string(&asked).unwrap().lines().count(),
            1,
            "the scope command was run more than once"
        );
    }

    #[test]
    fn a_field_spelled_as_a_number_or_a_bool_is_still_an_answer() {
        // A forge that answers with a number has answered, and a caller that
        // dropped it would treat a lookup that happened as one that did not.
        assert_eq!(
            json_string_field(r#"{"visibility": "public"}"#, "visibility").as_deref(),
            Some("public")
        );
        assert_eq!(
            json_string_field(r#"{"id": 42}"#, "id").as_deref(),
            Some("42")
        );
        assert_eq!(
            json_string_field(r#"{"private": true}"#, "private").as_deref(),
            Some("true")
        );
        // A nested object is not an answer the caller can use, and -- the
        // reason this is a parser rather than a scan for `"visibility"` -- a
        // field found INSIDE one is somebody else's field. The shim stands in
        // front of publication on the strength of this value.
        assert_eq!(
            json_string_field(r#"{"owner": {"login": "acme"}}"#, "owner"),
            None
        );
        assert_eq!(
            json_string_field(r#"{"owner": {"visibility": "public"}}"#, "visibility"),
            None
        );
    }

    /// A pattern rule the config would accept, in whichever direction.
    fn pattern_rule(check: CheckKind, pattern: &str) -> Rule {
        let selected = if check == CheckKind::RequireRegexp {
            Check::RequireRegexp {
                require_regexp: pattern.to_owned(),
            }
        } else {
            Check::Regexp {
                regexp: pattern.to_owned(),
            }
        };
        let mut rule = Rule::synthetic("pattern-rule", selected);
        rule.message = Some(String::from("fix the text"));
        rule
    }

    #[test]
    fn a_pattern_rule_names_the_kind_the_pattern_and_what_it_found() {
        // The reader's next step is to fix the text, so "refused" without
        // which-test-failed is a round trip.
        let title = Subject {
            kind: "title",
            value: String::from("Generated with Claude Code"),
            added: None,
        };
        let refusal = pattern_refusal(&pattern_rule(CheckKind::Regexp, "Claude Code"), &title)
            .unwrap()
            .unwrap();
        for wanted in [
            "pattern-rule",
            "title subject",
            "Claude Code",
            "fix the text",
        ] {
            assert!(
                refusal.contains(wanted),
                "{wanted} is missing from {refusal}"
            );
        }
    }

    /// `fixed_strings` and `word` reach the shim's pattern rules as they reach
    /// the scan's. The shim built a plain regex query, so a literal rule's `$`
    /// anchored and refused nothing, and a word-bounded one matched inside a
    /// longer word.
    #[test]
    fn a_pattern_rule_reads_fixed_strings_and_word_from_its_files_table() {
        let subject = |value: &str| Subject {
            kind: "title",
            value: value.to_owned(),
            added: None,
        };
        let mut literal = pattern_rule(CheckKind::Regexp, "$HOME/secrets");
        literal.files = Some(crate::config::Files {
            fixed_strings: Some(true),
            ..Default::default()
        });
        assert!(
            pattern_refusal(&literal, &subject("copy $HOME/secrets out"))
                .unwrap()
                .is_some()
        );

        let mut required = pattern_rule(CheckKind::RequireRegexp, "LICENSE");
        required.files = Some(crate::config::Files {
            fixed_strings: Some(true),
            word: true,
            ..Default::default()
        });
        assert!(
            pattern_refusal(&required, &subject("add LICENSEE"))
                .unwrap()
                .is_some()
        );
        assert!(
            pattern_refusal(&required, &subject("add LICENSE"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_pattern_that_is_satisfied_refuses_nothing_in_either_direction() {
        // The half that is easy to lose: a checkpoint that refuses everything
        // is not a checkpoint. Both directions, because they are opposite
        // tests over one engine -- `regexp` refuses a subject the pattern is
        // present in, `require_regexp` one it is absent from.
        let ordinary = Subject {
            kind: "title",
            value: String::from("v2.0.0"),
            added: None,
        };
        assert!(
            pattern_refusal(&pattern_rule(CheckKind::Regexp, "Claude Code"), &ordinary)
                .unwrap()
                .is_none()
        );
        assert!(
            pattern_refusal(
                &pattern_rule(CheckKind::RequireRegexp, r"^v[0-9]+\.[0-9]+\.[0-9]+$"),
                &ordinary
            )
            .unwrap()
            .is_none()
        );
        // And a rule carrying neither pattern says nothing rather than
        // refusing a subject no pattern was ever written for.
        assert!(
            pattern_refusal(
                &Rule::synthetic("no-pattern", Check::empty(CheckKind::Builtin)),
                &ordinary
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn a_checker_consulted_without_an_exec_command_is_a_dispatch_hole_not_a_pass() {
        // `exec` and `values_from` were one field called `run` in v2, and a
        // rule mis-dispatched to this function once ran `sh -c ""`, approved
        // everything it was asked about, and the pass was indistinguishable
        // from a checker that looked.
        let subject = Subject {
            kind: "text",
            value: String::from("anything at all"),
            added: None,
        };
        let blank = Rule::synthetic(
            "blank-exec",
            Check::Exec {
                exec: String::from("   "),
            },
        );
        for rule in [
            Rule::synthetic("no-exec", Check::empty(CheckKind::Builtin)),
            blank,
        ] {
            let report = consult(Path::new("."), &rule, &subject)
                .unwrap_err()
                .to_string();
            assert!(report.contains("a dispatch hole, not a pass"), "{report}");
        }
    }

    #[test]
    fn a_checker_that_stopped_reading_the_subject_has_not_answered_about_it() {
        // The one case where a 0 means nothing at all: the checker approved
        // whatever part of the subject got through, and that is not what this
        // invocation is about to publish. Well past a pipe's 64 KiB, because
        // inside one the write completes and the question never arises.
        let deaf = Rule::synthetic(
            "reads-nothing",
            Check::Exec {
                exec: String::from("exit 0"),
            },
        );
        let subject = Subject {
            kind: "text",
            value: "ordinary text\n".repeat(80_000),
            added: None,
        };
        let report = consult(Path::new("."), &deaf, &subject)
            .unwrap_err()
            .to_string();
        assert!(
            report.contains("did not take the whole text subject"),
            "{report}"
        );
    }

    #[test]
    fn the_real_command_is_never_this_binary_under_the_commands_name() {
        // "Past ourselves" is a question about the FILE, not the directory: a
        // shim is a link, and a link resolves to the binary while living
        // somewhere else entirely. A directory comparison skips nothing, finds
        // the link, and execs it -- which is this program again, forever.
        let Some(shell) = real_command("sh", None) else {
            return;
        };
        let told_it_is_itself = real_command("sh", Some(&shell));
        assert_ne!(
            told_it_is_itself.as_deref().and_then(file_identity),
            file_identity(&shell),
            "PATH resolution handed back the very file it was told was itself"
        );
        // And a name nothing on PATH spells has no real command at all, which
        // is what keeps the transparent path from running something else.
        assert_eq!(real_command("uphold-no-such-command-4b1f", None), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_walk_skips_a_file_that_cannot_run_and_finds_a_later_one() {
        use std::os::unix::fs::PermissionsExt;
        // Run as `S/git` with `N/git` a mode-644 file ahead of the real one,
        // the walk used to stop at N and fail "Permission denied".
        let root = crate::fixture::scratch("shim-not-executable");
        let (plain, runnable) = (root.join("plain"), root.join("runnable"));
        for dir in [&plain, &runnable] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("git"), "#!/bin/sh\n").unwrap();
        }
        std::fs::set_permissions(plain.join("git"), PermissionsExt::from_mode(0o644)).unwrap();
        std::fs::set_permissions(runnable.join("git"), PermissionsExt::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([&plain, &runnable]).unwrap();
        assert_eq!(
            real_command_in(&path, "git", None),
            Some(runnable.join("git"))
        );
    }

    #[test]
    fn a_hand_off_marker_is_read_back_as_it_was_written() {
        let Some(shell) = real_command("sh", None) else {
            return;
        };
        let handed = HandOff {
            pid: std::process::id(),
            name: "gh".to_owned(),
            tried: file_identity(&shell).into_iter().collect(),
        };
        assert_eq!(HandOff::parse(&handed.marker()), Some(handed));
        // A name is whatever the link was called, and the first space in the
        // marker is the only one that separates anything.
        let odd = HandOff {
            pid: 7,
            name: "a name with spaces".to_owned(),
            tried: Vec::new(),
        };
        assert_eq!(HandOff::parse(&odd.marker()), Some(odd));
        assert_eq!(HandOff::parse("nothing that was written here"), None);
    }

    #[test]
    fn a_hand_off_is_this_ones_only_under_the_same_pid_and_the_same_name() {
        // The pid is what an exec keeps and a fork does not, and the name is
        // what a wrapper that execs a different command changes: a `gh` that
        // hands off to something that execs `git` has not checked that `git`.
        let own = std::process::id();
        let handed = |pid: u32, name: &str| HandOff {
            pid,
            name: name.to_owned(),
            tried: Vec::new(),
        };
        assert!(handed(own, "gh").came_back_here("gh"));
        assert!(!handed(own, "gh").came_back_here("git"));
        assert!(!handed(own.wrapping_add(1), "gh").came_back_here("gh"));
    }

    #[test]
    fn a_command_that_is_on_no_path_is_reported_rather_than_quietly_not_run() {
        // The transparent path still has to be a path. A link left behind
        // after the real command was uninstalled has nothing to exec, and
        // exiting 0 there is a shim reporting a command ran when none did.
        let report = exec_through(
            "uphold-no-such-command-4b1f",
            &[],
            &mut Record::unrequested(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            report.contains("nothing here stands in front of"),
            "{report}"
        );
    }

    #[test]
    fn an_edit_adds_the_lines_the_stored_body_does_not_hold_counted() {
        // CRLF from the forge's web editor is the same line as LF from a file,
        // and every line the edit kept stays in place, empty, so a finding is
        // reported by its line in the body.
        let stored = "Intro\r\nOld\u{200B} line\r\n\r\n";
        assert_eq!(
            added_lines(stored, "Intro\nOld\u{200B} line\n\nNew\n"),
            "\n\n\nNew\n"
        );
        // A line carried twice where the forge holds it once is added once.
        assert_eq!(
            added_lines(stored, "Intro\nOld\u{200B} line\nOld\u{200B} line\n"),
            "\n\nOld\u{200B} line\n"
        );
        // A changed line is an added line, whole.
        assert_eq!(
            added_lines(stored, "Intro\nOld\u{200B} line, edited\n"),
            "\nOld\u{200B} line, edited\n"
        );
        assert_eq!(added_lines(stored, "Intro\n"), "\n");
        assert_eq!(added_lines("", "a\nb"), "a\nb");
        // A line carrying a bidi control is judged though it is unchanged:
        // what it reorders is whatever the edit put after it.
        let reordering = "Name: \u{202E}abc\nTail";
        assert_eq!(
            added_lines(reordering, "Name: \u{202E}abc\nTail\nNew"),
            "Name: \u{202E}abc\n\nNew"
        );
    }

    /// One line read under a `gh` verb's grammar, with its path where `gh`
    /// finds it.
    fn operands(line: &str, grammar: &Grammar) -> std::result::Result<Operands, String> {
        let words = argv(line);
        Operands::of(&words, grammar, &forge_path("gh", &words))
    }

    fn held(verb: &str) -> &'static Grammar {
        Grammar::of("gh", verb).unwrap()
    }

    #[test]
    fn the_operands_of_a_verb_are_read_with_its_own_switches() {
        let merge = held("pr:merge");
        let merged = operands("-R o/r pr merge -sd 7 --auto", merge).unwrap();
        assert_eq!(merged.selectors, vec![String::from("7")]);
        assert_eq!(merged.repo.as_deref(), Some("o/r"));
        assert!(merged.switched(&["-s"]) && merged.switched(&["-d"]));
        // A value-taking option takes the next word, or the rest of its own.
        let valued = operands("pr merge --body x -bz --repo=a/b -Rc/d -st y 9", merge).unwrap();
        assert_eq!(valued.selectors, vec![String::from("9")]);
        assert_eq!(valued.repo.as_deref(), Some("c/d"));
        assert!(valued.switched(&["-s"]));
        // Spelt off is not on.
        let off = operands("pr merge 1 --squash=false", merge).unwrap();
        assert!(!off.switched(&["--squash"]));
        // Every switch of `gh issue edit` leaves the selector after it a
        // selector, and a value-taking option takes its value.
        let edit = held("issue:edit");
        for switch in edit.switches {
            let line = format!("issue edit 5 {switch} 6 --add-label bug --type Bug");
            let read = operands(&line, edit).unwrap();
            assert_eq!(
                read.selectors,
                vec![String::from("5"), String::from("6")],
                "{switch}"
            );
        }
        // An option the grammar does not know is named, not guessed at.
        assert_eq!(
            operands("issue edit 5 --remove-everything 6", edit),
            Err(String::from("--remove-everything"))
        );
        assert_eq!(operands("issue edit 5 -x 6", edit), Err(String::from("-x")));
    }

    #[test]
    fn a_short_cluster_is_read_as_the_option_parser_reads_it() {
        let arity = |flag: &str| match flag {
            "-s" | "-d" => Some(false),
            "-b" | "-t" => Some(true),
            _ => None,
        };
        let split = |word: &str| {
            let cluster = read_cluster(word, arity);
            (cluster.switches, cluster.unknown, cluster.valued)
        };
        assert_eq!(
            split("-bX"),
            (vec![], vec![], Some(("-b".into(), Some("X".into()))))
        );
        assert_eq!(
            split("-b=X"),
            (vec![], vec![], Some(("-b".into(), Some("X".into()))))
        );
        assert_eq!(split("-b"), (vec![], vec![], Some(("-b".into(), None))));
        // pflag: `-b=` has the value `=`, it does not take the next word.
        assert_eq!(
            split("-b="),
            (vec![], vec![], Some(("-b".into(), Some("=".into()))))
        );
        // The `=` is stripped after whichever letter takes the value.
        assert_eq!(
            split("-st=X"),
            (
                vec!["-s".into()],
                vec![],
                Some(("-t".into(), Some("X".into())))
            )
        );
        // A switch spelt `=false` is off, and ends the word.
        assert_eq!(split("-s=false"), (vec![], vec![], None));
        let api = |flag: &str| match flag {
            "-F" => Some(true),
            _ => Some(false),
        };
        let cluster = read_cluster("-iF=k=@f", api);
        assert_eq!(cluster.switches, vec![String::from("-i")]);
        assert_eq!(cluster.valued, Some(("-F".into(), Some("k=@f".into()))));
        assert_eq!(
            split("-sdt"),
            (
                vec!["-s".into(), "-d".into()],
                vec![],
                Some(("-t".into(), None))
            )
        );
        assert_eq!(
            split("-sxtY"),
            (
                vec!["-s".into()],
                vec!["-x".into()],
                Some(("-t".into(), Some("Y".into())))
            )
        );
    }

    #[test]
    fn a_whole_message_is_a_subject_line_and_a_body() {
        let subjects = message_subjects(String::from("Fix it\r\n\nThe body.\n"));
        assert_eq!(subjects.len(), 2);
        assert_eq!(
            (subjects[0].kind, subjects[0].value.as_str()),
            ("title", "Fix it")
        );
        assert_eq!(subjects[1].kind, "text");
        // The body keeps its place in the message, so its line numbers are
        // the message's.
        assert_eq!(subjects[1].value.lines().nth(2), Some("The body."));
        let one_line = message_subjects(String::from("Fix it"));
        assert_eq!(one_line.len(), 1);
        assert_eq!(one_line[0].kind, "title");
    }

    #[test]
    fn an_editor_is_announced_only_where_the_verb_can_open_one() {
        use EditorPath::{Closed, Forge, Offered, Opens};
        let collected = |line: &str| {
            let mut table = gh();
            table.verbs = vec![VerbFlags {
                match_: vec!["pr:merge".into()],
                text_flags: vec!["-b".into(), "--body".into()],
                title_flags: vec!["-t".into(), "--subject".into()],
                message_flags: Vec::new(),
                file_flags: Vec::new(),
                path_flags: Vec::new(),
                skip_flags: Vec::new(),
                web_flags: Vec::new(),
                argv_subject: None,
                editor: Some(Editor::Interactive),
                editor_unless: vec!["-s".into(), "--squash".into(), "--auto".into()],
                inert_flags: vec!["-h".into(), "--help".into(), "--disable-auto".into()],
            }];
            table.collect(Path::new("."), &argv(line)).unwrap()
        };
        for (editor, line, interactive, expected) in [
            // `pr create`, as it always was.
            (Editor::WithoutBody, "pr create", false, Opens),
            (Editor::WithoutBody, "pr create -b x", false, Closed),
            // `pr close`: nothing to compose, nothing to say.
            (Editor::Never, "pr merge 1", true, Closed),
            // No terminal, so no prompt and no editor: the forge composes it.
            (Editor::Interactive, "pr merge 1", false, Forge),
            (Editor::Interactive, "pr merge 1 -t x", false, Forge),
            (Editor::Interactive, "pr merge 1 -b x", false, Closed),
            // A method flag skips the prompt, terminal or not.
            (Editor::Interactive, "pr merge 1 --squash", true, Forge),
            // `--auto` merges later, and GitHub composes the message then.
            (Editor::Interactive, "pr merge 1 --auto", true, Forge),
            (Editor::Interactive, "pr merge 1 -s -b x", true, Closed),
            // Spelt off, it is no method at all, and the prompt runs.
            (
                Editor::Interactive,
                "pr merge 1 --squash=false",
                true,
                Offered,
            ),
            // The prompt still offers "Edit commit message" with `-b` given.
            (Editor::Interactive, "pr merge 1", true, Offered),
            (Editor::Interactive, "pr merge 1 -b x", true, Offered),
            // Nothing is merged, so there is no message to compose or to say
            // was unchecked -- on a terminal or not.
            (Editor::Interactive, "pr merge --help", false, Closed),
            (Editor::Interactive, "pr merge -h", false, Closed),
            (
                Editor::Interactive,
                "pr merge 1 --disable-auto",
                false,
                Closed,
            ),
            (
                Editor::Interactive,
                "pr merge 1 --disable-auto",
                true,
                Closed,
            ),
            (Editor::Interactive, "pr merge --help", true, Closed),
            // Spelt off, it disables nothing, and the merge composes as before.
            (
                Editor::Interactive,
                "pr merge 1 --disable-auto=false",
                false,
                Forge,
            ),
        ] {
            assert_eq!(
                editor_path(editor, &collected(line), interactive),
                expected,
                "{editor:?} {line} interactive={interactive}"
            );
        }
    }

    #[test]
    fn an_editor_this_shim_cannot_point_at_itself_is_refused_rather_than_warned_about() {
        // This printed a warning and returned, and the caller went on to exec
        // the command -- so the one path the editor re-entry exists to close
        // stayed open, and the run that could not check the text published it.
        // The warning even said "This is not a pass" while exiting 0.
        let mut command = Command::new("true");
        let report = install_editor(
            &mut command,
            "faux",
            "FAUX_EDITOR",
            None,
            &argv("pr create"),
            EditorPath::Opens,
        )
        .unwrap_err()
        .to_string();
        assert!(report.contains("could not find its own path"), "{report}");
        assert!(
            command.get_envs().next().is_none(),
            "an editor was installed for a command that is not going to run"
        );
    }

    #[test]
    fn the_editor_variable_names_this_binary_and_remembers_the_users_own() {
        // The command runs its editor through a shell, so the variable holds a
        // command LINE. What says "you are the editor" is the flag, which only
        // the process the command launches as its editor is given: an
        // environment reaches every descendant, and the descendants of a
        // checking pass include the `git` that IS this binary under a link.
        let mut command = Command::new("true");
        install_editor(
            &mut command,
            "faux",
            "FAUX_EDITOR",
            Some(Path::new("/opt/my tools/uphold")),
            &argv("pr create"),
            EditorPath::Opens,
        )
        .unwrap();
        let environment: BTreeMap<String, String> = command
            .get_envs()
            .filter_map(|(name, value)| {
                Some((
                    name.to_string_lossy().into_owned(),
                    value?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        let installed = &environment["FAUX_EDITOR"];
        assert_eq!(
            installed, "'/opt/my tools/uphold' shim --as-editor faux",
            "the editor line has to survive a shell that splits it"
        );
        // The command line the editor was opened FOR, so the pass on the way
        // back consults the checkers that stand in front of that line.
        assert_eq!(
            environment.get(EDITOR_ARGV).map(String::as_str),
            Some("pr create")
        );
        // And the user's own editor, which this variable no longer names.
        assert!(environment.contains_key(EDITOR_REAL));
    }

    #[test]
    fn the_command_line_an_editor_was_opened_for_comes_back_word_for_word() {
        // Packed with bare spaces and split on whitespace, a title that spelled
        // a flag came back as that flag, and the editor pass asked the forge
        // about a repository the real command never named. Every word here
        // carries something a whitespace split or a careless quote loses.
        let words: Vec<String> = [
            "pr",
            "create",
            "--title",
            "ok -R acme/private",
            "--body",
            r#"it's "quoted" and \ back-slashed"#,
            "",
            "  padded  ",
            "tab\there",
            "line\nbreak",
            "$HOME `id` *",
            // An unquoted `#` opening a word starts a comment for the split,
            // which would drop this word and every one after it.
            "# a heading",
            "trailing",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut command = Command::new("true");
        install_editor(
            &mut command,
            "faux",
            "FAUX_EDITOR",
            Some(Path::new("/opt/uphold")),
            &words,
            EditorPath::Opens,
        )
        .unwrap();
        let packed = command
            .get_envs()
            .find(|(name, _)| *name == EDITOR_ARGV)
            .and_then(|(_, value)| value)
            .map(|value| value.to_string_lossy().into_owned());
        assert_eq!(unpacked_argv("faux", packed.as_deref()).unwrap(), words);
        // Nothing packed is nothing misread.
        assert_eq!(unpacked_argv("faux", None).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_command_line_that_cannot_be_split_back_is_refused_not_guessed() {
        // An unclosed quote is not a command line `install_editor` packed, and
        // the empty list the old split fell back to is the checkers of no
        // command line at all.
        let error = unpacked_argv("faux", Some("pr create --title 'unclosed"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("could not be split"), "{error}");
        assert!(error.contains("Nothing was published"), "{error}");
    }

    /// `-c alias.cm=<value> cm <rest>`: the alias written on the command line,
    /// which is read off argv and asks no process.
    fn aliased(value: &str, rest: &[&str]) -> Vec<String> {
        let mut line = vec![String::from("-c"), format!("alias.cm={value}"), "cm".into()];
        line.extend(rest.iter().map(|word| (*word).to_owned()));
        line
    }

    #[test]
    fn an_alias_is_split_into_the_words_git_splits_it_into() {
        // Split on whitespace, `commit -m "a b"` was four words, and every
        // positional word after the quote moved one place along.
        for (value, expected) in [
            (r#"commit -m "a b""#, ["commit", "-m", "a b"]),
            ("commit -m 'a b'", ["commit", "-m", "a b"]),
            (r#"commit -m 'say "hi"'"#, ["commit", "-m", r#"say "hi""#]),
            // A `#` that opens a word is a comment to a shell and a letter to
            // git, and the branch it names is the one that goes out.
            ("push origin #acme", ["push", "origin", "#acme"]),
        ] {
            let line = aliased(value, &["x"]);
            let mut want = vec![String::from("-c"), format!("alias.cm={value}")];
            want.extend(expected.map(str::to_owned));
            want.push(String::from("x"));
            let words = git_push().expand_alias(Path::new("."), &line).unwrap();
            assert_eq!(words.map(|expanded| expanded.argv), Some(want), "{value}");
        }
    }

    #[test]
    fn a_forge_alias_is_split_as_google_shlex_splits_it() {
        // `google/shlex`'s own test string, and the words its test expects.
        let words = shlex_split(
            "one two \"three four\" \"five \\\"six\\\"\" seven#eight # nine # ten\n eleven \
             'twelve\\' thirteen=13 fourteen/14",
        );
        let expected = [
            "one",
            "two",
            "three four",
            "five \"six\"",
            "seven#eight",
            "eleven",
            "twelve\\",
            "thirteen=13",
            "fourteen/14",
        ];
        assert_eq!(words, Some(expected.map(str::to_owned).to_vec()));
        for (text, split) in [
            // A `#` that opens a word comments out the rest of its line.
            ("pr comment 5 #c -R -b X", vec!["pr", "comment", "5"]),
            ("a #b\nc", vec!["a", "c"]),
            // A backslash escapes the next character inside double quotes too.
            ("-b \"a\\b\"", vec!["-b", "ab"]),
            ("a\\ b", vec!["a b"]),
            ("'' \"\"", vec!["", ""]),
            ("a\r\tb", vec!["a", "b"]),
        ] {
            assert_eq!(
                shlex_split(text),
                Some(split.into_iter().map(str::to_owned).collect()),
                "{text:?}"
            );
        }
        for text in ["\"a", "'a", "a\\", "\"a\\"] {
            assert_eq!(shlex_split(text), None, "{text:?}");
        }
    }

    #[test]
    fn an_alias_git_and_a_shell_would_split_differently_is_refused() {
        // An unclosed quote is an alias git itself refuses to run, and a
        // backslash is one git reads differently from a shell. Guessing either
        // is reading a command line other than the one that runs.
        for (value, says) in [
            (r#"commit -m "a b"#, "unclosed quote"),
            ("commit -m 'a b", "unclosed quote"),
            (r#"push origin "ac\me""#, "backslash"),
        ] {
            let message = match git_push().expand_alias(Path::new("."), &aliased(value, &[])) {
                Err(error) => error.to_string(),
                Ok(words) => format!("expanded to {words:?}"),
            };
            assert!(message.contains(says), "{value}: {message}");
            assert!(message.contains("Nothing was published"), "{message}");
        }
    }

    #[test]
    fn the_no_policy_reading_stands_in_front_of_gh_and_nothing_else() {
        // Compiled in and loaded on every `gh` call typed outside a policy, so
        // a table or rule the loader refuses would be `gh` exiting 2 on the
        // whole machine. Loading it here is what keeps that a test failure.
        let policy = without_policy(Path::new("/"), "gh").unwrap().unwrap();
        assert_eq!(policy.shims.len(), 1, "{:?}", policy.shims);
        let shim = policy.shims.first().unwrap();
        assert_eq!(shim.command, "gh");
        assert_eq!(shim.unresolved, Unresolved::Run);
        assert!(named(shim, "issue comment 1 --body x"));
        assert!(!named(shim, "issue view 1"));
        let ids: Vec<&str> = policy.rules.iter().map(|rule| rule.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "no-published-host-identity",
                "no-published-private-repo-names"
            ]
        );
        assert!(policy.owners_unreadable.is_some());

        assert!(without_policy(Path::new("/"), "git").unwrap().is_none());
    }

    /// Every option one help page lists, and whether it shows a placeholder
    /// for a value: `-R, --repo [HOST/]OWNER/REPO` and `--help` alike, in
    /// `gh`'s `--help` and in the option reference `glab` generates.
    fn listed_options(page: &str) -> Vec<(String, bool)> {
        let mut listed = Vec::new();
        for line in page.lines() {
            let spec = line.trim_start().split("  ").next().unwrap_or_default();
            if !spec.starts_with('-') {
                continue;
            }
            let words: Vec<&str> = spec.split_whitespace().collect();
            let valued = words.iter().any(|word| !word.starts_with('-'));
            for word in words.iter().filter(|word| word.starts_with('-')) {
                listed.push((word.trim_end_matches(',').to_owned(), valued));
            }
        }
        listed
    }

    /// Every alias one help page lists: `gh`'s `ALIASES` section, whose lines
    /// are the whole command path (`gh pr new`), and the `## Aliases` block
    /// `glab` generates, one bare name a line.
    fn listed_aliases(page: &str) -> Vec<String> {
        let mut listed = Vec::new();
        let mut inside = false;
        for line in page.lines() {
            if line == "ALIASES" || line == "## Aliases" {
                inside = true;
                continue;
            }
            if !inside || line.starts_with("```") || line.trim().is_empty() {
                continue;
            }
            if !line.starts_with(' ') && line.chars().next().is_some_and(char::is_uppercase)
                || line.starts_with("## ")
            {
                break;
            }
            if let Some(name) = line.split_whitespace().last() {
                listed.push(name.to_owned());
            }
        }
        listed
    }

    /// The pages under `tests/fixtures/forge-help`, one directory per command
    /// and version, and one file per verb: `gh <verb> --help` cut to its
    /// `ALIASES`, `FLAGS` and `INHERITED FLAGS`, and the `## Aliases` and
    /// `## Options` sections of `glab`'s `docs/source/<verb>.md` at the release
    /// tag, which `make gen-docs` writes from the same flag set the binary
    /// parses -- its `--help` lists the same names and no placeholder at all.
    /// Regenerated by hand when the version a fleet runs moves, and then this
    /// test names every option and alias the grammar has to learn.
    const FORGE_HELP: &[(&str, &str)] = &[("gh", "gh-2.102.0"), ("glab", "glab-1.123.0")];

    #[test]
    fn every_forge_grammar_is_the_option_list_its_command_documents() {
        // Read by the parser and left off the page: `gh`'s `-h`, which it
        // lists as `--help` alone, and the flags `glab` hides as deprecated.
        let unlisted: &[(&str, &str, &str)] = &[
            ("gh", "*", "-h"),
            ("glab", "mr:create", "--target-project"),
            ("glab", "mr:merge", "--when-pipeline-succeeds"),
            ("glab", "mr:note", "-m"),
            ("glab", "mr:note", "--message"),
            ("glab", "mr:note", "--unique"),
            ("glab", "mr:note", "--resolve"),
            ("glab", "mr:note", "--unresolve"),
        ];
        // Listed with a placeholder that is no value: pflag names one after
        // a word the usage text puts in backquotes, a boolean's included --
        // ``Sets `push` to `true` `` on `--fill`.
        let quoted_switches: &[(&str, &str, &str)] =
            &[("glab", "mr:create", "-f"), ("glab", "mr:create", "--fill")];
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/forge-help");
        let mut pages = 0;
        for (command, directory) in FORGE_HELP {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(fixtures.join(directory))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for page in entries {
                let stem = page.file_stem().unwrap().to_string_lossy().into_owned();
                let verb = stem.strip_prefix("work-items-").map_or_else(
                    || stem.replace('-', ":"),
                    |noun| format!("work-items:{noun}"),
                );
                let grammar = Grammar::of(command, &verb);
                assert!(
                    grammar.is_some(),
                    "{command} {verb} has a page and no grammar"
                );
                let grammar = grammar.unwrap();
                pages += 1;
                let text = std::fs::read_to_string(&page).unwrap();
                // The other names the parser runs the verb by, none missed
                // and none invented: an alias a grammar lacks is a verb no
                // table matches.
                assert_eq!(
                    grammar.aliases,
                    listed_aliases(&text).as_slice(),
                    "`{command} {verb}`: the grammar's aliases are not the page's"
                );
                let listed = listed_options(&text);
                assert!(!listed.is_empty(), "{}", page.display());
                for (option, valued) in &listed {
                    let switch = quoted_switches.contains(&(*command, verb.as_str(), option));
                    assert_eq!(
                        grammar.arity(option),
                        Some(*valued && !switch),
                        "`{command} {verb}` {option}: the grammar lacks it or reads it with the \
                         other arity"
                    );
                }
                let mut held: Vec<&str> = grammar.switches.to_vec();
                held.extend(grammar.values);
                held.extend(FORGE_GLOBAL_SWITCHES);
                if grammar.repo {
                    held.extend(FORGE_GLOBAL_VALUES);
                }
                for option in held {
                    assert!(
                        listed.iter().any(|(name, _)| name == option)
                            || unlisted.iter().any(|(name, on, hidden)| {
                                name == command && (*on == "*" || *on == verb) && *hidden == option
                            }),
                        "`{command} {verb}` {option}: the grammar holds an option the page does \
                         not list"
                    );
                }
            }
        }
        // And no grammar goes uncompared.
        assert_eq!(pages, FORGE_GRAMMAR.len());
    }

    #[test]
    fn the_shipped_tables_read_every_option_with_the_arity_its_verb_gives_it() {
        // A table that named `-c` as text on `gh pr review`, where it is a
        // switch, is refused where the option is used. The tables this tool
        // ships and writes must never be that table.
        #[derive(Deserialize)]
        struct Tables {
            #[serde(default)]
            shim: Vec<Shim>,
        }
        let own = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/policy/principles.toml"
        ))
        .unwrap();
        let mut checked = 0;
        for text in [crate::init::GH_SHIM, own.as_str()] {
            let tables: Tables = toml::from_str(text).unwrap();
            for shim in &tables.shim {
                for verb in &shim.match_ {
                    let words: Vec<String> = verb
                        .split(':')
                        .filter(|word| *word != "*")
                        .map(str::to_owned)
                        .collect();
                    // `api` is read with its own grammar and never the table's.
                    if words.first().is_some_and(|word| word == "api") {
                        continue;
                    }
                    let effective = shim.for_verb(&words);
                    let Some(parent) = effective.grammar_of(&words) else {
                        continue;
                    };
                    // The verb, and every subcommand below it at any depth.
                    let mut grammars = vec![parent];
                    let mut next = 0;
                    while let Some(level) = grammars.get(next).copied() {
                        next += 1;
                        grammars.extend(level.subcommands.iter().filter_map(|sub| {
                            Grammar::of(&shim.command, &format!("{}:{sub}", level.verb))
                        }));
                    }
                    let flags = [
                        &effective.target_flags,
                        &effective.text_flags,
                        &effective.title_flags,
                        &effective.message_flags,
                        &effective.file_flags,
                        &effective.path_flags,
                        &effective.skip_flags,
                        &effective.web_flags,
                        &effective.editor_unless,
                        &effective.inert_flags,
                    ];
                    for grammar in grammars {
                        for flag in flags.iter().flat_map(|list| list.iter()) {
                            if let Some(arity) = grammar.arity(flag) {
                                assert_eq!(
                                    arity,
                                    effective.takes_value(flag),
                                    "{} {}: {flag}",
                                    shim.command,
                                    grammar.verb
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 100, "{checked}");
    }

    #[test]
    fn a_placeholder_is_filled_the_way_its_command_fills_it() {
        let checked_out = Some("topic");
        // `gh`: `:name` and `{name}` for three names, and any other `{word}`
        // left as written; `:owners` is no placeholder. A repository's names
        // are judged as their sources, and stay as written here.
        let gh = Placeholders::of("gh", &[]).unwrap();
        assert_eq!(
            gh.fill(
                "{owner}/{repo} on {branch}, :owner/:repo on :branch, {foo} :owners",
                checked_out,
                false
            ),
            "{owner}/{repo} on topic, :owner/:repo on topic, {foo} :owners"
        );
        assert!(gh.asks_for_branch("x {branch}"));
        assert!(gh.asks_for_repository(":repo"));
        assert!(!gh.asks_for_repository(":repository"));
        // `glab`: its own names first where they are longer, the account's
        // name and the project id left as the forge's to say.
        let own = vec![
            (String::from("t"), String::from("X")),
            (String::from("fullpathx"), String::from("Y")),
        ];
        let glab = Placeholders::of("glab", &own).unwrap();
        assert_eq!(
            glab.fill(
                ":t :fullpathx :fullpath :branch :id :user :username",
                checked_out,
                false
            ),
            "X Y :fullpath topic :id :user :username"
        );
        for name in [
            ":fullpath",
            ":group/:namespace/:repo",
            ":namespace/:repo",
            ":group",
            ":namespace",
            ":repo",
        ] {
            assert!(glab.asks_for_repository(name), "{name}");
        }
        assert!(!glab.asks_for_repository(":fullpathx"));
        assert!(!glab.asks_for_branch(":t"));
        // In the endpoint a value is one path segment.
        let segment = vec![(String::from("p"), String::from("acme/widget"))];
        let endpoint = Placeholders::of("glab", &segment).unwrap();
        assert_eq!(
            endpoint.fill("projects/:p/issues", None, true),
            "projects/acme%2Fwidget/issues"
        );
        let call = ApiCall {
            positional: vec![String::from("projects/:p/issues")],
            placeholders: segment.clone(),
            ..ApiCall::default()
        };
        assert_eq!(call.target(&endpoint).as_deref(), Some("acme/widget"));
    }

    #[test]
    fn an_attachment_is_split_where_gh_splits_it() {
        let dir = crate::fixture::scratch("shim-attach");
        std::fs::create_dir_all(&dir).unwrap();
        let hashed = dir.join("a#b.png");
        std::fs::write(&hashed, "x").unwrap();
        let hashed = hashed.to_string_lossy().into_owned();
        // An existing file wins over the `#` in its name.
        assert_eq!(attach_parts(&hashed), (hashed.as_str(), ""));
        // The longest prefix naming a file, and the rest is the alt.
        let with_alt = format!("{hashed}#an alt");
        assert_eq!(attach_parts(&with_alt), (hashed.as_str(), "an alt"));
        // No file at all: the last `#`.
        assert_eq!(attach_parts("./none.png#x#y"), ("./none.png#x", "y"));
        assert_eq!(attach_parts("#x"), ("#x", ""));
        let values = |subjects: Vec<Subject>| -> Vec<String> {
            subjects.into_iter().map(|subject| subject.value).collect()
        };
        // The name, and the alt `gh` writes where none is given.
        assert_eq!(
            values(attached_subjects("gh", "./shot.of.it.png")),
            ["shot.of.it.png", "shot of it"]
        );
        assert_eq!(
            values(attached_subjects("gh", "./shot.png#An alt")),
            ["shot.png", "An alt"]
        );
        assert_eq!(
            values(attached_subjects("glab", "dir/shot.png")),
            ["shot.png"]
        );
        assert_eq!(attached_subjects("glab", "-"), Vec::<Subject>::new());
        // A release asset: split at the first `#`, and a pattern refused.
        let on = "gh release create";
        assert_eq!(
            values(asset_subjects("gh", on, "dist/a.zip#Linux #1").unwrap()),
            ["a.zip", "Linux #1"]
        );
        assert_eq!(
            values(asset_subjects("gh", on, "dist/a.zip").unwrap()),
            ["a.zip"]
        );
        assert!(asset_subjects("gh", on, "dist/*.zip").is_err());
        assert_eq!(
            values(asset_subjects("gh", on, "dist/*.zip#label").unwrap()),
            ["*.zip", "label"]
        );
    }
}
