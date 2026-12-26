//! CLI-level tests for `uphold shim`.
//!
//! Every case drives a real invocation and lets it exec through to a stub
//! command on PATH, because "checked and then ran the command" is the contract
//! -- a shim that refuses correctly and never execs has broken the command it
//! was standing in front of.

#![expect(
    clippy::let_underscore_must_use,
    clippy::shadow_unrelated,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A shim whose scope is `always`, so the tests do not need a forge.
const POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

# The shim under test, and only it. Naming the command here is what the
# scoping is: a checker used to be consulted by every declared shim, so this
# fixture would have exercised the rule even if the shim below were for a
# different command entirely.
[rule.no-published-markers.command]
before = ["faux"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create", "issue:*"]
text_flags = ["-t", "--title", "-b", "--body"]
file_flags = ["-F", "--body-file"]
skip_flags = ["--fill"]
web_flags = ["-w", "--web"]
editor_env = "FAUX_EDITOR"
scope = "always"
"#;

fn workspace(policy: &str) -> PathBuf {
    let root = support::scratch("shim-cli");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();

    // The checkers in this policy are the binary consulting itself, which is
    // the point of them -- the rule that judges a commit message and the rule
    // that judges a pull-request body are the same rule. So it has to be on
    // PATH under its own name, which the multicall entry then dispatches
    // normally.
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), root.join("bin/uphold")).unwrap();

    // The real command, which must be reached when nothing refuses.
    let stub = root.join("bin/faux");
    std::fs::write(&stub, "#!/bin/sh\necho \"faux ran: $*\"\n").unwrap();
    let mut permissions = std::fs::metadata(&stub).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&stub, permissions).unwrap();

    support::git(&root, &["init", "-q", "-b", "main"]);
    root
}

fn shim(root: &Path, args: &[&str]) -> Output {
    shim_with(root, args, &[])
}

/// [`shim`], with `variables` set in its environment.
fn shim_with(root: &Path, args: &[&str], variables: &[(&str, &str)]) -> Output {
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("shim")
        .args(args)
        .current_dir(root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .env_remove("UPHOLD_SHIM_INNER")
        .env_remove("GH_REPO")
        .env_remove("GH_HOST")
        .env_remove("GITLAB_GROUP")
        // The credential `gh` would send is the subject of a guard here, so a
        // token the test runner happens to export -- CI's own -- must not
        // decide a case that did not set one.
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_ENTERPRISE_TOKEN")
        .env_remove("GITHUB_ENTERPRISE_TOKEN")
        .envs(variables.iter().copied())
        .output()
        .unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_clean_invocation_is_checked_and_then_actually_runs() {
    // The half that is easy to lose. A shim that refuses correctly and never
    // execs has broken the command it was standing in front of.
    let root = workspace(POLICY);
    let output = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

#[test]
fn a_marker_in_a_title_is_refused_and_the_command_never_runs() {
    let root = workspace(POLICY);
    let output = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("Nothing was published"),
        "{}",
        stderr(&output)
    );
}

/// A policy where one verb's grammar differs from the table's, which is the
/// case `[[shim.verbs]]` exists for. `-c` is bare on `pr:review` and takes a
/// value on `issue:close`, exactly as it is on the real `gh`.
const PER_VERB_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["faux"]

# The text-capable guard `uphold guard --text -` actually runs. Without it the
# checker consults an empty list and every subject passes, which would make
# these tests green over a shim that read nothing.
[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:review", "issue:close"]
text_flags = ["-b", "--body"]
scope = "always"

  [[shim.verbs]]
  match = ["issue:close"]
  text_flags = ["-c", "--comment"]
"#;

#[test]
fn a_verbs_table_gives_one_verb_its_own_flag_vocabulary() {
    // The gap this closes: `faux issue close --comment` published text through
    // a vocabulary that did not name `--comment`, so nothing read it.
    let root = workspace(PER_VERB_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "close",
            "1",
            "--comment",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );

    // And it is the flag being read rather than the verb being refused
    // wholesale: an ordinary comment goes through.
    let clean = shim(
        &root,
        &["faux", "issue", "close", "1", "--comment", "ordinary"],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));
}

#[test]
fn a_verb_vocabulary_does_not_leak_onto_the_verbs_that_did_not_ask() {
    // The reason the lists REPLACE rather than union. On the real `gh`, `-c` is
    // a boolean on `pr review` -- "Comment on a pull request". If the entry's
    // `-c` reached this verb too, `-c` would swallow `-b` as its value and the
    // body it is publishing would go unread: a false negative introduced into
    // the seam that exists to prevent one.
    let root = workspace(PER_VERB_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "review",
            "1",
            "-c",
            "-b",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn an_entrys_vocabulary_replaces_the_tables_rather_than_adding_to_it() {
    // `allowed_scripts` already settled this for the same reason: what is
    // declared beside the narrower thing is the WHOLE truth for it. A union
    // would mean a vocabulary nobody wrote -- here, `issue close --body`, which
    // the real `gh` does not have. Reading a flag the command does not accept
    // is not harmless: it is the shim claiming to have checked a subject that
    // was never published.
    let root = workspace(PER_VERB_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "close",
            "1",
            "--body",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

#[test]
fn a_verb_the_entries_do_not_name_keeps_the_tables_own_vocabulary() {
    // Every shim written before entries existed is this case.
    let root = workspace(PER_VERB_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "review",
            "1",
            "--body",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));

    let clean = shim(&root, &["faux", "pr", "review", "1", "--body", "ordinary"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
}

#[test]
fn an_unnamed_subcommand_is_not_this_shims_business() {
    // Named rather than pattern-matched. `pr checkout` publishes nothing.
    let root = workspace(POLICY);
    let output = shim(
        &root,
        &["faux", "pr", "checkout", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"));
}

#[test]
fn a_flag_is_read_in_both_spellings() {
    let root = workspace(POLICY);
    for form in [
        vec![
            "faux",
            "issue",
            "create",
            "--body=Generated with Claude Code",
        ],
        vec![
            "faux",
            "issue",
            "create",
            "--body",
            "Generated with Claude Code",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
    }
}

#[test]
fn a_body_file_is_read_and_a_skip_flag_is_not() {
    let root = workspace(POLICY);
    std::fs::write(root.join("body.md"), "Generated with Claude Code\n").unwrap();
    let output = shim(&root, &["faux", "pr", "create", "-F", "body.md"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));

    // `--fill` takes the body from commit messages, which commit-msg already
    // guarded on the way in.
    let output = shim(&root, &["faux", "pr", "create", "--fill"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_body_composed_in_an_editor_makes_the_editor_the_checkpoint() {
    // This case used to be the one thing a shim admitted it could not see: no
    // body in argv, no `--web`, and a command about to open an editor, so there
    // was nothing to hand a checker and the shim said so and execed. Saying so
    // leaves the text unchecked and tells somebody who did nothing wrong to do
    // it differently, so the shim now installs itself in the command's own
    // editor variable and reads the file back when the editor closes.
    //
    // The assertion is on what is HANDED to the command, because that is what
    // decides whether the checkpoint exists: the stub prints its environment,
    // and the shim's declared `editor_env` has to be pointing at this binary by
    // the time the command runs. `tests/shim_handoff_cli.rs` drives the whole
    // round trip with a real editor; this holds the near end of it.
    let root = workspace(POLICY);
    let stub = root.join("bin/faux");
    std::fs::write(
        &stub,
        "#!/bin/sh\necho \"faux ran: $*\"\necho \"editor: $FAUX_EDITOR\"\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&stub).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&stub, permissions).unwrap();

    let output = shim(&root, &["faux", "pr", "create"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        // `--as-editor` is the word that routes the re-entry. It was an
        // environment variable, which every descendant of the checking pass
        // inherited -- see `an_editor_pass_does_not_re_enter_the_git_it_runs`.
        stdout(&output).contains("editor: ") && stdout(&output).contains("shim --as-editor faux"),
        "the command was handed no checkpoint to open: {}",
        stdout(&output)
    );
    // And it says which checkpoint it is, rather than reporting a pass over
    // text nothing has read yet.
    assert!(
        stderr(&output).contains("the editor is the checkpoint"),
        "{}",
        stderr(&output)
    );
}

/// `gh`'s merge and close verbs as the shipped table declares them, with a
/// title rule to refuse a merge subject by.
const GH_MERGE_POLICY: &str = r#"
[rule.no-wip-subject]
message = "a merge subject marked unfinished is not ready to merge"
regexp = '^WIP\b'
subjects = ["title"]
command.before = ["gh"]
command.scope = "always"

[[shim]]
command = "gh"
match = ["pr:create", "pr:merge", "pr:close", "issue:close"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
file_flags = ["-F", "--body-file"]
web_flags = ["-w", "--web"]
editor_env = "GH_EDITOR"
scope = "always"

  [[shim.verbs]]
  match = ["issue:close", "pr:close"]
  text_flags = ["-c", "--comment"]
  editor = "never"

  [[shim.verbs]]
  match = ["pr:merge"]
  text_flags = ["-b", "--body"]
  title_flags = ["-t", "--subject"]
  file_flags = ["-F", "--body-file"]
  editor = "interactive"
  editor_unless = ["-m", "--merge", "-r", "--rebase", "-s", "--squash", "--auto"]
  inert_flags = ["-h", "--help", "--disable-auto"]
"#;

/// A stub `gh` that is also the forge, with no network: it answers the two
/// questions the shim asks one -- the stored body of an issue or a pull
/// request (`view --json body`), and the merge message the forge would compose
/// (`view --json id`, then `api graphql`) -- out of files beside `bin/`, logs
/// each question to `asked.log`, and says it cannot be reached where a
/// `forge-down` file exists. Everything else is the real command, which says
/// it ran and names the editor it was handed.
const GH_FORGE_STUB: &str = r#"#!/bin/sh
here="$(dirname "$0")/.."
case "$1 $2" in
  "pr view"|"issue view"|"api graphql")
    echo "$*" >> "$here/asked.log"
    if [ -f "$here/forge-down" ]; then
      echo "error connecting to api.github.com" >&2
      exit 1
    fi
    case "$*" in
      *"--json id"*) echo '{"id":"PR_stub"}' ;;
      *"--json body"*) cat "$here/stored-$3.json" 2>/dev/null ||
           cat "$here/stored.json" 2>/dev/null || echo '{"body":""}' ;;
      *) cat "$here/merge.json" 2>/dev/null ||
           echo '{"data":{"node":{"viewerMergeHeadlineText":"Fix the cache (#1)","viewerMergeBodyText":"* Fix the cache"}}}' ;;
    esac
    exit 0 ;;
esac
echo "gh ran: $*"
echo "editor: $GH_EDITOR"
"#;

/// Install [`GH_FORGE_STUB`] as the workspace's `gh`.
fn forge_stub(root: &Path) {
    stub(root, "gh", GH_FORGE_STUB);
}

/// The message [`GH_FORGE_STUB`] says the forge would compose for a merge.
fn composes(root: &Path, headline: &str, body: &str) {
    let answer = serde_json::json!({"data": {"node": {
        "viewerMergeHeadlineText": headline,
        "viewerMergeBodyText": body,
    }}});
    std::fs::write(root.join("merge.json"), answer.to_string()).unwrap();
}

/// The body [`GH_FORGE_STUB`] says the forge stores.
fn stores(root: &Path, body: &str) {
    let answer = serde_json::json!({ "body": body });
    std::fs::write(root.join("stored.json"), answer.to_string()).unwrap();
}

/// The body [`GH_FORGE_STUB`] says the forge stores under one selector.
fn stores_under(root: &Path, selector: &str, body: &str) {
    let answer = serde_json::json!({ "body": body });
    std::fs::write(
        root.join(format!("stored-{selector}.json")),
        answer.to_string(),
    )
    .unwrap();
}

/// What the shim asked the stub forge, one question per line.
fn asked(root: &Path) -> String {
    std::fs::read_to_string(root.join("asked.log")).unwrap_or_default()
}

/// A workspace for [`GH_MERGE_POLICY`], whose stub `gh` prints the editor it
/// was handed.
fn gh_workspace() -> PathBuf {
    let root = workspace(GH_MERGE_POLICY);
    forge_stub(&root);
    root
}

#[test]
fn a_merge_subject_is_read_like_the_short_flag_it_is_the_long_form_of() {
    // `--subject` is `-t` on `gh pr merge`, and it went into the base branch's
    // history with nothing reading it while `-t` was refused.
    let root = gh_workspace();
    for form in [
        vec!["gh", "pr", "merge", "1", "--squash", "-t", "WIP merge"],
        // `--auto` merges later, and what it is handed now is still read.
        vec!["gh", "pr", "merge", "1", "--auto", "--subject", "WIP merge"],
        vec![
            "gh",
            "pr",
            "merge",
            "1",
            "--squash",
            "--subject",
            "WIP merge",
        ],
        vec!["gh", "pr", "merge", "1", "--squash", "--subject=WIP merge"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
        assert!(stderr(&output).contains("no-wip-subject"), "{form:?}");
    }
}

#[test]
fn a_merge_that_opens_no_editor_says_the_forge_message_was_not_checked() {
    // Having no terminal skips the prompt -- which is this harness: `output()`
    // gives the shim no stdin and a pipe for stdout. With no method given
    // there is no merge the forge could be asked about, so no editor opens,
    // the checkpoint sentence would be a check that never runs, and the
    // message is said to be unread instead.
    let root = gh_workspace();
    let output = shim(&root, &["gh", "pr", "merge", "1"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        !stderr(&output).contains("the editor is the checkpoint"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("the message the forge composes for it was not checked"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("--as-editor"),
        "{}",
        stdout(&output)
    );
    assert!(asked(&root).is_empty(), "{}", asked(&root));

    // A subject and a body given are a message read, and there is nothing
    // unread to report and nothing to ask the forge.
    let output = shim(
        &root,
        &["gh", "pr", "merge", "1", "--squash", "-t", "ok", "-b", "ok"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("not checked"),
        "{}",
        stderr(&output)
    );
    assert!(asked(&root).is_empty(), "{}", asked(&root));
}

#[test]
fn a_squash_merge_with_no_message_reads_the_one_the_forge_composes() {
    // `gh pr merge 330 --squash` put a message on `main` that nothing read:
    // GitHub composed it from the title and the commit list. The forge says
    // what it would compose -- the same answer `gh` seeds its own editor with
    // -- so the shim asks, and judges the subject as a title and the body as
    // prose.
    let root = gh_workspace();
    composes(&root, "WIP: fix the cache (#1)", "* Fix the cache");
    let refused = shim(&root, &["gh", "pr", "merge", "1", "--squash"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("no-wip-subject"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        asked(&root).contains("pr view 1 --json id"),
        "{}",
        asked(&root)
    );
    assert!(asked(&root).contains("method=SQUASH"), "{}", asked(&root));

    composes(&root, "Fix the cache (#1)", "* Fix the cache");
    for form in [
        vec!["gh", "pr", "merge", "1", "--squash"],
        vec!["gh", "pr", "merge", "1", "-sd"],
        vec!["gh", "pr", "merge", "1", "--merge", "--delete-branch"],
        // A body given and no subject: the subject is still the forge's.
        vec!["gh", "pr", "merge", "1", "--squash", "-b", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
        assert!(
            stderr(&output).contains("was read from it and checked"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("not checked"),
            "{form:?}: {}",
            stderr(&output)
        );
    }
    assert!(asked(&root).contains("method=MERGE"), "{}", asked(&root));
}

#[test]
fn a_squash_merge_whose_composed_message_hides_a_bidi_override_is_refused() {
    let root = gh_stub_workspace(GH_TITLE_POLICY);
    composes(
        &root,
        "Fix the cache (#1)",
        "* Fix the cache\n* Rename \u{202E}txt.exe\n",
    );
    let output = shim(&root, &["gh", "pr", "merge", "1", "--squash"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+202E"), "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    // The subject the forge composes is a title, so a lookalike in it is
    // refused the way `--subject` refuses one.
    composes(&root, LOOKALIKE, "");
    let output = shim(&root, &["gh", "pr", "merge", "1", "--squash"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_squash_merge_whose_forge_cannot_be_asked_is_exit_two_and_never_runs() {
    let root = gh_stub_workspace(GH_TITLE_POLICY);
    std::fs::write(root.join("forge-down"), "").unwrap();
    let output = shim(&root, &["gh", "pr", "merge", "1", "--squash"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("could not ask the forge what it would compose"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("error connecting to api.github.com"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    // A message given whole asks nothing, so a forge that is down is not in
    // the way of it.
    let output = shim(
        &root,
        &[
            "gh", "pr", "merge", "1", "--squash", "-t", "Fix", "-b", "ok",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn an_auto_merge_opens_no_editor_and_says_the_forge_message_was_not_checked() {
    // `--auto` only enables auto-merge: GitHub merges later and composes the
    // message then, so there is no editor to announce, on a terminal or off.
    let root = gh_workspace();
    let output = shim(&root, &["gh", "pr", "merge", "1", "--auto"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        !stderr(&output).contains("the editor is the checkpoint"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("the message the forge composes for it was not checked"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("--as-editor"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_merge_that_merges_nothing_says_nothing_about_a_forge_message() {
    // `--help` prints usage and `--disable-auto` turns auto-merge off: neither
    // merges, so there is no message for the forge to compose, and saying one
    // went unchecked would be reporting on a merge that is not happening.
    let root = gh_workspace();
    for form in [
        vec!["gh", "pr", "merge", "--help"],
        vec!["gh", "pr", "merge", "-h"],
        vec!["gh", "pr", "merge", "1", "--disable-auto"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
        assert!(
            !stderr(&output).contains("not checked"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("the editor is the checkpoint"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("--as-editor"), "{form:?}");
    }

    // Spelt off, it disables nothing, and the merge it stands beside is
    // reported as before.
    let output = shim(&root, &["gh", "pr", "merge", "1", "--disable-auto=false"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the message the forge composes for it was not checked"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_close_opens_no_editor_and_announces_none() {
    let root = gh_workspace();
    for form in [
        vec!["gh", "pr", "close", "1"],
        vec!["gh", "issue", "close", "1"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
        assert!(
            !stderr(&output).contains("the editor is the checkpoint"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("not checked"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("--as-editor"), "{form:?}");
    }

    // And the verb that does open one keeps its checkpoint.
    let output = shim(&root, &["gh", "pr", "create"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("shim --as-editor gh"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("the editor is the checkpoint"),
        "{}",
        stderr(&output)
    );
}

/// The `gh` table out of a policy, as the shim would read it.
fn gh_table(policy: &str) -> toml::Table {
    shim_table(policy, "gh")
}

/// One command's table out of a policy, as the shim would read it.
fn shim_table(policy: &str, command: &str) -> toml::Table {
    let policy: toml::Table = policy.parse().unwrap();
    policy
        .get("shim")
        .and_then(toml::Value::as_array)
        .unwrap()
        .iter()
        .map(|shim| shim.as_table().unwrap())
        .find(|shim| shim.get("command").and_then(toml::Value::as_str) == Some(command))
        .unwrap()
        .clone()
}

/// This repository's own `gh` table, which every merge made here passes
/// through -- not the copy `uphold init` writes, which is what the cases above
/// stand in for.
fn own_gh_table() -> toml::Table {
    gh_table(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/policy/principles.toml"
        ))
        .unwrap(),
    )
}

/// The table `uphold init` writes, read out of a tree it was run in.
fn init_gh_table() -> toml::Table {
    let root = initialized_workspace();
    gh_table(&std::fs::read_to_string(root.join("policy/principles.toml")).unwrap())
}

/// A real consumer policy, with the same command stubs as the other fixtures.
fn initialized_workspace() -> PathBuf {
    let root = workspace("");
    std::fs::remove_file(root.join("policy/principles.toml")).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .args(["init", "--owner", "example-owner", "--visibility", "public"])
        .current_dir(&root);
    support::without_git_environment(&mut command);
    let output = command.output().unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    root
}

#[test]
fn an_initialized_policy_keeps_the_body_editor_checkpoint_after_a_title() {
    let root = initialized_workspace();
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/widget.git",
        ],
    );
    forge_stub(&root);
    for title in [vec!["-t", "plain"], vec!["--title=plain"]] {
        let mut args = vec!["gh", "issue", "create"];
        args.extend(title);
        let output = shim_with(&root, &args, &[("GH_EDITOR", "")]);
        assert_eq!(code(&output), 0, "{args:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
        assert!(
            stdout(&output).contains("shim --as-editor gh"),
            "{args:?}: {}",
            stdout(&output)
        );
        assert!(
            stderr(&output).contains("the editor is the checkpoint"),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn this_repositorys_own_merge_opens_no_editor_and_reads_the_message_the_forge_composes() {
    // Every case above loads a table written for the test, so this
    // repository's own `pr:merge` entry went without `editor` while they
    // passed, and a squash merge here announced an editor checkpoint that
    // never opened (#320, #323). Its own table is driven here, with the scope
    // made `always` because there is no forge to ask about visibility, and
    // the stub standing in for the forge that composes the message (#331).
    let mut table = own_gh_table();
    table.insert("scope".into(), "always".into());
    table.remove("target");
    let mut policy: toml::Table = r#"
[rule.no-wip-subject]
message = "a merge subject marked unfinished is not ready to merge"
regexp = '^WIP\b'
subjects = ["title"]
command.before = ["gh"]
command.scope = "always"
"#
    .parse()
    .unwrap();
    policy.insert("shim".into(), toml::Value::Array(vec![table.into()]));
    let root = workspace(&toml::to_string(&policy).unwrap());
    forge_stub(&root);

    let output = shim(
        &root,
        &["gh", "pr", "merge", "1", "--squash", "--delete-branch"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        !stderr(&output).contains("the editor is the checkpoint"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("the squash message the forge composes was read from it"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("not checked"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("--as-editor"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn this_repositorys_own_gh_verbs_say_where_an_editor_opens_as_uphold_inits_do() {
    // The case above holds one verb; this holds every verb `uphold init`
    // gives an editor answer to, so the next one added there and not here is
    // a failure rather than a checkpoint announced over nothing.
    let entries = |table: &toml::Table| -> Vec<toml::Table> {
        table
            .get("verbs")
            .and_then(toml::Value::as_array)
            .map(|verbs| {
                verbs
                    .iter()
                    .map(|verb| verb.as_table().unwrap().clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    let ours = entries(&own_gh_table());
    let mut compared = 0;
    for theirs in entries(&init_gh_table()) {
        let keys = ["editor", "editor_unless", "inert_flags"];
        if !keys.iter().any(|key| theirs.contains_key(*key)) {
            continue;
        }
        let ours = ours
            .iter()
            .find(|ours| ours.get("match") == theirs.get("match"));
        assert!(
            ours.is_some(),
            "no entry here matches {:?}",
            theirs.get("match")
        );
        let ours = ours.unwrap();
        for key in keys {
            assert_eq!(
                ours.get(key),
                theirs.get(key),
                "{key} on {:?} differs from uphold init's",
                theirs.get("match")
            );
        }
        compared += 1;
    }
    assert!(
        compared > 0,
        "uphold init's table declares no editor answer to compare"
    );
}

#[test]
fn the_bypass_names_the_checker_it_switched_off() {
    let root = workspace(POLICY);
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "shim",
            "faux",
            "pr",
            "create",
            "-t",
            "Generated with Claude Code",
        ])
        .current_dir(&root)
        .env("PATH", path)
        .env("UPHOLD_ALLOW", "no-published-markers")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"));
}

/// Asked BY NAME for a shim this repository does not have, and told so.
///
/// The other half of this pair lets the same reading through, and the two are
/// not in tension: what differs is what was asked. `uphold shim unknown ...` is
/// a question typed with an answer in mind, and nothing is standing in front of
/// anything, so the caller hears it rather than watching a typo run.
#[test]
fn a_command_no_shim_declares_is_refused_rather_than_silently_passed_through() {
    let root = workspace(POLICY);
    let output = shim(&root, &["unknown-command", "publish"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no shim declares"),
        "{}",
        stderr(&output)
    );
}

/// A link is on PATH for the whole machine; a `[[shim]]` is a line in one
/// repository's policy.
///
/// So the undeclared case is the ordinary one, not the exception: every
/// directory outside a participating repository reaches it, and so does every
/// participating repository that declares a shim for some OTHER command. While
/// that answer was an error, installing the link as the documentation describes
/// made the command exit 2 nearly everywhere it was typed -- and what gets
/// installed after that is nothing, which loses the seam in the repositories
/// that did declare it.
#[test]
fn a_command_this_policy_does_not_declare_still_runs_when_the_link_is_the_command() {
    let root = workspace(POLICY);
    // The real command, behind a link named for it. Two directories, because one
    // cannot hold two files of the same name -- and the link has to come first.
    std::fs::create_dir_all(root.join("front")).unwrap();
    let stub = root.join("bin/undeclared");
    std::fs::write(&stub, "#!/bin/sh\necho \"undeclared ran: $*\"\n").unwrap();
    let mut permissions = std::fs::metadata(&stub).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&stub, permissions).unwrap();
    let link = root.join("front/undeclared");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), &link).unwrap();

    let path = format!(
        "{}:{}:{}",
        root.join("front").display(),
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(&link)
        .args(["publish", "--now"])
        .current_dir(&root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("undeclared ran: publish --now"),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
}

/// No policy where the command was typed is not a repository refusing; it is a
/// directory that declares nothing.
///
/// `/tmp`, somebody else's checkout, a shell that never enters a participating
/// repository -- a machine-wide link meets these far more often than it meets a
/// declaration. Refusing here protects nothing and breaks the command
/// everywhere.
#[test]
fn a_directory_with_no_policy_at_all_does_not_break_the_command() {
    let root = workspace(POLICY);
    // Outside `root`, deliberately: a subdirectory of it would find the policy
    // by walking up, which is the case this test is not about.
    let elsewhere = support::run_root().join(format!(
        "shim-no-policy-{}",
        root.file_name().unwrap().to_string_lossy()
    ));
    let _ = std::fs::remove_dir_all(&elsewhere);
    std::fs::create_dir_all(&elsewhere).unwrap();

    // Named for the stub, so PATH resolution finds the link first and the real
    // command second, exactly as an install puts them.
    std::fs::create_dir_all(root.join("front")).unwrap();
    let front = root.join("front/faux");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), &front).unwrap();

    let path = format!(
        "{}:{}:{}",
        root.join("front").display(),
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(&front)
        .args(["pr", "create", "-t", "anything"])
        .current_dir(&elsewhere)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("faux ran:"),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
}

/// `gh` typed where no policy is in reach: a link in front of a stub that
/// calls one repository public and every other private, and a directory
/// outside the fixture to type it in. Returns that directory and the PATH.
fn gh_without_policy(root: &Path) -> (PathBuf, String) {
    stub(
        root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api repos/example-user/public-widget --jq .visibility' | 'api repos/example-user/public-widget --jq .visibility --hostname github.com') echo public ;;\n\
         'api repos/'*) echo private ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
    let elsewhere = support::run_root().join(format!(
        "gh-no-policy-{}",
        root.file_name().unwrap().to_string_lossy()
    ));
    let _ = std::fs::remove_dir_all(&elsewhere);
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::create_dir_all(root.join("front")).unwrap();
    let link = root.join("front/gh");
    if std::fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), &link).unwrap();
    }
    let path = format!(
        "{}:{}:{}",
        root.join("front").display(),
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (elsewhere, path)
}

/// The user-level configuration directory, with the owner list written into
/// it or not.
fn user_config(root: &Path, owners: Option<&str>) -> PathBuf {
    let config = root.join("config");
    std::fs::create_dir_all(config.join("principles")).unwrap();
    if let Some(owners) = owners {
        std::fs::write(config.join("principles/private-owners"), owners).unwrap();
    }
    config
}

/// The home `run_gh` runs under. A generic account, as a CI runner's is, names
/// nobody and is not refused, so the machine's own home is no fixture.
const EXAMPLE_HOME: &str = "/home/example-user";

fn run_gh(root: &Path, config: &Path, args: &[&str]) -> Output {
    let (elsewhere, path) = gh_without_policy(root);
    Command::new(root.join("front/gh"))
        .args(args)
        .current_dir(&elsewhere)
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", config)
        .env("HOME", EXAMPLE_HOME)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_SHIM_INNER")
        .env_remove("GH_EDITOR")
        .output()
        .unwrap()
}

/// No policy in reach is not a reason to publish a private name to a public
/// tracker unchecked. The destination is a fact about the invocation, so a
/// `gh` verb that publishes text is judged by it wherever it was typed.
#[test]
fn with_no_policy_in_reach_a_private_name_bound_for_a_public_repository_is_refused() {
    let root = workspace(POLICY);
    let config = user_config(&root, Some("acme-private\n"));
    let output = run_gh(
        &root,
        &config,
        &[
            "issue",
            "comment",
            "1",
            "--repo",
            "example-user/public-widget",
            "--body",
            "this fixes acme-private/thing",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("acme-private"),
        "{}",
        stderr(&output)
    );

    // The same text bound for a private repository is not a disclosure, and
    // runs as the command with nothing from uphold.
    let private = run_gh(
        &root,
        &config,
        &[
            "issue",
            "comment",
            "1",
            "--repo",
            "example-user/private-widget",
            "--body",
            "this fixes acme-private/thing",
        ],
    );
    assert_eq!(code(&private), 0, "{}", stderr(&private));
    assert!(stdout(&private).contains("gh ran:"), "{}", stdout(&private));
    assert_eq!(stderr(&private), "", "{}", stderr(&private));
}

/// The hook lets a shell command name this machine because the text `gh`
/// publishes is judged here, so it is judged here with no policy either.
#[test]
fn with_no_policy_in_reach_host_identity_bound_for_a_public_repository_is_refused() {
    let root = workspace(POLICY);
    let config = user_config(&root, Some("acme-private\n"));
    let comment = |repository: &str| {
        run_gh(
            &root,
            &config,
            &[
                "issue",
                "comment",
                "1",
                "--repo",
                repository,
                "--body",
                &format!("it failed in {EXAMPLE_HOME}/project"),
            ],
        )
    };
    let public = comment("example-user/public-widget");
    assert_eq!(code(&public), 1, "{}", stderr(&public));
    assert!(!stdout(&public).contains("gh ran:"), "{}", stdout(&public));
    assert!(
        stderr(&public).contains("no-running-os-identity-metadata"),
        "{}",
        stderr(&public)
    );
    let private = comment("example-user/private-widget");
    assert_eq!(code(&private), 0, "{}", stderr(&private));
    assert!(stdout(&private).contains("gh ran:"), "{}", stdout(&private));
}

#[test]
fn with_no_policy_a_gist_description_cannot_publish_a_declared_private_name() {
    let root = workspace(POLICY);
    let config = user_config(&root, Some("acme-private\n"));
    let (elsewhere, path) = gh_without_policy(&root);
    // Keep a public destination resolvable without putting a policy in reach.
    support::git(&elsewhere, &["init", "-q", "-b", "main"]);
    support::git(
        &elsewhere,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/public-widget.git",
        ],
    );
    std::fs::write(elsewhere.join("f.txt"), "ordinary content").unwrap();
    for flag in ["-d", "--desc"] {
        let output = Command::new(root.join("front/gh"))
            .args([
                "gist",
                "create",
                "--public",
                flag,
                "refs acme-private/thing",
                "f.txt",
            ])
            .current_dir(&elsewhere)
            .env("PATH", &path)
            .env("XDG_CONFIG_HOME", &config)
            .env_remove("UPHOLD_ALLOW")
            .env_remove("UPHOLD_SHIM_INNER")
            .env_remove("GH_EDITOR")
            .env_remove("GH_REPO")
            .env_remove("GH_HOST")
            .output()
            .unwrap();
        assert_eq!(code(&output), 1, "{flag}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
        assert!(
            stderr(&output).contains("acme-private"),
            "{}",
            stderr(&output)
        );
    }
}

/// The other half of the contract: an invocation that publishes nothing runs
/// as the command, with no word from uphold, exactly as it did before the
/// destination was ever asked about.
#[test]
fn with_no_policy_in_reach_a_gh_call_that_publishes_nothing_passes_through_silently() {
    let root = workspace(POLICY);
    let config = user_config(&root, Some("acme-private\n"));
    let output = run_gh(
        &root,
        &config,
        &["issue", "view", "1", "--repo", "example-user/public-widget"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("gh ran: issue view 1 --repo example-user/public-widget"),
        "{}",
        stdout(&output)
    );
    assert_eq!(stderr(&output), "", "{}", stderr(&output));
}

/// Where no policy is in reach, the user-level owner list is the only policy
/// there is. A public destination with no list to check against is exit 2,
/// naming the file, and publishes nothing.
#[test]
fn with_no_policy_in_reach_a_missing_owner_list_refuses_a_public_destination() {
    let root = workspace(POLICY);
    let config = user_config(&root, None);
    let output = run_gh(
        &root,
        &config,
        &[
            "issue",
            "comment",
            "1",
            "--repo",
            "example-user/public-widget",
            "--body",
            "an ordinary sentence",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let text = stderr(&output);
    assert!(text.contains("principles/private-owners"), "{text}");
    assert!(text.contains("No policy is in reach"), "{text}");
    assert!(!text.contains("private_owners_optional"), "{text}");

    // And the missing list is no reason to stop a private destination.
    let private = run_gh(
        &root,
        &config,
        &[
            "issue",
            "comment",
            "1",
            "--repo",
            "example-user/private-widget",
            "--body",
            "an ordinary sentence",
        ],
    );
    assert_eq!(code(&private), 0, "{}", stderr(&private));
    assert!(stdout(&private).contains("gh ran:"), "{}", stdout(&private));
}

#[test]
fn a_checker_that_could_not_look_is_not_a_pass() {
    // Exit 2 is the third answer, and folding it into either of the others is
    // the failure `explicit-unknown` names.
    let root = workspace(
        r#"
[rule.cannot-look]
message = "x"
exec = "exit 2"

[rule.cannot-look.command]
before = ["faux"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t"]
scope = "always"
"#,
    );
    let output = shim(&root, &["faux", "pr", "create", "-t", "anything"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("faux ran:"));
}

#[test]
fn the_binary_run_under_a_commands_name_is_that_commands_shim() {
    // The multicall entry, which is what ends the installer: there is nothing
    // to install but a link, and nothing to find but this binary.
    let root = workspace(POLICY);
    let link = root.join("bin/faux-link");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), &link).unwrap();

    let mut policy = std::fs::read_to_string(root.join("policy/principles.toml")).unwrap();
    policy = policy.replace("command = \"faux\"", "command = \"faux-link\"");
    policy = policy.replace("before = [\"faux\"]", "before = [\"faux-link\"]");
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();

    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(&link)
        .args(["pr", "create", "-t", "Generated with Claude Code"])
        .current_dir(&root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Nothing was published"),
        "{}",
        stderr(&output)
    );
}

/// argv is bytes, and a shim that stands in front of `git` will be handed some.
///
/// `std::env::args()` PANICS on an argument that is not UTF-8 -- exit 101, out
/// of a binary whose whole promise is three exit codes and transparency. A file
/// named in latin-1 is an ordinary argument to `git add`, and this binary is
/// installed exactly where such a name gets typed. So the bytes go through
/// untouched where there is nothing to check, and where there IS something to
/// check the shim says it could not read them rather than checking a lossy copy.
#[test]
fn an_argument_that_is_not_text_reaches_the_command_it_was_typed_for() {
    use std::os::unix::ffi::OsStringExt;

    let root = workspace(POLICY);
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    // `caf\xe9`, which is a perfectly good file name and is not UTF-8.
    let latin1 = std::ffi::OsString::from_vec(b"caf\xe9.txt".to_vec());

    // `repo clone` is not in this shim's `match` list, so there is nothing to
    // check and nothing to stop: the command must run.
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["shim", "faux", "repo", "clone"])
        .arg(&latin1)
        .current_dir(&root)
        .env("PATH", &path)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("faux ran: repo clone"),
        "{}",
        stdout(&output)
    );

    // `pr create` is, so the same bytes are now part of an invocation whose text
    // is checked. Exit 2: nothing was found and nothing was cleared.
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["shim", "faux", "pr", "create", "-t"])
        .arg(&latin1)
        .current_dir(&root)
        .env("PATH", &path)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("is not UTF-8 text"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
}

/// A text-capable built-in standing in front of a command, with no `exec`
/// checker anywhere and no git hook.
///
/// The seam some guards belong at and could not name. `no-private-repo-names`
/// reads a commit message at every git hook, which refuses the issue citations
/// a repository's own prose is full of -- so a repository that wants it over a
/// pull-request body and NOWHERE else had no field to say it in, and three
/// wrote `command.before` on the built-in independently while the loader
/// refused all three.
const BUILTIN_CHECKER: &str = r#"
[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = "always"

[rule.no-private-repo-names]
builtin = "no-private-repo-names"
visibility = "public"
private_owners = ["acme-private"]

[rule.no-private-repo-names.command]
before = ["faux"]
"#;

#[test]
fn a_text_capable_builtin_refuses_the_body_it_stands_in_front_of() {
    let root = workspace(BUILTIN_CHECKER);
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "this fixes acme-private/thing",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("acme-private"),
        "{}",
        stderr(&output)
    );
    // Refused means not published: the real command must not have run.
    assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_clean_body_reaches_the_real_command_through_a_builtin_checker() {
    let root = workspace(BUILTIN_CHECKER);
    let output = shim(&root, &["faux", "pr", "create", "-b", "an ordinary change"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

/// `no-private-repo-names` in front of a command that names its destination.
///
/// The rule exempts a repository's own name, because publishing a repository
/// publishes its name. At the shim the repository being published to is the
/// destination, not the checkout the command was typed in -- and the two are
/// different repositories exactly when the exemption matters.
const DESTINATION_NAMES_POLICY: &str = r#"
[[shim]]
command = "faux"
match = ["issue:comment"]
text_flags = ["-b", "--body"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"

[[shim]]
command = "gh"
match = ["api:*"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"

[rule.no-private-repo-names]
builtin = "no-private-repo-names"
visibility = "public"

[rule.no-private-repo-names.command]
before = ["faux", "gh"]
"#;

/// A checkout of the private `example-org/private-repo`, with a `gh` that says
/// so when the rule asks and reports every other call instead of making it.
///
/// Its owner is not declared private: the case is the one the forge answers.
/// [`declared_checkout`] is the same checkout with the owner declared.
fn private_checkout() -> PathBuf {
    checkout_under(DESTINATION_NAMES_POLICY)
}

/// [`private_checkout`] with `example-org` declared in `private_owners`, where
/// the owner half of the destination's own name is not the organisation named
/// on its own.
fn declared_checkout() -> PathBuf {
    checkout_under(&DESTINATION_NAMES_POLICY.replace(
        "visibility = \"public\"\n",
        "visibility = \"public\"\nprivate_owners = [\"example-org\"]\n",
    ))
}

fn checkout_under(policy: &str) -> PathBuf {
    let root = workspace(policy);
    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api repos/example-org/private-repo --jq '*) \
         printf 'private\\texample-org/private-repo\\n' ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/private-repo.git",
        ],
    );
    root
}

#[test]
fn a_private_repositorys_name_published_to_another_repository_is_refused() {
    // The checkout is the private repository; the comment is going to a
    // public one. `origin` naming itself is not a disclosure, and that same
    // name typed onto somebody else's issue is the disclosure.
    let root = private_checkout();
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "comment",
            "--repo",
            "example-org/public-repo",
            "-b",
            "Refs example-org/private-repo#1",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("example-org/private-repo is private"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_repositorys_name_published_to_itself_still_passes() {
    // The exemption itself, kept: the destination IS the repository named.
    let root = private_checkout();
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "comment",
            "-R",
            "example-org/private-repo",
            "-b",
            "Refs example-org/private-repo#1",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_declared_owners_repository_names_itself_and_nobody_else() {
    // The owner is declared, so the bare search reads every `example-org` in
    // the body. The one that opens the destination's own name is not the
    // organisation named on its own; sent anywhere else it is still refused.
    let root = declared_checkout();
    let body = "Clone example-org/private-repo to build it.";
    let ours = shim(
        &root,
        &[
            "faux",
            "issue",
            "comment",
            "--repo",
            "example-org/private-repo",
            "-b",
            body,
        ],
    );
    assert_eq!(code(&ours), 0, "{}", stderr(&ours));
    assert!(stdout(&ours).contains("faux ran"), "{}", stdout(&ours));

    let elsewhere = shim(
        &root,
        &[
            "faux",
            "issue",
            "comment",
            "--repo",
            "example-org/public-repo",
            "-b",
            body,
        ],
    );
    assert_eq!(code(&elsewhere), 1, "{}", stderr(&elsewhere));
    assert!(
        stderr(&elsewhere).contains("example-org/private-repo is private"),
        "{}",
        stderr(&elsewhere)
    );
    assert!(
        !stdout(&elsewhere).contains("faux ran"),
        "{}",
        stdout(&elsewhere)
    );
}

#[test]
fn an_api_path_names_the_destination_whose_name_is_exempt() {
    // `gh api` has no `--repo`; its path is where it says where the text goes,
    // and that is the repository the exemption follows.
    let root = private_checkout();
    let refused = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-org/public-repo/issues/1/comments",
            "-f",
            "body=Refs example-org/private-repo#1",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("example-org/private-repo is private"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );

    let ours = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-org/private-repo/issues/1/comments",
            "-f",
            "body=Refs example-org/private-repo#1",
        ],
    );
    assert_eq!(code(&ours), 0, "{}", stderr(&ours));
    assert!(stdout(&ours).contains("gh ran:"), "{}", stdout(&ours));
}

/// A `git` shim as the shipped policy declares it, with git's own global
/// grammar written nowhere in it.
const GIT_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["git"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "git"
match = ["push:*"]
text_flags = ["-m"]
scope = "always"
"#;

/// A stub for a command the workspace does not install by default.
fn stub(root: &Path, name: &str, script: &str) {
    let path = root.join("bin").join(name);
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
}

#[test]
fn a_git_global_option_before_the_subcommand_does_not_switch_the_shim_off() {
    // A `[[shim]]` table names the flags whose values it publishes; nothing in
    // one says what `git -c` does, and no repository should have to write git's
    // grammar into its policy to be guarded. Skipping only the table's flags,
    // `git -c user.name=x push ...` reads `user.name=x` as the verb -- no
    // `match` entry contains that, so a push to a public forge exec'd
    // unexamined, silently and with an exit code of 0.
    let root = workspace(GIT_POLICY);
    stub(
        &root,
        "git",
        "#!/bin/sh\nfor word in \"$@\"; do\n  [ \"$word\" = config ] && exit 1\ndone\necho \"git ran: $*\"\n",
    );
    for form in [
        vec![
            "git",
            "-c",
            "user.name=x",
            "push",
            "-m",
            "Generated with Claude Code",
        ],
        vec![
            "git",
            "-C",
            "/somewhere/else",
            "push",
            "-m",
            "Generated with Claude Code",
        ],
        vec![
            "git",
            "--git-dir",
            "/elsewhere/.git",
            "push",
            "-m",
            "Generated with Claude Code",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"), "{form:?}");
    }

    // And the half a looser matcher would lose: `-c` takes the word after it,
    // so `status` there is a value and not a subcommand this shim checks. Read
    // as a decision rather than as an ambiguity -- knowing git's grammar is
    // what keeps every `git -c ... status` on the machine quiet.
    let output = shim(&root, &["git", "-c", "user.name=push", "status"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("git ran:"), "{}", stdout(&output));
    assert!(
        !stderr(&output).contains("This is not a pass."),
        "{}",
        stderr(&output)
    );
}

/// A `git` shim that reads its subjects out of the positions, as the shipped
/// policy declares it.
const GIT_REFS_POLICY: &str = r#"
[rule.no-published-branch-name]
message = "that name goes onto a public forge in the ref list"
exec = 'if grep -q acme; then echo "the name names a private owner" >&2; exit 1; fi'

[rule.no-published-branch-name.command]
before = ["git"]

[[shim]]
command = "git"
match = ["push:*"]
scope = "always"
collect = "git-refs"
"#;

/// A `git` that reports a push instead of making one, and is the real git for
/// everything else -- the shim reads `HEAD` through it.
fn forwarding_git(root: &Path) {
    stub(
        root,
        "git",
        &format!(
            "#!/bin/sh\nfor word in \"$@\"; do\n  [ \"$word\" = push ] && {{ echo \"git ran: $*\"; exit 0; }}\ndone\nexec {} \"$@\"\n",
            support::real_git().display()
        ),
    );
}

#[test]
fn a_global_option_does_not_shift_which_word_the_branch_is() {
    // The matcher learned git's global grammar and the collector did not.
    // `git -c user.name=x push origin topic` was MATCHED -- that is what
    // `VALUE_OPTIONS` bought -- and then collected by argv index: `user.name=x`
    // read as the remote, `push` as the name being published, and the branch
    // that actually goes out checked nowhere. The bare form is worse: a word
    // WAS collected, so the fallback that reads the branch off `HEAD` did not
    // run, and `git -c ... push` published a branch name through nothing.
    let root = workspace(GIT_REFS_POLICY);
    forwarding_git(&root);
    support::git(
        &root,
        &["symbolic-ref", "HEAD", "refs/heads/fix/acme-outage"],
    );

    for form in [
        vec!["git", "push", "origin", "fix/acme-outage"],
        vec![
            "git",
            "-c",
            "user.name=x",
            "push",
            "origin",
            "fix/acme-outage",
        ],
        vec![
            "git",
            "-C",
            "elsewhere",
            "push",
            "origin",
            "fix/acme-outage",
        ],
        vec![
            "git",
            "--git-dir",
            "elsewhere/.git",
            "push",
            "origin",
            "fix/acme-outage",
        ],
        // The name appears nowhere in argv, so the subject comes off `HEAD`.
        vec!["git", "-c", "user.name=x", "push"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"), "{form:?}");
    }

    // And the other half: a name nothing refuses still reaches the command,
    // past the same option.
    let output = shim(
        &root,
        &["git", "-c", "user.name=x", "push", "origin", "fix/ordinary"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("git ran:"), "{}", stdout(&output));
}

#[test]
fn an_option_nothing_can_classify_is_said_out_loud_rather_than_passed_in_silence() {
    // TWO options nothing can classify, which is what leaves the subcommand
    // genuinely undetermined: `words` applies `unknown_takes_value` uniformly,
    // so two of them have four readings and exactly two are tried. Running the
    // command anyway is deliberate -- the link is on PATH for the whole
    // machine, and refusing every command that grows an option would make the
    // guard the reason work stops -- but running it in silence is the shape of
    // failure this tool refuses.
    let root = workspace(POLICY);
    let output = shim(
        &root,
        &["faux", "--fic-a", "x", "--fic-b", "y", "repo", "clone"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("This is not a pass."),
        "{}",
        stderr(&output)
    );

    // And ONE is not a doubt, because the two readings are then the whole
    // space and both were asked. Said at this level as well as in the unit
    // test, because this line is the one a person actually sees: before #56 a
    // git shim declaring `push:*` printed the refusal over `git show --stat
    // HEAD`, `git commit -F -` and seven more of sixteen ordinary invocations,
    // and stayed quiet on `git push`.
    let output = shim(&root, &["faux", "--fictional", "value", "repo", "clone"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
    assert!(
        !stderr(&output).contains("This is not a pass."),
        "{}",
        stderr(&output)
    );
}

/// A shim that names this invocation, and a checker that names another one.
///
/// The load refuses a `[[shim]]` whose command no rule names at all. This is
/// the same reading one invocation later: `faux pr create` is checked, and
/// `faux issue create` -- which the same `match` list names -- is collected,
/// consulted by nobody, and exec'd.
const NARROWED_CHECKER: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["faux pr create"]

[[shim]]
command = "faux"
match = ["pr:create", "issue:*"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = "always"
"#;

#[test]
fn an_invocation_no_checker_stands_in_front_of_is_not_a_pass() {
    let root = workspace(NARROWED_CHECKER);

    // The invocation a rule does name is checked, and runs.
    let output = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));

    // The one it does not is exit 2 and no command at all. A body collected and
    // consulted by nobody exits 0 otherwise, which is indistinguishable from a
    // body every checker approved.
    let output = shim(
        &root,
        &["faux", "issue", "create", "-t", "An ordinary title"],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("nothing would have been checked"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_builtin_checker_satisfies_the_shim_that_would_otherwise_check_nothing() {
    // The load refuses a shim no checker names, because a command collected and
    // consulted by nothing runs anyway -- an invocation that passed because
    // nothing looked at it. A built-in is a checker, and counting only `exec`
    // rules refused a policy whose shim WAS checked, by a guard rather than a
    // script.
    let root = workspace(BUILTIN_CHECKER);
    let output = shim(&root, &["faux", "--version"]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
}

#[test]
fn a_policy_that_cannot_be_read_refuses_the_command_and_names_the_way_out() {
    // The trap this closes: with an unparseable policy, the shim refused every
    // invocation of the command it stands in front of -- including the `git
    // checkout` that would put the file back. The refusal is right. Being
    // unable to repair the declaration without knowing the real binary's path
    // is not.
    let root = workspace("this is not toml [[[\n");

    let refused = shim(&root, &["faux", "pr", "create", "-t", "a title"]);
    assert_eq!(code(&refused), 2, "{}", stderr(&refused));
    let text = stderr(&refused);
    assert!(text.contains("did not run"), "{text}");
    assert!(text.contains("UPHOLD_ALLOW=all"), "{text}");

    // And the way out works, says so, and is not silent about it: a bypass that
    // became habit has to be visible in a shell history and a CI log.
    let allowed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["shim", "faux", "pr", "create", "-t", "a title"])
        .current_dir(&root)
        .env(
            "PATH",
            format!(
                "{}:{}",
                root.join("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("UPHOLD_ALLOW", "all")
        .output()
        .unwrap();
    assert_eq!(allowed.status.code().unwrap(), 0, "{}", stderr(&allowed));
    assert!(
        String::from_utf8_lossy(&allowed.stdout).contains("faux ran"),
        "the real command did not run"
    );
    assert!(
        stderr(&allowed).contains("ran unchecked"),
        "{}",
        stderr(&allowed)
    );
}

#[test]
fn an_empty_allow_variable_switches_nothing_off() {
    // `UPHOLD_ALLOW=` is a variable somebody exported and then cleared. Read as
    // a list it is one empty field, and an early version of the whole-invocation
    // bypass answered yes to it -- which would have switched the seam off in
    // every shell that had ever set the variable.
    let root = workspace("this is not toml [[[\n");

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["shim", "faux", "pr", "create", "-t", "a title"])
        .current_dir(&root)
        .env(
            "PATH",
            format!(
                "{}:{}",
                root.join("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("UPHOLD_ALLOW", "")
        .output()
        .unwrap();
    assert_eq!(output.status.code().unwrap(), 2, "{}", stderr(&output));
}

// ── the consultations, in-process ────────────────────────────────────

/// The `POLICY` above with the `exec` line replaced by the built-in it was
/// re-invoking this binary for, which is the promotion `published-text` ships.
const BUILTIN_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"

[rule.no-published-markers.command]
before = ["faux"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = "always"
"#;

#[test]
fn a_text_guards_builtin_judges_the_subject_without_a_subprocess() {
    // The `exec` form answered with whatever `uphold` PATH happened to reach,
    // which is not necessarily the binary that asked. The built-in is the same
    // consultation compiled in, so the symlink the exec form needs is removed
    // here on purpose: a subprocess sneaking back in would fail on CI, where
    // no other uphold is installed.
    let root = workspace(BUILTIN_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let refused = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    // The fold names the rule that refused, not only the consultation that
    // carried it: a reader has to know which check to argue with.
    assert!(
        stderr(&refused).contains("prevent-ai-author"),
        "{}",
        stderr(&refused)
    );

    let clean = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));
}

/// The consultation with the message guard behind it, declared the way a
/// consumer declares it: `allow` on the rule, and the consultation reading
/// that rule rather than a bare id.
const UNICODE_ALLOWANCE_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"

[rule.no-published-markers.command]
before = ["faux"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"
allow = ["U+0430"]

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = "always"
"#;

/// A pull-request body is prose, so the consultation asks the message guard
/// only for what draws nothing: a fullwidth mark passes with or without a
/// list, and the list the consumer wrote on the rule admits nothing that
/// draws nothing.
#[test]
fn a_text_guards_consultation_judges_a_body_as_prose() {
    let root = workspace(UNICODE_ALLOWANCE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let visible = shim(&root, &["faux", "pr", "create", "-b", "Ship it\u{FF01}"]);
    assert_eq!(code(&visible), 0, "{}", stderr(&visible));
    assert!(
        stdout(&visible).contains("faux ran:"),
        "{}",
        stdout(&visible)
    );

    let hidden = shim(&root, &["faux", "pr", "create", "-b", "Ship\u{200B} it"]);
    assert_eq!(code(&hidden), 1, "{}", stderr(&hidden));
    assert!(stderr(&hidden).contains("U+200B"), "{}", stderr(&hidden));
    assert!(
        !stdout(&hidden).contains("faux ran:"),
        "{}",
        stdout(&hidden)
    );
}

/// The edit the scope failure was observed on: `gh issue edit --body-file`
/// resubmits the whole body, including what the owner typed by hand.
const GH_EDIT_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"

[rule.no-published-markers.command]
before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]

[[shim]]
command = "gh"
match = ["issue:edit"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
file_flags = ["-F", "--body-file"]
scope = "always"
"#;

#[test]
fn an_issue_edit_carrying_a_degree_sign_runs_and_one_carrying_a_bidi_override_does_not() {
    let root = gh_stub_workspace(GH_EDIT_POLICY);

    std::fs::write(
        root.join("body.md"),
        "## Where\n\nThe office sits at 46\u{00B0}W.\n",
    )
    .unwrap();
    let edited = shim(
        &root,
        &["gh", "issue", "edit", "1", "--body-file", "body.md"],
    );
    assert_eq!(code(&edited), 0, "{}", stderr(&edited));
    assert!(stdout(&edited).contains("gh ran:"), "{}", stdout(&edited));

    std::fs::write(
        root.join("body.md"),
        "## Where\n\nThe office sits at 46\u{00B0}W. \u{202E}txt.exe\n",
    )
    .unwrap();
    let refused = shim(
        &root,
        &["gh", "issue", "edit", "1", "--body-file", "body.md"],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("U+202E"), "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );
}

#[test]
fn an_edit_is_judged_on_the_lines_it_adds_to_the_body_the_forge_stores() {
    // The body somebody typed months ago already carries a zero-width space.
    // Resubmitting it whole is not publishing it again, so an edit that adds
    // plain text runs -- and one that adds a bidi override does not.
    let root = gh_stub_workspace(GH_EDIT_POLICY);
    let stored = "## Where\r\n\r\nThe office\u{200B} sits at 46\u{00B0}W.\r\n";
    stores(&root, stored);

    std::fs::write(
        root.join("body.md"),
        "## Where\n\nThe office\u{200B} sits at 46\u{00B0}W.\n\nIt moved in May.\n",
    )
    .unwrap();
    let edited = shim(
        &root,
        &["gh", "issue", "edit", "1", "--body-file", "body.md"],
    );
    assert_eq!(code(&edited), 0, "{}", stderr(&edited));
    assert!(stdout(&edited).contains("gh ran:"), "{}", stdout(&edited));
    assert!(
        asked(&root).contains("issue view 1 --json body"),
        "{}",
        asked(&root)
    );

    std::fs::write(
        root.join("body.md"),
        "## Where\n\nThe office\u{200B} sits at 46\u{00B0}W.\n\nIt moved \u{202E}txt.exe\n",
    )
    .unwrap();
    let refused = shim(
        &root,
        &["gh", "issue", "edit", "1", "--body-file", "body.md"],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("U+202E"), "{}", stderr(&refused));
    assert!(!stderr(&refused).contains("U+200B"), "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );

    // A line the edit changes is a line it adds, whole: the invisible on the
    // line being edited is read.
    let changed = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "1",
            "--body",
            "## Where\n\nThe office\u{200B} sits at 46\u{00B0}W, upstairs.",
        ],
    );
    assert_eq!(code(&changed), 1, "{}", stderr(&changed));
    assert!(stderr(&changed).contains("U+200B"), "{}", stderr(&changed));
}

#[test]
fn a_pull_request_edit_asks_about_the_repository_it_names() {
    let root = gh_stub_workspace(&GH_EDIT_POLICY.replace("\"issue:edit\"", "\"pr:edit\""));
    stores(&root, "Ships the cache\u{200B} fix.");
    let edited = shim(
        &root,
        &[
            "gh",
            "pr",
            "edit",
            "--repo",
            "o/r",
            "--add-label",
            "bug",
            "7",
            "--body",
            "Ships the cache\u{200B} fix.\n\nAlso the docs.",
        ],
    );
    assert_eq!(code(&edited), 0, "{}", stderr(&edited));
    assert!(stdout(&edited).contains("gh ran:"), "{}", stdout(&edited));
    assert!(
        asked(&root).contains("pr view 7 -R o/r --json body"),
        "{}",
        asked(&root)
    );
}

#[test]
fn an_edit_whose_stored_body_cannot_be_asked_for_is_exit_two_and_never_runs() {
    let root = gh_stub_workspace(GH_EDIT_POLICY);
    std::fs::write(root.join("forge-down"), "").unwrap();
    std::fs::write(root.join("body.md"), "Plain text.\n").unwrap();
    let output = shim(
        &root,
        &["gh", "issue", "edit", "1", "--body-file", "body.md"],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("could not be asked for the body this edit replaces"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    // An edit that resubmits no body asks nothing.
    let output = shim(&root, &["gh", "issue", "edit", "1", "--title", "Plain"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_finding_in_a_narrowed_edit_is_reported_by_its_line_in_the_body() {
    let root = gh_stub_workspace(GH_EDIT_POLICY);
    stores(&root, "Fix\u{200B} cache");
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "1",
            "--body",
            "Fix\u{200B} cache\nsecond\nab\u{200B}",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("text:3:3"), "{}", stderr(&output));
}

#[test]
fn every_issue_an_edit_names_is_asked_about_whichever_switch_sits_between_them() {
    // `--remove-type` and `--remove-parent` take nothing. Read as taking a
    // value, either swallowed the `6` after it: the shim asked about issue 5
    // alone, whose body already held the line, while `gh` wrote it to 6 too.
    for switch in ["--remove-type", "--remove-parent", "--remove-milestone"] {
        let root = gh_stub_workspace(GH_EDIT_POLICY);
        let line = "Ship\u{200B} it";
        stores_under(&root, "5", line);
        stores_under(&root, "6", "Nothing yet.");
        let output = shim(
            &root,
            &["gh", "issue", "edit", "5", switch, "6", "--body", line],
        );
        assert_eq!(code(&output), 1, "{switch}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{switch}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{switch}");
        assert!(
            asked(&root).contains("issue view 5 --json body"),
            "{switch}"
        );
        assert!(
            asked(&root).contains("issue view 6 --json body"),
            "{switch}"
        );
    }
}

#[test]
fn an_edit_carrying_an_option_the_shim_does_not_know_is_exit_two_and_never_runs() {
    let root = gh_stub_workspace(GH_EDIT_POLICY);
    for form in [
        vec![
            "gh",
            "issue",
            "edit",
            "5",
            "--remove-everything",
            "6",
            "--body",
            "x",
        ],
        vec!["gh", "issue", "edit", "5", "-x", "--body", "x"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 2, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("an option this shim does not know"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // Nor where no body is resubmitted: whether `--remove-everything` takes
    // the word after it decides whether `--title x` is the title, and a
    // title is text the collector reads.
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "5",
            "--remove-everything",
            "--title",
            "x",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("\"--remove-everything\", an option this shim does not know"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_stored_bidi_override_is_judged_when_an_edit_writes_beneath_it() {
    // An override left open reorders what follows it, so a new line written
    // after an old one is the old character's work as much as the new line's.
    let root = gh_stub_workspace(GH_EDIT_POLICY);
    stores(&root, "Owner: \u{202E}abc");
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "1",
            "--body",
            "Owner: \u{202E}abc\nRelease on Friday.",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+202E"), "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

/// An edit policy whose second checker is a program that keeps what it was
/// handed.
const GH_EDIT_EXEC_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"

[rule.no-published-markers.command]
before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]

[rule.keeps-the-body]
message = "m"
exec = "cat >> seen.txt"
command.before = ["gh"]

[[shim]]
command = "gh"
match = ["pr:edit"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
file_flags = ["-F", "--body-file"]
scope = "always"
"#;

#[test]
fn only_the_invisible_character_guard_is_narrowed_to_what_an_edit_adds() {
    // Narrowing is for the question "what does this invocation type". A
    // program, a pattern or a name guard is asked about the document, as
    // before, so it still sees the lines the edit kept.
    let root = gh_stub_workspace(GH_EDIT_EXEC_POLICY);
    stores(&root, "Kept\u{200B} line");
    let output = shim(
        &root,
        &[
            "gh",
            "pr",
            "edit",
            "7",
            "--body",
            "Kept\u{200B} line\nNew line",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let seen = std::fs::read_to_string(root.join("seen.txt")).unwrap();
    assert!(seen.contains("Kept\u{200B} line"), "{seen}");
    assert!(seen.contains("New line"), "{seen}");
}

#[test]
fn an_empty_subject_is_composed_by_the_forge_and_an_empty_body_is_the_body() {
    // `gh` 2.102 sends no headline for `--subject ""`, so the forge composes
    // it, and that is the text to read. It sends `--body ""` as the body,
    // empty, so there is nothing composed to ask for.
    let root = gh_workspace();
    composes(&root, "WIP: fix the cache (#1)", "");
    let output = shim(
        &root,
        &[
            "gh",
            "pr",
            "merge",
            "1",
            "--squash",
            "--subject",
            "",
            "-b",
            "ok",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-wip-subject"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    let root = gh_stub_workspace(GH_TITLE_POLICY);
    composes(&root, "Fix the cache (#1)", "* Rename \u{202E}txt.exe");
    let output = shim(
        &root,
        &[
            "gh", "pr", "merge", "1", "--squash", "-t", "Fix", "--body", "",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(asked(&root).is_empty(), "{}", asked(&root));
}

#[test]
fn an_empty_attached_value_is_the_sign_and_never_the_next_word() {
    // pflag gives `-b=` the value `=`. Reading it as `-b` with the next word
    // as its value took the title for the body, and the body for nothing.
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"issue:edit\"]",
    ));
    let output = shim(&root, &["gh", "pr", "create", "-b=", "-t", LOOKALIKE]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );

    // `-t=` on an edit is a title `=`, and the `6` after it is an issue.
    stores_under(&root, "5", "Ship\u{200B} it");
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "5",
            "-t=",
            "6",
            "-b",
            "Ship\u{200B} it",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        asked(&root).contains("issue view 6 --json body"),
        "{}",
        asked(&root)
    );

    // `-st=WIP x` is `-s` and the subject `WIP x`.
    let root = gh_workspace();
    let output = shim(&root, &["gh", "pr", "merge", "7", "-st=WIP x", "-b", "ok"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-wip-subject"),
        "{}",
        stderr(&output)
    );
    let output = shim(
        &root,
        &["gh", "pr", "merge", "7", "-s", "-b=", "-t", "WIP x"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-wip-subject"),
        "{}",
        stderr(&output)
    );
    assert!(asked(&root).is_empty(), "{}", asked(&root));
}

#[test]
fn a_title_is_not_narrowed_against_the_stored_body_under_uphold_inits_table() {
    // The stored body of #5 holding the same line is no reason to let a
    // title past, and a title alone asks the forge nothing.
    let mut table = init_gh_table();
    table.insert("scope".into(), "always".into());
    table.remove("target");
    let mut policy: toml::Table = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#
    .parse()
    .unwrap();
    policy.insert("shim".into(), toml::Value::Array(vec![table.into()]));
    let root = workspace(&toml::to_string(&policy).unwrap());
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    forge_stub(&root);
    stores(&root, "Fix\u{200B} cache");
    let output = shim(
        &root,
        &["gh", "issue", "edit", "5", "-t", "Fix\u{200B} cache"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    assert!(asked(&root).is_empty(), "{}", asked(&root));

    // The body beside it is still narrowed.
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "edit",
            "5",
            "-t",
            "Fix cache",
            "-b",
            "Fix\u{200B} cache\nMore.",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        asked(&root).contains("issue view 5 --json body"),
        "{}",
        asked(&root)
    );
}

#[test]
fn an_option_the_table_does_not_name_takes_the_value_gh_gives_it() {
    // `-A` is `--author-email` on `gh pr merge` and takes a value: `-A -b -t
    // WIP` sets the email to `-b` and the subject to `WIP`.
    let root = gh_workspace();
    let output = shim(
        &root,
        &[
            "gh",
            "pr",
            "merge",
            "1",
            "--squash",
            "-A",
            "-b",
            "-t",
            "WIP merge",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-wip-subject"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

/// This repository's own `gh` table, scoped `always` because there is no
/// forge to ask about visibility, under the unicode rule, with the stub forge.
fn own_gh_workspace() -> PathBuf {
    gh_table_workspace(own_gh_table())
}

/// Drive a shipped table under a local unicode guard, without a forge lookup.
fn gh_table_workspace(mut table: toml::Table) -> PathBuf {
    table.insert("scope".into(), "always".into());
    table.remove("target");
    let mut policy: toml::Table = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#
    .parse()
    .unwrap();
    policy.insert("shim".into(), toml::Value::Array(vec![table.into()]));
    let root = workspace(&toml::to_string(&policy).unwrap());
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    forge_stub(&root);
    root
}

#[test]
fn draft_is_a_switch_on_create_and_the_text_after_it_is_read() {
    // Both consumer and repository tables must read the body after a draft
    // switch, while the same short flag carries text on gist create.
    for (source, table) in [("repository", own_gh_table()), ("init", init_gh_table())] {
        let root = gh_table_workspace(table);
        std::fs::write(root.join("f.txt"), "ordinary content").unwrap();
        let zw = "x\u{200B}y";
        for form in [
            vec!["gh", "pr", "create", "-d", "-t", LOOKALIKE, "-b", "ok"],
            vec!["gh", "pr", "create", "-d", "-b", zw],
            vec!["gh", "pr", "create", "--draft", "-b", zw],
            vec!["gh", "release", "create", "v1.0.0", "-d", "-n", zw],
            vec!["gh", "release", "create", "v1.0.0", "--draft", "-n", zw],
            vec!["gh", "gist", "create", "f.txt", "-d", zw],
            vec!["gh", "gist", "create", "f.txt", "--desc", zw],
        ] {
            let output = shim(&root, &form);
            assert_eq!(code(&output), 1, "{source} {form:?}: {}", stderr(&output));
            assert!(!stdout(&output).contains("gh ran:"), "{source} {form:?}");
            assert!(
                stderr(&output).contains("prevent-unusual-unicode"),
                "{source} {form:?}: {}",
                stderr(&output)
            );
        }
    }
}

#[test]
fn a_finding_in_a_message_body_is_reported_by_its_line_in_the_message() {
    let root = own_glab_workspace();
    let output = shim(
        &root,
        &[
            "glab",
            "mr",
            "merge",
            "1",
            "-m",
            "Fix it\n\nThe body \u{202E}here.",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("text:3:"), "{}", stderr(&output));
}

#[test]
fn a_title_set_through_the_api_is_judged_as_the_title_it_is() {
    // `gh api` is `gh pr edit --title` and `gh pr merge --subject` behind one
    // word, and its fields were all judged as prose: a lookalike `--title`
    // refuses walked through `-f title=`.
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"api:*\"]",
    ));
    let title = format!("title={LOOKALIKE}");
    let commit_title = format!("commit_title={LOOKALIKE}");
    // `subject` is the key `--subject` spells, and the list the harness hook
    // reads a tool call's arguments by is this one.
    let subject = format!("subject={LOOKALIKE}");
    for form in [
        vec![
            "gh",
            "api",
            "-X",
            "PATCH",
            "repos/o/r/pulls/1",
            "-f",
            &title,
        ],
        vec![
            "gh",
            "api",
            "-X",
            "PUT",
            "repos/o/r/pulls/1/merge",
            "-f",
            &commit_title,
        ],
        vec![
            "gh",
            "api",
            "-X",
            "PUT",
            "repos/o/r/pulls/1/merge",
            "-f",
            &subject,
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("CYRILLIC SMALL LETTER A"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }

    // The body beside it is prose, and prose is asked about invisibles alone.
    let body = format!("body={LOOKALIKE}");
    let output = shim(
        &root,
        &["gh", "api", "-X", "PATCH", "repos/o/r/pulls/1", "-f", &body],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn an_input_json_title_is_judged_as_a_subject_and_the_same_word_in_a_body_is_prose() {
    // The keyed reader the harness hook uses, shared rather than copied: the
    // same JSON gets the same checks at either seam.
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"api:*\"]",
    ));
    let call = |payload: serde_json::Value| {
        std::fs::write(root.join("payload.json"), payload.to_string()).unwrap();
        shim(
            &root,
            &[
                "gh",
                "api",
                "-X",
                "PATCH",
                "repos/o/r/pulls/1",
                "--input",
                "payload.json",
            ],
        )
    };

    let refused = call(serde_json::json!({"title": LOOKALIKE, "body": "ordinary"}));
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&refused)
    );
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );

    let passed = call(serde_json::json!({"title": "ordinary", "body": LOOKALIKE}));
    assert_eq!(code(&passed), 0, "{}", stderr(&passed));
    assert!(stdout(&passed).contains("gh ran:"), "{}", stdout(&passed));
}

/// This repository's own `glab` table, scoped `always` because there is no
/// forge to ask, under the unicode rule.
fn own_glab_workspace() -> PathBuf {
    let mut table = shim_table(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/policy/principles.toml"
        ))
        .unwrap(),
        "glab",
    );
    table.insert("scope".into(), "always".into());
    table.remove("target");
    let mut policy: toml::Table = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["glab"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#
    .parse()
    .unwrap();
    policy.insert("shim".into(), toml::Value::Array(vec![table.into()]));
    let root = workspace(&toml::to_string(&policy).unwrap());
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    stub(&root, "glab", "#!/bin/sh\necho \"glab ran: $*\"\n");
    root
}

#[test]
fn this_repositorys_own_glab_table_reads_the_merge_message() {
    // `glab mr merge` was matched by nothing, so its squash message went into
    // the target branch with no text guard reading it, invisibles included.
    let root = own_glab_workspace();
    for flag in ["--squash-message", "-m", "--message"] {
        let output = shim(
            &root,
            &["glab", "mr", "merge", "1", flag, "Fix \u{202E}txt.exe"],
        );
        assert_eq!(code(&output), 1, "{flag}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{flag}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{flag}");
    }

    // A squash message's first line is the commit subject, so it is a title.
    let output = shim(
        &root,
        &["glab", "mr", "merge", "1", "--squash-message", LOOKALIKE],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("glab ran:"),
        "{}",
        stdout(&output)
    );

    // `-d` is `--remove-source-branch` here, a switch, and must not swallow
    // the message after it; with no message at all the merge runs.
    for form in [
        vec!["glab", "mr", "merge", "1"],
        vec![
            "glab",
            "mr",
            "merge",
            "1",
            "-d",
            "-s",
            "--squash-message",
            "Fix it",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("glab ran:"), "{form:?}");
        assert!(
            !stdout(&output).contains("--as-editor"),
            "{form:?}: {}",
            stdout(&output)
        );
    }
    let output = shim(
        &root,
        &[
            "glab",
            "mr",
            "merge",
            "1",
            "-d",
            "--squash-message",
            "Fix \u{202E}it",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

#[test]
fn a_glab_merge_message_is_a_subject_line_and_a_body() {
    // `-m` carries the whole message: its first line is the commit subject
    // and gets the lookalike check, and the rest is a body, which is asked
    // only for invisibles -- and is never reported as a subject line.
    let root = own_glab_workspace();
    let body_lookalike = format!("Fix the cache\n\n{LOOKALIKE} in the body.");
    let output = shim(&root, &["glab", "mr", "merge", "1", "-m", &body_lookalike]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));

    let subject_lookalike = format!("{LOOKALIKE}\n\nThe body.");
    let output = shim(
        &root,
        &["glab", "mr", "merge", "1", "-m", &subject_lookalike],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );

    // A message GitLab composes from its template is said to be unread, the
    // way `gh pr merge` says it where it cannot ask; one given is not.
    let output = shim(&root, &["glab", "mr", "merge", "1"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the message the forge composes for it was not checked"),
        "{}",
        stderr(&output)
    );
    let output = shim(&root, &["glab", "mr", "merge", "1", "-m", "Fix it"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("not checked"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_short_cluster_on_a_forge_held_verb_is_read_as_the_command_reads_it() {
    // On the three verbs whose whole option grammar the shim carries -- `gh
    // issue edit`, `gh pr edit`, `gh pr merge` -- `-st X` is `-s` and `-t X`
    // and `-bX` is `-b X`, as `gh` reads them. Read as one unknown word each,
    // the text went out unread, and a merge said it had read the subject the
    // forge composes when the subject was the one on the command line.
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"pr:edit\"]",
    ));
    let rlo = "Fix \u{202E}txt.exe";
    let bound = format!("-b{rlo}");
    for form in [
        vec!["gh", "pr", "merge", "1", "-st", rlo, "-b", "ok"],
        vec!["gh", "pr", "merge", "1", "-sb", rlo, "-t", "ok"],
        vec!["gh", "pr", "edit", "1", &bound],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
        assert!(
            !stderr(&output).contains("was read from it"),
            "{form:?}: {}",
            stderr(&output)
        );
    }

    // A letter in neither the table nor that grammar is not read past.
    let output = shim(&root, &["gh", "pr", "merge", "1", "-sxt", "WIP"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("carries \"-x\", an option this shim does not know"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_value_glued_to_its_option_is_read_as_the_value_it_is() {
    // Split letter by letter with a partial grammar, `-Bmain` read as `-B -m
    // -a -i -n`, and the `-n` (a notes flag in the table) took the `-t` after
    // it for its value: the title went out unread. `-lwip` read its `w` as
    // `--web` and the shim stood down from the editor. Under the verb's whole
    // grammar each is one option and its value, and the `-t` after it is the
    // title.
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"issue:create\"]",
    ));
    let rlo = "Fix \u{202E}txt.exe";
    for form in [
        vec!["gh", "pr", "create", "-Bmain", "-t", rlo, "-b", "ok"],
        vec!["gh", "pr", "create", "-lalert", "-t", rlo, "-b", "ok"],
        vec!["gh", "pr", "create", "-ab", "-t", rlo, "-b", "ok"],
        vec!["gh", "pr", "create", "-lwip", "-t", rlo, "-b", "ok"],
        vec!["gh", "pr", "create", "-Hfeat", "-t", rlo, "-b", "ok"],
        vec!["gh", "issue", "create", "-lalert", "-t", rlo, "-b", "ok"],
        vec!["gh", "issue", "create", "-ab", "-t", rlo, "-b", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // Ordinary use runs, and is judged on the title it carries.
    for form in [
        vec!["gh", "pr", "create", "-Bmain", "-t", "Fix it", "-b", "ok"],
        vec!["gh", "pr", "create", "-Hfeat", "-t", "Fix it", "-b", "ok"],
        vec!["gh", "issue", "create", "-lbug", "-t", "Fix it", "-b", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
    }

    // `-lwip` is a label, not `--web`: with no body the shim still stands in
    // as the editor.
    let root = workspace(GH_MERGE_POLICY);
    forge_stub(&root);
    let output = shim(&root, &["gh", "pr", "create", "-lwip", "-t", "Fix it"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("--as-editor"),
        "{}",
        stdout(&output)
    );
    for form in [
        vec!["gh", "pr", "create", "-Bmain", "-t", "WIP x", "-b", "ok"],
        // An option the table does not name takes the value `gh` gives it:
        // `-l` takes `-b` for the label, so `WIP x` is the title.
        vec!["gh", "pr", "create", "-l", "-b", "-t", "WIP x"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("no-wip-subject"),
            "{form:?}: {}",
            stderr(&output)
        );
    }

    // The same under this repository's own table, whose `-n` is `--notes`.
    let root = own_gh_workspace();
    std::fs::write(root.join("body.md"), "ok\n").unwrap();
    for form in [
        vec!["gh", "pr", "create", "-Bmain", "-t", rlo, "-b", "ok"],
        vec!["gh", "issue", "create", "-lalert", "-t", rlo, "-b", "ok"],
        vec!["gh", "issue", "create", "-ab", "-t", rlo, "-F", "body.md"],
        vec!["gh", "issue", "create", "-l", "-b", "-t", rlo],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }

    let root = own_glab_workspace();
    stub(
        &root,
        "glab",
        "#!/bin/sh\necho \"glab ran: $*\"\necho \"editor: $GLAB_EDITOR\"\n",
    );
    for form in [
        vec!["glab", "mr", "create", "-lbot", "-t", rlo, "-d", "ok"],
        vec!["glab", "mr", "create", "-lwip", "-t", rlo, "-d", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    let output = shim(&root, &["glab", "mr", "create", "-lwip", "-t", "Fix it"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("--as-editor"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn every_short_spelling_of_a_value_is_read_on_every_verb_with_a_grammar() {
    // A cluster ending in a value-taking letter, a value attached to its
    // letter, and the pflag `=` form were read only on `gh issue edit`, `gh
    // pr edit` and `gh pr merge`; everywhere else each was skipped whole and
    // its text went out unread.
    let zw = "x\u{200B}y";
    let glued = |prefix: &str| format!("{prefix}{zw}");
    let root = own_gh_workspace();
    std::fs::write(root.join("zw.md"), format!("{zw}\n")).unwrap();
    let patch = ["gh", "api", "-X", "PATCH", "repos/o/r/issues/1"];
    for (words, value) in [
        // `gh pr create`: `-d` is `--draft`, a switch.
        ("pr create -dt", zw.to_owned()),
        ("pr create -db", zw.to_owned()),
        ("pr create", glued("-t")),
        ("pr create", glued("-b")),
        ("pr create", glued("-t=")),
        ("pr create", glued("-b=")),
        ("pr create", glued("-dt=")),
        // `gh issue comment`: `-e` is `--editor`, a switch.
        ("issue comment 5 -eb", zw.to_owned()),
        ("issue comment 5", glued("-b")),
        ("issue comment 5", glued("-b=")),
        // `gh release create`: `-d` and `-p` are switches.
        ("release create v1 -dn", zw.to_owned()),
        ("release create v1 -pt", zw.to_owned()),
        ("release create v1", glued("-n")),
        ("release create v1", glued("-t")),
        ("release create v1", glued("-n=")),
        ("release create v1", glued("-dn=")),
        // `gh pr merge`, where it was already read.
        ("pr merge 1 -st", zw.to_owned()),
        ("pr merge 1 -sb", zw.to_owned()),
    ] {
        let mut form = vec!["gh"];
        form.extend(words.split(' '));
        form.push(&value);
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    for field in [
        vec![String::from("-iF"), format!("body={zw}")],
        vec![glued("-ftitle=")],
        vec![String::from("-Fbody=@zw.md")],
        vec![glued("-iF=body=")],
        vec![String::from("-iF=k=@zw.md")],
    ] {
        let mut form = patch.to_vec();
        form.extend(field.iter().map(String::as_str));
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // A switch cluster before an ordinary value is still ordinary.
    let output = shim(&root, &["gh", "pr", "create", "-dt", "Fix it", "-b", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let root = own_glab_workspace();
    std::fs::write(root.join("zw.md"), format!("{zw}\n")).unwrap();
    let put = [
        "glab",
        "api",
        "-X",
        "PUT",
        "projects/o%2Fr/merge_requests/1",
    ];
    for (words, value) in [
        // `glab mr create`: `-y` is `--yes`, a switch.
        ("mr create -yt", zw.to_owned()),
        ("mr create -yd", zw.to_owned()),
        ("mr create", glued("-d")),
        ("mr create", glued("-t")),
        ("mr create", glued("-d=")),
        ("mr create", glued("-yt=")),
        // `glab mr merge`: `-s` is `--squash` and `-d` removes the branch.
        ("mr merge 1 -sm", zw.to_owned()),
        ("mr merge 1 -dm", zw.to_owned()),
        ("mr merge 1", glued("-m")),
        ("mr merge 1", glued("-m=")),
        ("issue note 5", glued("-m")),
        ("mr note 5", glued("-m")),
        ("mr note create 5 --internal", glued("-m")),
    ] {
        let mut form = vec!["glab"];
        form.extend(words.split(' '));
        form.push(&value);
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    for field in [
        vec![String::from("-iF"), format!("title={zw}")],
        vec![glued("-ftitle=")],
        vec![String::from("-Fdescription=@zw.md")],
        vec![glued("-iF=title=")],
        vec![String::from("-iF=k=@zw.md")],
        vec![String::from("--form"), format!("k={zw}")],
    ] {
        let mut form = put.to_vec();
        form.extend(field.iter().map(String::as_str));
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    // A subcommand is read with its own grammar: `-t` is `--type` on `glab
    // mr note list`, and that is no reason to refuse a listing.
    let output = shim(&root, &["glab", "mr", "note", "list", "1", "-t", "diff"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));
}

#[test]
fn an_option_a_verbs_grammar_does_not_have_is_exit_two_and_named() {
    // A letter the grammar lacks cannot be told from a value, so where the
    // options in its word end is unknown -- and so is which word after it is
    // text. Refused, never read past.
    let root = own_gh_workspace();
    for (form, unknown) in [
        (vec!["gh", "pr", "create", "-dxt", "Fix it"], "-x"),
        (vec!["gh", "issue", "comment", "5", "-Zb", "x"], "-Z"),
        (vec!["gh", "release", "create", "v1", "-qn", "x"], "-q"),
        (
            vec!["gh", "issue", "comment", "5", "--frobnicate", "-b", "x"],
            "--frobnicate",
        ),
        (
            vec!["gh", "api", "-X", "PATCH", "repos/o/r/issues/1", "-iZ"],
            "-Z",
        ),
        // A GET carrying one is refused too: whether it publishes cannot be
        // read past an option that may take the method's word.
        (
            vec!["gh", "api", "--frobnicate", "repos/o/r"],
            "--frobnicate",
        ),
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 2, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(&format!("{unknown:?}, an option this shim does not know")),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    let root = own_glab_workspace();
    for (form, unknown) in [
        (vec!["glab", "mr", "create", "-yZt", "Fix it"], "-Z"),
        (vec!["glab", "mr", "merge", "1", "-xm", "Fix it"], "-x"),
        (vec!["glab", "api", "-X", "PUT", "projects/1", "-Q"], "-Q"),
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 2, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(&format!("{unknown:?}, an option this shim does not know")),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
}

#[test]
fn a_table_that_reads_a_value_taking_option_as_a_switch_is_refused_where_it_is_used() {
    // `-F` takes a file on `gh pr review`. A table naming it as a switch would
    // read no value where `gh` reads one, and the body in that file would go
    // out unread. `-c` the other way round -- text in the table, a switch to
    // `gh` -- has no value to read, so that reading is dropped and the `-b`
    // after it is the body.
    let root = gh_stub_workspace(
        &GH_TITLE_POLICY
            .replace(
                "match = [\"pr:create\", \"pr:merge\"]",
                "match = [\"pr:create\", \"pr:merge\", \"pr:review\"]",
            )
            .replace(
                "  [[shim.verbs]]\n  match = [\"pr:merge\"]",
                "  [[shim.verbs]]\n  match = [\"pr:review\"]\n  text_flags = [\"-c\", \"-b\"]\n  web_flags = [\"-F\"]\n\n  [[shim.verbs]]\n  match = [\"pr:merge\"]",
            ),
    );
    std::fs::write(root.join("body.md"), "Fix \u{202E}x\n").unwrap();
    let output = shim(&root, &["gh", "pr", "review", "1", "-F", "body.md"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output)
            .contains("reads \"-F\" as a switch, and `gh pr review` reads it as taking a value"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let output = shim(
        &root,
        &["gh", "pr", "review", "1", "-c", "-b", "Fix \u{202E}x"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+202E"), "{}", stderr(&output));
    // Where the option is not used the table is not in question.
    let output = shim(&root, &["gh", "pr", "review", "1", "-c", "-b", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A `gh` table the way a fleet writes it: `-d`/`--description` read as text
/// on every verb, where `gh pr create`, `gh pr merge` and `gh release create`
/// spell `-d` as a switch and `gh gist create` as its description.
const GH_FLEET_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]

[[shim]]
command = "gh"
match = ["pr:create", "pr:merge", "release:create", "gist:create"]
text_flags = ["-t", "--title", "-b", "--body", "-d", "--description", "-n", "--notes"]
scope = "always"
"#;

#[test]
fn a_switch_a_table_reads_as_text_publishes_nothing_and_does_not_stop_the_command() {
    // `gh` sends no value with a switch, so a table's text reading of `-d`
    // has nothing to judge on a verb where `-d` is `--draft`: it is dropped
    // there, and the word after it is read for what it is.
    let root = gh_stub_workspace(GH_FLEET_POLICY);
    for form in [
        vec!["gh", "pr", "create", "-d", "-t", "ok", "-b", "ok"],
        vec!["gh", "pr", "merge", "5", "--squash", "-d"],
        vec!["gh", "release", "create", "v1", "-d", "--notes", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // The text after the switch is still read.
    let output = shim(
        &root,
        &["gh", "pr", "create", "-d", "-t", "x\u{200B}y", "-b", "ok"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    // And where `-d` does take a value, it is the text the table says.
    let output = shim(
        &root,
        &["gh", "gist", "create", "f.txt", "-d", "x\u{200B}y"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_verb_is_found_where_the_command_finds_it_past_an_option_before_it() {
    // `cobra` finds `gh pr -d 1 close` to be `pr close`: `pr` does not know
    // `-d`, so it passes `1` over with it. Read as the pair `pr:1`, the
    // invocation matched with no grammar, no `[[shim.verbs]]` entry and no
    // stored body, and each of these ran with its text unread.
    let zw = "x\u{200B}y";
    let glued = |prefix: &str| format!("{prefix}{zw}");
    let root = own_gh_workspace();
    let body = glued("-b");
    for form in [
        vec!["gh", "pr", "-d", "1", "close", "-c", zw],
        vec![
            "gh",
            "pr",
            "--squash",
            "1",
            "merge",
            "--subject",
            zw,
            "-b",
            "ok",
        ],
        vec!["gh", "issue", "--edit-last", "12", "comment", &body],
        vec!["gh", "issue", "--remove-milestone", "5", "edit", &body],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // The edit asked about the issue it names, not about the word `edit`.
    assert!(
        asked(&root).contains("issue view 5 --json body"),
        "{}",
        asked(&root)
    );

    let root = own_glab_workspace();
    let message = glued("-m");
    for form in [
        vec!["glab", "mr", "--unique", "1", "note", &message],
        vec![
            "glab",
            "mr",
            "--squash",
            "1",
            "merge",
            "--squash-message",
            zw,
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
}

#[test]
fn the_api_verb_is_found_where_the_command_finds_it() {
    // `gh --squash api pr merge -t X` is `pr merge`: the root does not know
    // `--squash`, so it takes `api` for its value. Read as `gh api`, `-t` was
    // `--template` and `-F` a field, and the subject and the body file went
    // out unread.
    let zw = "x\u{200B}y";
    let root = own_gh_workspace();
    std::fs::write(root.join("z.md"), format!("{zw}\n")).unwrap();
    for form in [
        vec![
            "gh", "--squash", "api", "pr", "merge", "-t", zw, "-F", "z.md",
        ],
        vec![
            "gh", "--draft", "api", "release", "create", "-t", zw, "-F", "z.md",
        ],
        vec!["gh", "--edit-last", "api", "pr", "comment", "-F", "z.md"],
        // And an option the root passes over with its value is the `api`
        // verb's to read.
        vec![
            "gh",
            "--hostname",
            "github.com",
            "api",
            "-X",
            "PATCH",
            "repos/o/r/issues/1",
            "-f",
            &format!("title={zw}"),
        ],
        vec!["gh", "-f", &format!("body={zw}"), "api", "repos/o/r/issues"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // `gh api` takes no `-R`, and `gh` refuses it there; so does the shim,
    // naming it, rather than reading the call some other way.
    let output = shim(
        &root,
        &[
            "gh",
            "-R",
            "o/r",
            "api",
            "-X",
            "PATCH",
            "repos/o/r/issues/1",
            "-f",
            "body=ok",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("`gh api` was given \"-R\""),
        "{}",
        stderr(&output)
    );
    // A plain call is the `api` verb as before: a GET runs, a body is read.
    let output = shim(&root, &["gh", "api", "repos/o/r"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "PATCH",
            "repos/o/r/issues/1",
            "-f",
            "body=ok",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    let root = own_glab_workspace();
    for form in [
        vec![
            "glab",
            "--squash",
            "api",
            "mr",
            "merge",
            "1",
            "--squash-message",
            zw,
        ],
        vec!["glab", "--yes", "api", "mr", "create", "-t", zw],
        vec![
            "glab",
            "--hostname",
            "gitlab.com",
            "api",
            "-X",
            "PUT",
            "projects/o%2Fr/merge_requests/1",
            "-f",
            &format!("title={zw}"),
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    let output = shim(&root, &["glab", "api", "projects/o%2Fr"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));
}

#[test]
fn an_alias_is_found_where_the_command_finds_it() {
    // `gh` registers an alias as a command, so cobra finds `pc` in `gh
    // --edit-last 5 pc -b X` past the option and the value the root takes
    // with it. Found by the bare reading, the alias was `5`, which nothing
    // expands, and the comment went out with nothing judged.
    let zw = "x\u{200B}y";
    let root = own_gh_workspace();
    stub(
        &root,
        "gh",
        "#!/bin/sh\nif [ \"$1 $2\" = \"alias list\" ]; then echo 'pc: pr comment'; exit 0; fi\necho \"gh ran: $*\"\n",
    );
    let glued = format!("-b{zw}");
    for form in [
        vec!["gh", "--edit-last", "5", "pc", &glued],
        vec!["gh", "--edit-last", "5", "pc", "-b", zw],
        vec!["gh", "pc", "5", "-b", zw],
        // Two options before the verb leave the table's own reading unclear;
        // the parser's is not, and `pc` is the alias it runs.
        vec!["gh", "--attach", "a.png", "--edit-last", "5", "pc", &glued],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    for form in [
        vec!["gh", "pc", "-b", "ok"],
        vec!["gh", "pc", "5", "-b", "ok"],
        vec!["gh", "--edit-last", "5", "pc", "-b", "ok"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{form:?}");
    }

    // `glab` expands an alias only as its first word, and there it is read.
    // After an option it expands none; that rests on one version's source,
    // so it is refused rather than passed as nothing to check.
    let root = own_glab_workspace();
    stub(
        &root,
        "glab",
        "#!/bin/sh\nif [ \"$1 $2\" = \"alias list\" ]; then echo 'mc: mr note'; exit 0; fi\necho \"glab ran: $*\"\n",
    );
    let glued = format!("-m{zw}");
    for form in [
        vec!["glab", "mc", "5", &glued],
        vec!["glab", "mc", "5", "-m", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    let output = shim(&root, &["glab", "--unique", "5", "mc", "-m", zw]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("where glab does not expand one"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("glab ran:"),
        "{}",
        stdout(&output)
    );
    let output = shim(&root, &["glab", "mc", "5", "-m", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));
}

#[test]
fn a_verb_spelt_by_its_built_in_alias_is_read_as_the_verb_it_stands_for() {
    // `cobra` runs `gh pr create` as `gh pr new` too, and no table named
    // `pr:new`, so the title went out with nothing reading it.
    let zw = "x\u{200B}y";
    let glued = format!("-m{zw}");
    let root = own_gh_workspace();
    for form in [
        vec!["gh", "pr", "new", "-t", zw, "-b", "ok"],
        vec!["gh", "pr", "new", "-t", "ok", "-b", zw],
        vec!["gh", "-R", "o/r", "pr", "new", "-t", zw, "-b", "ok"],
        vec!["gh", "issue", "new", "-t", zw, "-b", "ok"],
        vec!["gh", "release", "new", "v1", "-n", zw],
        // The `[[shim.verbs]]` entry for `gist:create` reads `-d` there.
        vec!["gh", "gist", "new", "f.txt", "-d", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // Read with the grammar of the verb it stands for, so an option that
    // verb lacks is refused and named on it.
    let output = shim(&root, &["gh", "pr", "new", "-Z", "-t", "ok"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("\"-Z\", an option this shim does not know on `gh pr create`"),
        "{}",
        stderr(&output)
    );
    // And the command is handed the words it was given.
    let output = shim(&root, &["gh", "pr", "new", "-t", "ok", "-b", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("gh ran: pr new -t ok -b ok"),
        "{}",
        stdout(&output)
    );

    let root = own_glab_workspace();
    for form in [
        vec!["glab", "mr", "comment", "1", "-m", zw],
        vec!["glab", "mr", "comment", "1", &glued],
        vec!["glab", "mr", "comment", "create", "1", "-m", zw],
        // `mr:merge`'s entry reads `-m` as a whole commit message.
        vec!["glab", "mr", "accept", "1", "-m", zw],
        vec!["glab", "mr", "new", "-t", zw, "-d", "ok"],
        vec!["glab", "issue", "new", "-t", zw, "-d", "ok"],
        vec!["glab", "issue", "comment", "1", "-m", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    let output = shim(&root, &["glab", "mr", "accept", "1", "-m", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("glab ran: mr accept 1 -m ok"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_rule_before_a_verb_stands_before_its_alias() {
    // `command.before` names the verb; the alias is the same verb.
    let root = gh_stub_workspace(
        r#"
[rule.release-title-is-the-tag]
message = "title a release by its tag"
require_regexp = '^v[0-9]+\.[0-9]+\.[0-9]+$'
subjects = ["title"]
command.before = ["gh release create"]

[[shim]]
command = "gh"
match = ["release:create"]
title_flags = ["-t", "--title"]
text_flags = ["-n", "--notes"]
scope = "always"
"#,
    );
    let output = shim(
        &root,
        &[
            "gh",
            "release",
            "new",
            "v1.0.0",
            "-t",
            "a sentence",
            "-n",
            "x",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("release-title-is-the-tag"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn with_no_policy_in_reach_a_verb_spelt_by_its_alias_is_judged() {
    let root = workspace(POLICY);
    let config = user_config(&root, Some("acme-private\n"));
    let output = run_gh(
        &root,
        &config,
        &[
            "issue",
            "new",
            "--repo",
            "example-user/public-widget",
            "-t",
            "ok",
            "--body",
            "this fixes acme-private/thing",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_pending_review_comment_is_read_under_its_own_grammar() {
    // `glab mr note draft create` writes a comment `draft publish` later
    // publishes, and it was read with no grammar, so `-mZ` was skipped whole.
    let zw = "x\u{200B}y";
    let glued = format!("-m{zw}");
    let root = own_glab_workspace();
    for form in [
        vec!["glab", "mr", "note", "draft", "create", "1", &glued],
        vec!["glab", "mr", "note", "draft", "create", "1", "-m", zw],
        vec![
            "glab",
            "mr",
            "note",
            "draft",
            "create",
            "1",
            "--message",
            zw,
        ],
        vec![
            "glab", "mr", "note", "draft", "create", "1", "--file", "a.rs", "--line", "3", "-m", zw,
        ],
        vec!["glab", "mr", "note", "draft", "update", "1", "2", &glued],
        // The summary note a publish adds is published with it.
        vec!["glab", "mr", "note", "draft", "publish", "1", "-m", zw],
        vec![
            "glab",
            "mr",
            "note",
            "draft",
            "publish",
            "1",
            "--internal",
            "-m",
            zw,
        ],
        // Found where cobra finds it, past an option the level above takes.
        vec![
            "glab", "mr", "note", "-R", "o/r", "draft", "create", "1", "-m", zw,
        ],
        vec!["glab", "mr", "comment", "draft", "create", "1", "-m", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    let output = shim(
        &root,
        &["glab", "mr", "note", "draft", "create", "1", "-Zm", "x"],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output)
            .contains("\"-Z\", an option this shim does not know on `glab mr note draft create`"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("glab ran:"),
        "{}",
        stdout(&output)
    );
    for form in [
        vec!["glab", "mr", "note", "draft", "create", "1", "-m", "ok"],
        vec!["glab", "mr", "note", "draft", "list", "1", "-F", "json"],
        vec!["glab", "mr", "note", "draft", "delete", "1", "2", "-y"],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("glab ran:"), "{form:?}");
    }
}

#[test]
fn an_alias_is_read_with_the_arguments_it_puts_into_its_expansion() {
    // `pc` for `pr comment $1 -b "$2"`: `gh pc 5 Z` publishes `Z`, and the
    // expansion read as written judged the literal `$2`.
    let zw = "x\u{200B}y";
    let root = own_gh_workspace();
    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         if [ \"$1 $2\" = \"alias list\" ]; then\n\
         printf '%s\\n' 'pc: pr comment $1 -b \"$2\"' 'pv: pr comment $1'\n\
         exit 0\n\
         fi\n\
         echo \"gh ran: $*\"\n",
    );
    for form in [
        vec!["gh", "pc", "5", zw],
        // Put into the text before it is split, as gh does.
        vec!["gh", "pc", "5", &format!("a {zw}")],
        // Once the expansion holds no `$`, the rest runs after it.
        vec!["gh", "pv", "5", "-b", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    // Too few arguments is refused by gh, and not read past here.
    let output = shim(&root, &["gh", "pc", "5"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("still asks for an argument"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let output = shim(&root, &["gh", "pc", "5", "a b"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("gh ran: pc 5 a b"),
        "{}",
        stdout(&output)
    );

    let root = own_glab_workspace();
    stub(
        &root,
        "glab",
        "#!/bin/sh\n\
         if [ \"$1 $2\" = \"alias list\" ]; then echo 'mc: mr note $1 -m \"$2\"'; exit 0; fi\n\
         echo \"glab ran: $*\"\n",
    );
    let output = shim(&root, &["glab", "mc", "5", zw]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    let output = shim(&root, &["glab", "mc", "5", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));
}

#[test]
fn a_glab_alias_table_must_expose_the_complete_expansion() {
    let root = own_glab_workspace();
    stub(
        &root,
        "glab",
        "#!/bin/sh\n\
         if [ \"$1 $2\" = \"alias list\" ]; then cat \"$(dirname \"$0\")/../aliases.txt\"; exit 0; fi\n\
         echo \"glab ran: $*\"\n",
    );
    // glab's table uses an empty first cell for continuation rows, both
    // when wrapping at a column boundary and for a literal newline.
    for aliases in [
        "Alias\tCommand\nmc\tmr note 5 -m safe\n  \t--message x\u{200B}y\n",
        "Alias\tCommand\nmc\tmr note 5 -m \"safe\n  \tx\u{200B}y\"\n",
        // A first-line-only reader would also miss a later shell command.
        "Alias\tCommand\nmc\tmr note 5 -m safe\n  \t!shell command\n",
        // An unread list cannot prove that an unknown verb is no alias.
        "Alias\tCommand\nmc mr note 5 -m safe\n",
    ] {
        std::fs::write(root.join("aliases.txt"), aliases).unwrap();
        for word in ["mc", "unknown"] {
            let output = shim(&root, &["glab", word]);
            assert_eq!(code(&output), 2, "{aliases:?}: {}", stderr(&output));
            assert!(
                stderr(&output).contains("continuation or unread row"),
                "{}",
                stderr(&output)
            );
            assert!(
                !stdout(&output).contains("glab ran:"),
                "{}",
                stdout(&output)
            );
        }
    }
    // The same real table shape remains usable for ordinary aliases,
    // including long values when glab prints them without wrapping.
    for message in [
        "safe".to_owned(),
        "safe ".repeat(30),
        "x\u{200B}y".to_owned(),
    ] {
        std::fs::write(
            root.join("aliases.txt"),
            format!("Alias\tCommand\nmc\tmr note 5 -m \"{message}\"\nother\tmr list\n"),
        )
        .unwrap();
        let output = shim(&root, &["glab", "mc"]);
        let expected = i32::from(message.contains('\u{200B}'));
        assert_eq!(code(&output), expected, "{}", stderr(&output));
        assert_eq!(stdout(&output).contains("glab ran:"), expected == 0);
    }
}

/// `shim`, with `input` on its stdin -- a file, which is not a terminal.
fn shim_fed(root: &Path, args: &[&str], input: &str) -> Output {
    let fed = root.join("stdin.txt");
    std::fs::write(&fed, input).unwrap();
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("shim")
        .args(args)
        .current_dir(root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_SHIM_INNER")
        .stdin(Stdio::from(std::fs::File::open(&fed).unwrap()))
        .output()
        .unwrap()
}

#[test]
fn a_note_given_no_message_is_read_off_stdin_as_glab_reads_it() {
    // `glab`'s `NoteBodyFromStdinOrEditor`: with no message, or one that is
    // only white space, and stdin not a terminal, the note is what is on
    // stdin. The shim saw no body flag, stood in as an editor that never
    // opened, and the note went out unread.
    let zw = "x\u{200B}y";
    let root = own_glab_workspace();
    stub(
        &root,
        "glab",
        "#!/bin/sh\necho \"glab ran: $* stdin=[$(cat)]\"\n",
    );
    for form in [
        vec!["glab", "mr", "note", "1"],
        vec!["glab", "mr", "comment", "1"],
        vec!["glab", "mr", "note", "create", "1"],
        vec!["glab", "mr", "note", "update", "1", "2"],
        vec!["glab", "mr", "note", "draft", "create", "1"],
        vec!["glab", "mr", "note", "draft", "update", "1", "2"],
        // A blank message is no message: each verb trims it.
        vec!["glab", "mr", "note", "draft", "create", "1", "-m", " "],
        vec!["glab", "mr", "note", "1", "--message=\t"],
        // The last `-m` is the one the verb reads.
        vec!["glab", "mr", "note", "create", "1", "-m", "ok", "-m", ""],
        // `--resolve 0x0` resolves nothing, and the note is written.
        vec!["glab", "mr", "note", "1", "--resolve", "0x0"],
    ] {
        let output = shim_fed(&root, &form, &format!("{zw}\n"));
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("glab ran:"), "{form:?}");
    }
    // A clean body is handed to the command whole, and no editor is offered.
    let output = shim_fed(
        &root,
        &["glab", "mr", "note", "draft", "create", "1"],
        "fine\n",
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("stdin=[fine]"),
        "{}",
        stdout(&output)
    );
    assert!(!stderr(&output).contains("editor"), "{}", stderr(&output));
    // A message given, `--attach`, or a thread resolved keeps the verb off
    // stdin, so the shim leaves it for the command.
    for form in [
        vec!["glab", "mr", "note", "1", "-m", "ok"],
        vec!["glab", "mr", "note", "create", "1", "--attach", "a.png"],
        vec!["glab", "mr", "note", "1", "--resolve", "12"],
    ] {
        let output = shim_fed(&root, &form, &format!("{zw}\n"));
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(
            stdout(&output).contains(&format!("stdin=[{zw}]")),
            "{form:?}: {}",
            stdout(&output)
        );
    }
}

/// A `gh` workspace whose `gh alias list` prints `aliases`, as gh 2 prints
/// them: the YAML its config holds them in.
fn gh_with_aliases(aliases: &str) -> PathBuf {
    let root = own_gh_workspace();
    std::fs::write(root.join("aliases.yml"), aliases).unwrap();
    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         if [ \"$1 $2\" = \"alias list\" ]; then cat \"$(dirname \"$0\")/../aliases.yml\"; exit 0; fi\n\
         printf 'gh ran: %s\\n' \"$*\"\n",
    );
    root
}

#[test]
fn a_gh_alias_list_is_read_as_the_yaml_gh_prints() {
    // Read as lines, `note2` kept its quotes, `ml` was the expansion `|-`,
    // and `sh1` did not start with the `!` that refuses a shell alias.
    let zw = "x\u{200B}y";
    let root = gh_with_aliases(
        "'a:b': pr comment $1 -b $2\n\
         ml: |-\n    pr comment $1\n    -b $2\n\
         note2: 'pr comment $1 --body \"Note: $2\"'\n\
         q: 'pr comment 5 --body \"x: y\"'\n\
         sh1: '!echo hi'\n",
    );
    for form in [
        vec!["gh", "note2", "5", zw],
        vec!["gh", "q", "-b", zw],
        vec!["gh", "ml", "5", zw],
        vec!["gh", "a:b", "5", zw],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    let output = shim(&root, &["gh", "sh1"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("shell command"),
        "{}",
        stderr(&output)
    );
    let output = shim(&root, &["gh", "note2", "5", "fine"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran: note2 5 fine"));

    // Output that is not a map of names to expansions is not read some other
    // way.
    let root = gh_with_aliases("co\tpr checkout\n");
    let output = shim(&root, &["gh", "co", "5"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not the YAML map"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"));
}

#[test]
fn a_gh_alias_nested_under_a_command_group_is_read() {
    // `gh alias set 'pr say' 'pr comment $1 -b $2'` puts `say` under `pr`.
    let zw = "x\u{200B}y";
    let root = gh_with_aliases("pr say: pr comment $1 -b $2\nrepo a b: repo view\n");
    let output = shim(&root, &["gh", "pr", "say", "5", zw]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    let output = shim(&root, &["gh", "pr", "say", "5", "fine"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran: pr say 5 fine"));
    // A name of three words is deeper than the shim reads.
    let output = shim(&root, &["gh", "repo", "a", "b"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("more than two words"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_gh_alias_that_names_another_alias_is_followed() {
    // `gh` runs an expansion through its root command again, so `a1` runs
    // `a2`, which comments.
    let zw = "x\u{200B}y";
    let chain = (0..9)
        .map(|depth| format!("d{depth}: d{} $1", depth + 1))
        .collect::<Vec<_>>()
        .join("\n");
    let root = gh_with_aliases(&format!(
        "a1: a2 $1\na2: pr comment 5 -b\n{chain}\nd9: pr comment 5 -b\nl1: l2\nl2: l1\n"
    ));
    let output = shim(&root, &["gh", "a1", zw]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    let output = shim(&root, &["gh", "a1", "fine"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran: a1 fine"));
    // A loop, and a chain longer than the shim follows, are exit 2.
    let output = shim(&root, &["gh", "l1"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("to itself"), "{}", stderr(&output));
    let output = shim(&root, &["gh", "d0", "fine"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("deep"), "{}", stderr(&output));
    let output = shim(&root, &["gh", "d2", zw]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

#[test]
fn an_alias_argument_is_split_as_gh_splits_it() {
    // `google/shlex` reads a `#` that opens a word as a comment to the end of
    // the line, so `gh hash '5 #c -R' -b X` runs `pr comment 5 -b X`. Kept as
    // a word, `-R` took `-b` and `X` was read as an operand.
    let zw = "x\u{200B}y";
    let root = gh_with_aliases("hash: pr comment $1\npc: pr comment $1 -b \"$2\"\n");
    let output = shim(&root, &["gh", "hash", "5 #c -R", "-b", zw]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    // A `#` inside a word, or inside quotes, is a letter.
    let output = shim(&root, &["gh", "pc", "5", &format!("see #12 {zw}")]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let output = shim(&root, &["gh", "pc", "5", "see #12"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    // A backslash escapes the character after it, in double quotes too, and
    // is read as gh reads it rather than refused.
    let output = shim(&root, &["gh", "pc", "5", "a\\b"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran: pc 5 a\\b"));
    // One that leaves the quote open is refused by gh, and here.
    let output = shim(&root, &["gh", "pc", "5", "a\\"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("unclosed quote or ends in a backslash"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_glab_merge_says_which_commit_message_the_forge_composes_unread() {
    let root = own_glab_workspace();
    // `-mWIP` is a message given: it is read, and nothing is said about one
    // the forge composes.
    let output = shim(&root, &["glab", "mr", "merge", "1", "-mFix it"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("not checked"),
        "{}",
        stderr(&output)
    );
    let output = shim(&root, &["glab", "mr", "merge", "1", "-mFix \u{202E}it"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));

    // `-m` is the merge commit's message; a squash commit's is
    // `--squash-message`, and GitLab writes one where it is not given.
    let output = shim(
        &root,
        &["glab", "mr", "merge", "1", "--squash", "-m", "Fix it"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("squash commit message the forge composes for it was not checked"),
        "{}",
        stderr(&output)
    );
    let output = shim(
        &root,
        &[
            "glab",
            "mr",
            "merge",
            "1",
            "-s",
            "--squash-message",
            "Fix it",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains(
            "merge commit message the forge composes for it, where it writes one, was not checked"
        ),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("squash commit message"),
        "{}",
        stderr(&output)
    );
    let output = shim(
        &root,
        &[
            "glab",
            "mr",
            "merge",
            "1",
            "-s",
            "--squash-message",
            "Fix it",
            "-m",
            "Merge it",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("not checked"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_raw_field_is_sent_as_written_and_only_a_typed_one_reads_its_file() {
    let root = gh_stub_workspace(&GH_TITLE_POLICY.replace(
        "match = [\"pr:create\", \"pr:merge\"]",
        "match = [\"pr:create\", \"pr:merge\", \"api:*\"]",
    ));
    std::fs::write(root.join("notes.md"), "Fix \u{202E}txt.exe\n").unwrap();
    // `-f body=@notes.md` sends the eleven characters `@notes.md`.
    for flag in ["-f", "--raw-field"] {
        let output = shim(
            &root,
            &["gh", "api", "repos/o/r/issues", flag, "body=@notes.md"],
        );
        assert_eq!(code(&output), 0, "{flag}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{flag}");
    }
    // `-F body=@notes.md` sends the file.
    for flag in ["-F", "--field"] {
        let output = shim(
            &root,
            &["gh", "api", "repos/o/r/issues", flag, "body=@notes.md"],
        );
        assert_eq!(code(&output), 1, "{flag}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+202E"),
            "{flag}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{flag}");
    }
}

/// Run each form, and require it refused for the U+200B it publishes with the
/// stub never reached.
fn refuses_each(root: &Path, forms: &[Vec<&str>], ran: &str) {
    for form in forms {
        let output = shim(root, form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains("U+200B"),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains(ran), "{form:?}");
    }
}

#[test]
fn a_placeholder_of_the_calls_own_is_judged_as_the_value_glab_sends() {
    // `glab` puts `--placeholder` values into the typed fields that name
    // them, and the field was judged as `:t`.
    let zw = "x\u{200B}y";
    let root = own_glab_workspace();
    let defined = format!("t={zw}");
    let paired = format!("--placeholder=t={zw}");
    let post = ["glab", "api", "-X", "POST", "projects/1/issues"];
    let with = |rest: &[&'static str], tail: Vec<&str>| -> Vec<String> {
        post.iter()
            .chain(rest)
            .map(|word| (*word).to_owned())
            .chain(tail.into_iter().map(str::to_owned))
            .collect()
    };
    let forms: Vec<Vec<String>> = vec![
        with(&["-F", "title=:t", "--placeholder"], vec![&defined]),
        with(&["-F", "description=see :t here"], vec![&paired]),
        with(&["--field", "title=:t", "--placeholder"], vec![&defined]),
        // In a JSON value, each string and key is filled after decoding.
        with(&["-F", r#"labels=[":t"]"#, "--placeholder"], vec![&defined]),
        with(
            &["-F", r#"position={":t":"1"}"#, "--placeholder"],
            vec![&defined],
        ),
    ];
    let forms: Vec<Vec<&str>> = forms
        .iter()
        .map(|form| form.iter().map(String::as_str).collect())
        .collect();
    refuses_each(&root, &forms, "glab ran:");
    // A raw field is sent as written, and so is `:t` with nothing defined.
    for form in [
        vec![
            "glab",
            "api",
            "-X",
            "POST",
            "projects/1/issues",
            "-f",
            "title=:t",
            "--placeholder",
            &defined,
        ],
        vec![
            "glab",
            "api",
            "-X",
            "POST",
            "projects/1/issues",
            "-F",
            "title=:t",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("glab ran:"), "{form:?}");
    }
}

#[test]
fn a_json_field_glab_decodes_is_judged_by_the_strings_it_decodes_to() {
    // A JSON escape for U+200B is six ASCII characters on the command line,
    // and the character itself in what `glab` sends.
    let escaped = format!("a{}u200bb", '\\');
    let labels = format!("labels=[\"{escaped}\"]");
    let described = format!("description={{\"x\":\"{escaped}\"}}");
    let root = own_glab_workspace();
    refuses_each(
        &root,
        &[
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                &labels,
            ],
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                &described,
            ],
        ],
        "glab ran:",
    );
}

#[test]
fn the_current_branch_a_placeholder_puts_in_is_judged() {
    let zw = "x\u{200B}y";
    let head = format!("refs/heads/{zw}");
    let root = own_glab_workspace();
    support::git(&root, &["symbolic-ref", "HEAD", &head]);
    refuses_each(
        &root,
        &[
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                "title=:branch",
            ],
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                "description=on :branch",
            ],
        ],
        "glab ran:",
    );
    let root = own_gh_workspace();
    support::git(&root, &["symbolic-ref", "HEAD", &head]);
    refuses_each(
        &root,
        &[
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues",
                "-F",
                "title={branch}",
            ],
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues",
                "-F",
                "body=on :branch",
            ],
        ],
        "gh ran:",
    );
    // A raw field is sent as written.
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues",
            "-f",
            "title={branch}",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    // With no branch checked out there is nothing to read, and the command
    // cannot read one either: exit 2, never a pass.
    std::fs::write(root.join("f.txt"), "x").unwrap();
    support::git(&root, &["checkout", "-q", "-b", "main"]);
    support::git(&root, &["add", "f.txt"]);
    support::git(
        &root,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.test",
            "commit",
            "-q",
            "-m",
            "x",
        ],
    );
    support::git(&root, &["checkout", "-q", "--detach"]);
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues",
            "-F",
            "title={branch}",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no branch is checked out"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn the_repository_names_a_placeholder_puts_in_are_judged_for_every_remote() {
    let zw = "x\u{200B}y";
    let root = own_gh_workspace();
    // No remote: nothing names the current repository, and exit 2.
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues",
            "-F",
            "body=see {owner}/{repo}",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no remote here names a repository"),
        "{}",
        stderr(&output)
    );
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues",
            "-F",
            "body=see {owner}/{repo}",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    // A second remote the command may take for the current repository is
    // read too.
    let url = format!("https://github.com/acme/{zw}.git");
    support::git(&root, &["remote", "add", "upstream", &url]);
    refuses_each(
        &root,
        &[vec![
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues",
            "-F",
            "body=see {owner}/{repo}",
        ]],
        "gh ran:",
    );
    let root = own_glab_workspace();
    let url = format!("git@gitlab.com:group/{zw}/widget.git");
    support::git(&root, &["remote", "add", "origin", &url]);
    refuses_each(
        &root,
        &[
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                "description=:fullpath",
            ],
            vec![
                "glab",
                "api",
                "graphql",
                "-F",
                r#"input={"projectPath":":namespace/:repo"}"#,
            ],
        ],
        "glab ran:",
    );
}

#[test]
fn the_alt_text_and_name_an_attachment_publishes_are_judged() {
    // A comment that attaches a file needs no body; the alt text `gh` writes
    // for the image was the whole of what it published.
    let zw = "x\u{200B}y";
    let alt = format!("./a.png#{zw}");
    let named = format!("./{zw}.png");
    let root = own_gh_workspace();
    refuses_each(
        &root,
        &[
            vec!["gh", "issue", "comment", "12", "--attach", &alt],
            vec!["gh", "issue", "comment", "12", &format!("--attach={alt}")],
            vec![
                "gh", "pr", "create", "-t", "ok", "-b", "ok", "--attach", &named,
            ],
            vec!["gh", "pr", "comment", "1", "-b", "ok", "--attach", &alt],
            vec!["gh", "issue", "edit", "3", "--attach", &alt],
        ],
        "gh ran:",
    );
    // A file whose name holds a `#` is that file, and the alt follows it.
    std::fs::write(root.join("a#b.png"), "x").unwrap();
    let output = shim(
        &root,
        &[
            "gh", "issue", "comment", "12", "-b", "ok", "--attach", "a#b.png",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    refuses_each(
        &root,
        &[vec![
            "gh",
            "issue",
            "comment",
            "12",
            "-b",
            "ok",
            "--attach",
            &format!("a#b.png#{zw}"),
        ]],
        "gh ran:",
    );
    let output = shim(
        &root,
        &[
            "gh",
            "issue",
            "comment",
            "12",
            "-b",
            "ok",
            "--attach",
            "./a.png#A chart",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    // `glab` uploads the file under its name, which GitLab writes into the
    // reference.
    let root = own_glab_workspace();
    refuses_each(
        &root,
        &[
            vec![
                "glab", "mr", "note", "create", "1", "-m", "ok", "--attach", &named,
            ],
            vec!["glab", "issue", "note", "1", "-m", "ok", "--attach", &named],
            vec![
                "glab", "mr", "create", "-t", "ok", "-d", "ok", "--attach", &named,
            ],
        ],
        "glab ran:",
    );
    let output = shim(
        &root,
        &["glab", "issue", "note", "1", "-m", "ok", "--attach", "-"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn the_label_and_name_a_release_asset_publishes_are_judged() {
    let zw = "x\u{200B}y";
    let root = own_gh_workspace();
    let labelled = format!("./dist.zip#{zw}");
    let named = format!("./{zw}.zip");
    refuses_each(
        &root,
        &[
            vec!["gh", "release", "create", "v1.0.0", "-n", "ok", &labelled],
            vec![
                "gh", "release", "create", "v1.0.0", "-n", "ok", "./a.zip", &named,
            ],
            vec![
                "gh", "release", "create", "-n", "ok", "v1.0.0", "--", &named,
            ],
        ],
        "gh ran:",
    );
    // The tag is no asset, and a label in plain words is published fine.
    let output = shim(
        &root,
        &[
            "gh",
            "release",
            "create",
            "v1.0.0",
            "-n",
            "ok",
            "./dist.zip#Linux build",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    // A pattern `gh` expands itself names files the command line does not.
    let output = shim(
        &root,
        &[
            "gh",
            "release",
            "create",
            "v1.0.0",
            "-n",
            "ok",
            "dist/*.zip",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("let the shell expand the pattern"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

/// Run each form, and require it exit 2 with `says` on stderr and the stub
/// never reached.
fn unreadable_each(root: &Path, forms: &[Vec<&str>], says: &str, ran: &str) {
    for form in forms {
        let output = shim(root, form);
        assert_eq!(code(&output), 2, "{form:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(says),
            "{form:?}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains(ran), "{form:?}");
    }
}

#[test]
fn a_json_value_this_shim_cannot_decode_is_exit_2_and_never_judged_as_written() {
    // `glab` and the forge decode what serde refuses: a lone surrogate, a
    // number past a double, nesting 128 deep. Judged as written, the U+200B
    // escape beside one of them was six ASCII characters, and it ran.
    let escape = |code: &str| format!("{}u{code}", '\\');
    let zw = format!("\"a{}b\"", escape("200b"));
    let surrogate = format!("[{zw},\"{}\"]", escape("d800"));
    let huge = format!("[{zw},1e999]");
    let deep = format!("{}{zw}{}", "[".repeat(128), "]".repeat(128));
    let root = own_glab_workspace();
    let fields: Vec<String> = [&surrogate, &huge, &deep]
        .iter()
        .map(|value| format!("labels={value}"))
        .collect();
    let forms: Vec<Vec<&str>> = fields
        .iter()
        .map(|field| {
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues",
                "-F",
                field,
            ]
        })
        .collect();
    unreadable_each(
        &root,
        &forms,
        "`-F labels=...` is read as JSON",
        "glab ran:",
    );
    // `glab` sends every `--input` body as JSON, so one that is not is exit 2.
    std::fs::write(root.join("body.txt"), "plain words").unwrap();
    unreadable_each(
        &root,
        &[vec![
            "glab",
            "api",
            "-X",
            "POST",
            "projects/1/issues",
            "--input",
            "body.txt",
        ]],
        "is sent as a JSON body",
        "glab ran:",
    );

    let root = own_gh_workspace();
    for (name, value) in [("surrogate", &surrogate), ("huge", &huge), ("deep", &deep)] {
        std::fs::write(
            root.join(format!("{name}.json")),
            format!("{{\"body\":{value}}}"),
        )
        .unwrap();
    }
    unreadable_each(
        &root,
        &[
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues",
                "--input",
                "surrogate.json",
            ],
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues",
                "--input",
                "huge.json",
            ],
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues",
                "--input",
                "deep.json",
            ],
        ],
        "is read as JSON by the forge",
        "gh ran:",
    );
    // A `gh` body that is not JSON at all is still judged whole, as before.
    std::fs::write(root.join("notes.md"), "plain words").unwrap();
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "markdown/raw",
            "--input",
            "notes.md",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_repository_placeholder_is_judged_against_every_source_the_command_may_read() {
    // Which remote `gh` or `glab` takes, and how it reads its url, is the
    // command's own rule. Every source is judged, so a reading that decoded
    // no escape, cut a url at a `:`, ignored a saved resolution or skipped
    // a remote with no repository in its fetch url let the name through.
    let zw = "x\u{200B}y";
    let body = [
        "gh",
        "api",
        "-X",
        "POST",
        "repos/o/r/issues",
        "-F",
        "title={repo}",
    ];
    let fresh_gh = |remotes: &[(&str, &str)], config: &[(&str, &str)]| {
        let root = own_gh_workspace();
        for (name, url) in remotes {
            support::git(&root, &["remote", "add", name, url]);
        }
        for (key, value) in config {
            support::git(&root, &["config", key, value]);
        }
        root
    };
    for root in [
        fresh_gh(
            &[("origin", "https://github.com/acme/%E2%80%8Bwidget.git")],
            &[],
        ),
        fresh_gh(
            &[("origin", "git@github.com:%E2%80%8Bacme/widget.git")],
            &[],
        ),
        fresh_gh(
            &[(
                "origin",
                &format!("https://github.com/a{zw}:acme/widget.git"),
            )],
            &[],
        ),
        fresh_gh(
            &[
                ("upstream", "/srv/mirror.git"),
                ("origin", "https://github.com/acme/widget.git"),
            ],
            &[(
                "remote.upstream.pushurl",
                &format!("https://github.com/acme/{zw}.git"),
            )],
        ),
        fresh_gh(
            &[("origin", "https://github.com/acme/widget.git")],
            &[("remote.origin.gh-resolved", &format!("acme/{zw}"))],
        ),
    ] {
        refuses_each(&root, &[body.to_vec()], "gh ran:");
    }
    // `GH_REPO`, spelt as a url with an escape in it.
    let root = fresh_gh(&[("origin", "https://github.com/acme/widget.git")], &[]);
    let output = shim_with(
        &root,
        &body,
        &[("GH_REPO", "https://github.com/acme/%E2%80%8Bwidget")],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    // A clean remote, and the documented GraphQL spelling, still run.
    for form in [
        body.to_vec(),
        vec![
            "gh",
            "api",
            "graphql",
            "-F",
            "owner={owner}",
            "-F",
            "name={repo}",
            "-f",
            "query=q",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 0, "{form:?}: {}", stderr(&output));
    }

    let post = [
        "glab",
        "api",
        "-X",
        "POST",
        "projects/1/issues",
        "-F",
        "title=:repo",
    ];
    let fresh_glab = |url: &str, config: &[(&str, &str)]| {
        let root = own_glab_workspace();
        support::git(&root, &["remote", "add", "origin", url]);
        for (key, value) in config {
            support::git(&root, &["config", key, value]);
        }
        root
    };
    for root in [
        fresh_glab("https://gitlab.com/acme/%E2%80%8Bwidget.git", &[]),
        fresh_glab(&format!("https://gitlab.com/a{zw}:grp/sub/widget.git"), &[]),
        fresh_glab(
            "https://gitlab.com/acme/widget.git",
            &[(
                "remote.origin.glab-resolved-base",
                &format!("base:acme/{zw}"),
            )],
        ),
        fresh_glab(
            "https://gitlab.com/acme/widget.git",
            &[("remote.origin.glab-resolved", &format!("base:acme/{zw}"))],
        ),
    ] {
        refuses_each(&root, &[post.to_vec()], "glab ran:");
    }
    // `glab api` reads no `GITLAB_REPO`, so with no remote there is nothing
    // to read the name from, whatever it says.
    let root = own_glab_workspace();
    let output = shim_with(&root, &post, &[("GITLAB_REPO", "acme/widget")]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no remote here names a repository"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_release_upload_judges_asset_labels_and_file_names() {
    let root = own_gh_workspace();
    let label = "./asset.zip#a\u{200B}b";
    let name = "./a\u{200B}b.zip";
    refuses_each(
        &root,
        &[
            vec!["gh", "release", "upload", "v1", label],
            vec!["gh", "release", "upload", "--clobber", "v1", name],
            vec!["gh", "release", "upload", "v1", "--", label],
        ],
        "gh ran:",
    );
    unreadable_each(
        &root,
        &[vec!["gh", "release", "upload", "v1", "dist/*.zip"]],
        "let the shell expand the pattern",
        "gh ran:",
    );
    let output = shim(
        &root,
        &["gh", "release", "upload", "v1", "./asset.zip#Linux"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(!stderr(&output).contains("editor"), "{}", stderr(&output));
}

#[test]
fn a_release_judges_a_new_tag_separately_from_its_title() {
    let root = own_gh_workspace();
    let tag = "v1\u{200B}";
    refuses_each(
        &root,
        &[
            vec!["gh", "release", "create", tag, "-n", "ok"],
            vec![
                "gh",
                "release",
                "create",
                "-t",
                "clean title",
                "-n",
                "ok",
                tag,
            ],
            vec!["gh", "release", "create", "--verify-tag", tag, "-n", "ok"],
            vec!["gh", "release", "edit", "v1", "--tag", tag, "-n", "ok"],
            vec![
                "gh",
                "release",
                "edit",
                "v1",
                "--tag=v2\u{200B}",
                "-n",
                "ok",
            ],
        ],
        "gh ran:",
    );
    let output = shim(&root, &["gh", "release", "create", "v1", "-n", "ok"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    let policy = root.join("policy/principles.toml");
    let mut text = std::fs::read_to_string(&policy).unwrap();
    text.push_str(
        r#"
[rule.title-shape]
message = "use the release title"
require_regexp = '^Release title$'
subjects = ["title"]
command.before = ["gh"]
command.scope = "always"
"#,
    );
    std::fs::write(policy, text).unwrap();
    let output = shim(
        &root,
        &[
            "gh",
            "release",
            "create",
            "v1",
            "-t",
            "Release title",
            "-n",
            "ok",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn an_alt_text_or_asset_label_of_unicode_blanks_alone_is_judged() {
    // Rust's `trim` strips U+0085 and U+000B, so text made of nothing else
    // read as empty and was never handed to the rule. `gh` publishes it.
    let root = own_gh_workspace();
    for blank in ['\u{85}', '\u{b}'] {
        let alt = format!("./a.png#{blank}");
        let label = format!("./dist.zip#{blank}");
        let name = format!("U+{:04X}", u32::from(blank));
        for form in [
            vec!["gh", "issue", "comment", "12", "-b", "ok", "--attach", &alt],
            vec!["gh", "release", "create", "v1.0.0", "-n", "ok", &label],
            vec!["gh", "release", "upload", "v1.0.0", &label],
        ] {
            let output = shim(&root, &form);
            assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
            assert!(
                stderr(&output).contains(&name),
                "{form:?}: {}",
                stderr(&output)
            );
            assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
        }
    }
}

#[test]
fn the_endpoints_query_string_is_judged_as_published_text() {
    // `glab` fills `:t` in the endpoint, query string included, and a forge
    // reads a query parameter as it reads a field.
    let zw = "a\u{200B}b";
    let literal = format!("projects/1/issues?title={zw}");
    let defined = format!("t={zw}");
    let root = own_glab_workspace();
    refuses_each(
        &root,
        &[
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues?title=:t",
                "--placeholder",
                &defined,
            ],
            vec!["glab", "api", "-X", "POST", &literal],
            vec![
                "glab",
                "api",
                "-X",
                "POST",
                "projects/1/issues?title=a%E2%80%8Bb",
            ],
        ],
        "glab ran:",
    );
    let output = shim(
        &root,
        &[
            "glab",
            "api",
            "-X",
            "POST",
            "projects/1/issues?title=plain+words",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));

    let root = own_gh_workspace();
    let literal = format!("repos/o/r/issues?title={zw}");
    refuses_each(
        &root,
        &[
            vec!["gh", "api", "-X", "POST", &literal],
            vec![
                "gh",
                "api",
                "-X",
                "POST",
                "repos/o/r/issues?title=a%E2%80%8Bb",
                "-f",
                "body=ok",
            ],
        ],
        "gh ran:",
    );
    support::git(
        &root,
        &["symbolic-ref", "HEAD", &format!("refs/heads/{zw}")],
    );
    refuses_each(
        &root,
        &[vec![
            "gh",
            "api",
            "-X",
            "POST",
            "repos/o/r/issues?title={branch}",
        ]],
        "gh ran:",
    );
}

#[test]
fn a_switch_that_publishes_text_from_outside_the_command_line_is_exit_2() {
    let root = own_gh_workspace();
    unreadable_each(
        &root,
        &[vec![
            "gh",
            "release",
            "create",
            "v1.0.0",
            "--notes-from-tag",
        ]],
        "pass the text with `--notes`/`-n` instead",
        "gh ran:",
    );
    // Notes GitHub composes are not text from a source on this machine.
    let output = shim(
        &root,
        &["gh", "release", "create", "v1.0.0", "--generate-notes"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    let root = own_glab_workspace();
    unreadable_each(
        &root,
        &[
            vec!["glab", "mr", "create", "--recover", "-t", "ok", "-d", "ok"],
            vec![
                "glab",
                "issue",
                "create",
                "-t",
                "ok",
                "-d",
                "ok",
                "--recover=true",
            ],
        ],
        "`--description`/`-d` instead",
        "glab ran:",
    );
}

#[test]
fn a_gitlab_merge_message_field_is_a_subject_line_and_a_body() {
    let root = own_glab_workspace();
    let subject = format!("squash_commit_message={LOOKALIKE}\n\nThe body.");
    let output = shim(
        &root,
        &[
            "glab",
            "api",
            "-X",
            "PUT",
            "projects/o%2Fr/merge_requests/1/merge",
            "-f",
            &subject,
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );
    let body = format!("merge_commit_message=Fix the cache\n\n{LOOKALIKE} in the body.");
    let output = shim(
        &root,
        &[
            "glab",
            "api",
            "-X",
            "PUT",
            "projects/o%2Fr/merge_requests/1/merge",
            "-f",
            &body,
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("glab ran:"), "{}", stdout(&output));
}

/// A workspace whose `gh` is a stub that says it ran, and with no `uphold` on
/// PATH, so a `text-guards` consultation is the compiled-in one.
fn gh_stub_workspace(policy: &str) -> PathBuf {
    let root = workspace(policy);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    forge_stub(&root);
    root
}

/// The titles a forge turns into commit subjects with no local hook in the
/// way: a pull-request title, which a squash merge makes the subject, and
/// `gh pr merge --subject`, which is one.
const GH_TITLE_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"

[rule.no-published-markers.command]
before = ["gh"]

[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]

[[shim]]
command = "gh"
match = ["pr:create", "pr:merge"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
scope = "always"

  [[shim.verbs]]
  match = ["pr:merge"]
  text_flags = ["-b", "--body"]
  title_flags = ["-t", "--subject"]
"#;

const LOOKALIKE: &str = "Fix the c\u{0430}che";

#[test]
fn a_lookalike_in_a_squash_merge_subject_is_refused_and_gh_never_runs() {
    let root = gh_stub_workspace(GH_TITLE_POLICY);
    let output = shim(
        &root,
        &["gh", "pr", "merge", "7", "--squash", "--subject", LOOKALIKE],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn a_lookalike_in_a_pull_request_title_is_refused_and_gh_never_runs() {
    let root = gh_stub_workspace(GH_TITLE_POLICY);
    let output = shim(&root, &["gh", "pr", "create", "--title", LOOKALIKE]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CYRILLIC SMALL LETTER A"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn the_same_lookalike_in_a_body_is_prose_and_gh_runs() {
    let root = gh_stub_workspace(GH_TITLE_POLICY);
    let output = shim(
        &root,
        &[
            "gh",
            "pr",
            "create",
            "--title",
            "Fix the cache",
            "--body",
            LOOKALIKE,
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

// ── per-rule scope: the rule says when it applies ────────────────────

/// A table whose own scope never holds, and one rule that applies anyway.
/// The shape two workspaces hand-rolled an agent hook for: `public-target`
/// tables over an all-private fleet, and two rules that should read every
/// egress regardless.
const WIDER_RULE_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["faux"]
command.scope = "always"

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = { command = { command = "exit 1" } }
"#;

#[test]
fn a_rule_scoped_always_applies_where_the_table_stands_down() {
    let root = workspace(WIDER_RULE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let refused = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );

    let clean = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));
}

/// The other direction: the table applies, one rule's own scope does not, and
/// that rule alone is stood down.
const NARROWER_RULE_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
builtin = "text-guards"
command.before = ["faux"]
command.scope = { command = { command = "exit 1" } }

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title", "-b", "--body"]
scope = "always"
"#;

#[test]
fn a_rule_whose_own_scope_does_not_hold_is_stood_down_alone() {
    // The policy answered: this check does not apply to this destination.
    // The marker walks through because the ONLY rule for it stood down --
    // which is the declared behaviour, not a gap.
    let root = workspace(NARROWER_RULE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let output = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

// ── prose rules at the command seam ──────────────────────────────────

/// A shape rule over the body a command is about to publish.
///
/// The body reaches the checker as PROSE, which is what a pull-request body is:
/// a wrapped paragraph is unwrapped before the pattern sees it, and a fenced
/// example is an example rather than an instance.
const PROSE_POLICY: &str = r#"
[rule.no-empty-hedge]
message = "state the claim, or state what is unknown about it"
prose_regexp = '(?i)\barguably\b'
command.before = ["faux"]

[[shim]]
command = "faux"
match = ["pr:create"]
title_flags = ["-t", "--title"]
text_flags = ["-b", "--body"]
scope = "always"
"#;

#[test]
fn a_prose_rule_refuses_a_shape_in_the_body_a_command_would_publish() {
    let root = workspace(PROSE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let refused = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "The count is taken once.\n\nArguably it is the one a reader wants.\n",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    let text = stderr(&refused);
    assert!(text.contains("no-empty-hedge"), "{text}");
    assert!(text.contains("text subject"), "{text}");

    // A body with no such shape publishes.
    let clean = shim(
        &root,
        &["faux", "pr", "create", "-b", "The count is taken once.\n"],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));
}

/// The two properties that make this prose and not bytes, at the seam.
///
/// A sentence wrapped by whatever composed the body still matches; a shape
/// quoted inside a fence is an example of the shape and is not one.
#[test]
fn a_wrapped_body_is_read_as_prose_and_a_fenced_example_is_not_an_instance() {
    let root = workspace(PROSE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let wrapped = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "The count is\nArguably wrong.\n",
        ],
    );
    assert_eq!(code(&wrapped), 1, "{}", stderr(&wrapped));

    let fenced = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "The rule refuses this shape:\n\n```\nArguably it is right.\n```\n",
        ],
    );
    assert_eq!(code(&fenced), 0, "{}", stderr(&fenced));
    assert!(stdout(&fenced).contains("faux ran:"), "{}", stdout(&fenced));
}

/// The waiver, which is what makes a refusal over prose acceptable: the rule is
/// wrong about one sentence and the operator says so on the invocation.
#[test]
fn upholds_allow_lets_one_invocation_past_a_prose_rule() {
    let root = workspace(PROSE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "shim",
            "faux",
            "pr",
            "create",
            "-b",
            "Arguably it is right.\n",
        ])
        .current_dir(&root)
        .env("PATH", path)
        .env("UPHOLD_ALLOW", "no-empty-hedge")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

// ── pattern rules at the command seam, and the title kind ────────────

/// The release-title shape this exists for: a format rule about one subject
/// kind, refusing before anything is published.
const TITLE_POLICY: &str = r#"
[rule.release-title-is-the-tag]
message = "title a release by its tag"
require_regexp = '^v[0-9]+\.[0-9]+\.[0-9]+$'
subjects = ["title"]
command.before = ["faux release create", "faux release edit"]

[[shim]]
command = "faux"
match = ["release:create", "release:edit"]
title_flags = ["-t", "--title"]
text_flags = ["-n", "--notes"]
scope = "always"
"#;

#[test]
fn a_title_format_rule_refuses_the_title_and_only_the_title() {
    let root = workspace(TITLE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    // A sentence where the tag should be: refused, naming the rule, the kind
    // and the pattern, and the command never runs.
    let refused = shim(
        &root,
        &[
            "faux",
            "release",
            "edit",
            "v1.9.0",
            "-t",
            "the seams a fleet held by hand",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        stderr(&refused).contains("title subject"),
        "{}",
        stderr(&refused)
    );

    // The tag itself passes.
    let clean = shim(
        &root,
        &["faux", "release", "create", "v2.0.0", "-t", "v2.0.0"],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));

    // And prose in the NOTES is not a title: the `subjects` filter keeps a
    // format rule about one kind away from every other.
    let notes = shim(
        &root,
        &[
            "faux",
            "release",
            "edit",
            "v1.9.0",
            "-n",
            "prose notes, full sentences",
        ],
    );
    assert_eq!(code(&notes), 0, "{}", stderr(&notes));
    assert!(stdout(&notes).contains("faux ran:"), "{}", stdout(&notes));
}

/// An empty title is a published title, and `require_regexp` is asked about it.
///
/// The skip in front of the checker loop is older than the pattern checks --
/// it was written when `exec` was the only kind, where "" is genuinely nothing
/// to hand a program. A `require_regexp` claims the subject MUST look a certain
/// way, so "" is the clearest violation it has, and skipping it made the one
/// rule that would have refused report clean instead: `-t ""` published a
/// release with no title, past a policy whose entire subject was the title.
#[test]
fn an_empty_title_does_not_walk_past_a_require_regexp() {
    let root = workspace(TITLE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();

    let refused = shim(&root, &["faux", "release", "create", "v3.0.0", "-t", ""]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        stderr(&refused).contains("title subject"),
        "{}",
        stderr(&refused)
    );

    // Whitespace is the same answer. The subject was given, and what it names
    // satisfies the pattern no better for having a space in it.
    let blank = shim(&root, &["faux", "release", "create", "v3.0.0", "-t", "   "]);
    assert_eq!(code(&blank), 1, "{}", stderr(&blank));

    // Not giving the flag at all is the case that stays untouched: no title
    // subject is collected, so no rule is asked and the command supplies its
    // own default. A rule cannot judge text that was never published.
    let absent = shim(&root, &["faux", "release", "create", "v3.0.0"]);
    assert_eq!(code(&absent), 0, "{}", stderr(&absent));
    assert!(stdout(&absent).contains("faux ran:"), "{}", stdout(&absent));
}

// ── what the shim does with the answers it collected ─────────────────

#[test]
fn a_shim_that_cannot_reach_the_real_command_does_not_exit_zero() {
    // A link is on PATH for the whole machine and outlives the command it
    // stands in front of: uninstall the real one and the link is still there.
    // The walk past ourselves then finds nothing to hand the process to, and
    // exiting 0 would be this shim reporting that a command ran when none did
    // -- the shape it exists to make impossible, arriving out of the
    // transparent half of the code.
    let root = workspace(POLICY);
    std::fs::remove_file(root.join("bin/faux")).unwrap();

    let checked = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&checked), 2, "{}", stderr(&checked));
    assert!(
        stderr(&checked).contains("could not find the real one on PATH"),
        "{}",
        stderr(&checked)
    );

    // And the reading that runs no checker at all lands in the same place,
    // still having said out loud that it could not tell which subcommand this
    // was. A could-not-look line followed by a silent 0 is the pair refused
    // here.
    let unclear = shim(
        &root,
        &["faux", "--fic-a", "x", "--fic-b", "y", "repo", "clone"],
    );
    assert_eq!(code(&unclear), 2, "{}", stderr(&unclear));
    assert!(
        stderr(&unclear).contains("This is not a pass."),
        "{}",
        stderr(&unclear)
    );
}

/// Two checkers over one invocation, so a bypass has something to leave alone.
const TWO_CHECKERS: &str = r#"
[rule.marker-in-the-body]
message = "remove the marker"
regexp = "Claude Code"
command.before = ["faux"]
# A pattern that names itself in the file it is declared in selects that
# file, which the load refuses. The rule is about what a command publishes.
files.exclude = ["policy/**"]

[rule.marker-again]
message = "remove the marker"
regexp = "Claude Code"
command.before = ["faux"]
files.exclude = ["policy/**"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title"]
scope = "always"
"#;

#[test]
fn a_bypass_switches_off_the_checker_it_names_and_no_other() {
    // UPHOLD_ALLOW names a rule, and the loop skips that rule. A bypass that
    // switched off the PASS rather than the checker would be an override
    // nobody asked for, granted by whoever typed the first rule's name.
    let root = workspace(TWO_CHECKERS);
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "shim",
            "faux",
            "pr",
            "create",
            "-t",
            "Generated with Claude Code",
        ])
        .current_dir(&root)
        .env("PATH", path)
        .env("UPHOLD_ALLOW", "marker-in-the-body")
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("marker-again"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("marker-in-the-body"),
        "the bypass reached a rule it was not named for: {}",
        stderr(&output)
    );
}

/// One rule that wrote its own scope beside one that did not.
const A_SCOPE_OF_ITS_OWN: &str = r#"
[rule.stood-down]
message = "would refuse anything at all"
regexp = "."
command.before = ["faux"]
command.scope = { command = { command = "exit 1" } }
files.exclude = ["policy/**"]

[rule.marker-in-the-title]
message = "remove the marker"
regexp = "Claude Code"
command.before = ["faux"]
files.exclude = ["policy/**"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title"]
scope = "always"
"#;

#[test]
fn a_rule_whose_scope_does_not_hold_does_not_stand_down_the_rule_beside_it() {
    // The scope is answered per rule and memoized per predicate, not decided
    // once for the invocation. `stood-down` would refuse this title -- its
    // pattern matches anything -- so a loop that read the wrong rule's answer
    // shows up here as a refusal naming it.
    let root = workspace(A_SCOPE_OF_ITS_OWN);
    let output = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("marker-in-the-title"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("stood-down"),
        "a rule whose own scope does not hold was consulted anyway: {}",
        stderr(&output)
    );
}

/// A rule about one subject kind, beside one about every kind.
const ONE_KIND_AND_EVERY_KIND: &str = r#"
[rule.release-title-is-the-tag]
message = "title a release by its tag"
require_regexp = '^v[0-9]+\.[0-9]+\.[0-9]+$'
subjects = ["title"]
command.before = ["faux"]

[rule.marker-anywhere]
message = "remove the marker"
regexp = "Claude Code"
command.before = ["faux"]
files.exclude = ["policy/**"]

[[shim]]
command = "faux"
match = ["release:create"]
title_flags = ["-t", "--title"]
text_flags = ["-n", "--notes"]
scope = "always"
"#;

#[test]
fn a_rule_about_one_kind_is_not_asked_about_the_subject_beside_it() {
    // `subjects` narrows every kind of checker the same way. Asked about the
    // notes, a title-shape rule refuses prose that was never a title and was
    // never going to look like a tag -- so the filter is what keeps a format
    // rule from becoming a rule about everything the invocation carries.
    let root = workspace(ONE_KIND_AND_EVERY_KIND);
    let output = shim(
        &root,
        &[
            "faux",
            "release",
            "create",
            "-t",
            "v1.2.3",
            "-n",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("marker-anywhere"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("release-title-is-the-tag"),
        "a title rule was asked about the notes: {}",
        stderr(&output)
    );
}

#[test]
fn an_empty_subject_is_not_handed_to_a_program_and_the_one_beside_it_still_is() {
    // A program handed "" on stdin is being asked to judge text that was never
    // published, so the skip stands for `exec` -- and it must not take the
    // rest of the invocation with it. The body here is a marker, and a walker
    // that stopped at the empty title would publish it.
    let root = workspace(
        r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["faux"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
title_flags = ["-t"]
text_flags = ["-b"]
scope = "always"
"#,
    );
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-t",
            "",
            "-b",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("refused a text subject"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("refused a title subject"),
        "an empty title was handed to a program: {}",
        stderr(&output)
    );
}

/// A `git`-shaped shim: positional refs rather than flag values.
const REF_POLICY: &str = r#"
[rule.no-customer-in-a-branch-name]
message = "name a branch for the work, not the customer"
regexp = "acme-outage"
subjects = ["ref"]
command.before = ["faux"]
files.exclude = ["policy/**"]

[[shim]]
command = "faux"
match = ["push:*"]
collect = "git-refs"
scope = "always"
"#;

#[test]
fn a_push_with_no_refspec_still_names_the_branch_it_is_publishing() {
    // With no refspec git pushes the current branch, so the name going out
    // appears nowhere in argv. Collecting only what was typed leaves the one
    // string this shim is standing in front of unread -- and it goes to the
    // ref list, the pull request the forge suggests, and every notification.
    let root = workspace(REF_POLICY);
    support::git(&root, &["checkout", "-q", "-b", "fix/acme-outage"]);

    let refused = shim(&root, &["faux", "push", "origin"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        stderr(&refused).contains("ref subject"),
        "{}",
        stderr(&refused)
    );

    // And a name that was typed is read from the position it was typed in,
    // rather than from the branch this checkout happens to be on.
    let clean = shim(&root, &["faux", "push", "origin", "topic"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran:"), "{}", stdout(&clean));
}

// ── the destination, not the text ────────────────────────────────────

/// A checker that judges WHERE an invocation publishes rather than what.
///
/// Every other policy in this file asks whether the text is safe. This one asks
/// whether the destination is a repository this workspace owns, which nothing
/// at this seam asked until it existed: an invocation carrying blameless prose
/// and `--repo other-owner/their-repo` satisfied every text checker and
/// published to a forge repository this workspace does not own.
///
/// `owner` is the pin, spelled with a neutral placeholder. `scope = "always"`
/// on the table, because whether a destination is yours is a fact about the
/// destination and not about its visibility.
const TARGET_POLICY: &str = r#"
[rule.unowned-forge-target]
builtin = "prevent-unowned-target"
owner = "example-user"
command.before = ["faux"]

[[shim]]
command = "faux"
match = ["issue:create"]
text_flags = ["-b", "--body"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"
"#;

/// `TARGET_POLICY` with extra lines on the rule, or with the pin taken off.
fn target_policy(fields: &str) -> String {
    TARGET_POLICY.replace(
        "owner = \"example-user\"\n",
        &format!("owner = \"example-user\"\n{fields}"),
    )
}

#[test]
fn a_destination_this_workspace_does_not_own_is_refused_and_the_command_never_runs() {
    // The gap this closes. The body is ordinary prose -- no marker, no host
    // name, nothing a text guard would say a word about -- and it was about to
    // be published on somebody else's repository.
    let root = workspace(TARGET_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "--repo",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence about an ordinary thing.",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("other-owner/their-repo"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("pinned to example-user"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("Nothing was published"),
        "{}",
        stderr(&output)
    );
}

/// The real `gh` repository override, rather than a fixture command that
/// does not interpret `GH_REPO`.
fn gh_target_workspace() -> PathBuf {
    let root = workspace(&TARGET_POLICY.replace("faux", "gh"));
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/widget.git",
        ],
    );
    stub_gh_says_no(&root);
    root
}

#[test]
fn gh_repo_selects_the_destination_before_the_checkout_origin() {
    let root = gh_target_workspace();
    for (repository, expected) in [
        ("other-owner/their-repo", 1),
        ("github.com/other-owner/their-repo", 1),
        ("https://github.com/other-owner/their-repo", 1),
        ("example-user/widget", 0),
        ("github.com/example-user/widget", 0),
    ] {
        let output = shim_with(
            &root,
            &["gh", "issue", "create", "-b", "Ordinary body"],
            &[("GH_REPO", repository)],
        );
        assert_eq!(code(&output), expected, "{repository}: {}", stderr(&output));
        assert_eq!(stdout(&output).contains("gh ran:"), expected == 0);
        if expected == 1 {
            assert!(
                stderr(&output).contains("other-owner/their-repo"),
                "{}",
                stderr(&output)
            );
        }
    }
}

#[test]
fn an_explicit_gh_repository_takes_precedence_over_gh_repo() {
    let root = gh_target_workspace();
    for (arguments, environment, expected) in [
        (
            vec!["--repo", "example-user/widget"],
            "other-owner/their-repo",
            0,
        ),
        (
            vec!["--repo", "example-user/widget"],
            "github.enterprise.example/other-owner/their-repo",
            0,
        ),
        (vec!["-Rexample-user/widget"], "other-owner/their-repo", 0),
        (
            vec!["--repo=other-owner/their-repo"],
            "example-user/widget",
            1,
        ),
        (
            vec!["-R", "other-owner/their-repo"],
            "example-user/widget",
            1,
        ),
    ] {
        let mut args = vec!["gh", "issue", "create", "-b", "Ordinary body"];
        args.extend(arguments);
        let output = shim_with(&root, &args, &[("GH_REPO", environment)]);
        assert_eq!(code(&output), expected, "{}", stderr(&output));
        assert_eq!(stdout(&output).contains("gh ran:"), expected == 0);
    }
}

#[test]
fn gh_repository_hosts_are_verified_before_an_owner_allowance() {
    let root = gh_target_workspace();
    // The owner is allowed. A host dropped during resolution would therefore
    // pass without a probe, even though it is another server's repository.
    for variables in [
        vec![("GH_REPO", "github.enterprise.example/example-user/widget")],
        vec![(
            "GH_REPO",
            "https://github.enterprise.example/example-user/widget",
        )],
        vec![
            ("GH_REPO", "example-user/widget"),
            ("GH_HOST", "github.enterprise.example"),
        ],
    ] {
        let output = shim_with(
            &root,
            &["gh", "issue", "create", "-b", "Ordinary body"],
            &variables,
        );
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
        assert!(
            stderr(&output).contains("github.enterprise.example"),
            "{}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("Nothing was published"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn gh_ownership_probes_follow_the_effective_repository_host() {
    for (repository, explicit, ambient_host, expected_hostname) in [
        (Some("other-owner/their-repo"), None, "github.com", ""),
        (
            Some("github.com/other-owner/their-repo"),
            None,
            "github.enterprise.example",
            " --hostname github.com",
        ),
        (
            Some("https://github.com/other-owner/their-repo"),
            None,
            "github.enterprise.example",
            " --hostname github.com",
        ),
        (
            Some("github.enterprise.example/ignored/repo"),
            Some("github.com/other-owner/their-repo"),
            "github.enterprise.example",
            " --hostname github.com",
        ),
        (None, None, "", " --hostname github.com"),
        (
            None,
            None,
            "github.enterprise.example",
            " --hostname github.com",
        ),
    ] {
        let root = gh_target_workspace();
        support::git(
            &root,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/other-owner/their-repo.git",
            ],
        );
        stub(
            &root,
            "gh",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/../gh.asked\"\ncase \"$*\" in\n'api user --jq .login'*) echo not-the-owner ;;\n'api repos/other-owner/their-repo --jq .permissions.admin'*) echo true ;;\n*) echo \"gh ran: $*\" ;;\nesac\n",
        );
        let mut arguments = vec!["gh", "issue", "create", "-b", "Ordinary body"];
        if let Some(named) = explicit {
            arguments.extend(["--repo", named]);
        }
        let mut variables = vec![("GH_HOST", ambient_host)];
        if let Some(named) = repository {
            variables.push(("GH_REPO", named));
        }
        let output = shim_with(&root, &arguments, &variables);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
        let queries = std::fs::read_to_string(root.join("gh.asked")).unwrap();
        for query in [
            "api user --jq .login",
            "api repos/other-owner/their-repo --jq .permissions.admin",
        ] {
            let expected = format!("{query}{expected_hostname}");
            assert!(queries.lines().any(|line| line == expected), "{queries}");
        }
    }
}

#[test]
fn a_destination_under_this_workspaces_own_owner_passes_and_the_command_runs() {
    // The half that is easy to lose: a destination guard that refuses
    // everything has broken the command it was standing in front of.
    let root = workspace(TARGET_POLICY);
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "example-user/widget",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

#[test]
fn allowed_owners_admits_a_named_other_owner() {
    let root = workspace(&target_policy("allowed_owners = [\"other-owner\"]\n"));
    let admitted = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&admitted), 0, "{}", stderr(&admitted));
    assert!(
        stdout(&admitted).contains("faux ran:"),
        "{}",
        stdout(&admitted)
    );

    // The discriminating half: a list that admitted its one entry and
    // everything else would be an allow-list only in name.
    let refused = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "third-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
}

#[test]
fn allowed_repos_admits_one_repository_without_widening_to_its_owner() {
    // The finer grant. An owner is a blunt unit: allowing one to let a single
    // repository through allows every repository it will ever have.
    let root = workspace(&target_policy(
        "allowed_repos = [\"other-owner/their-repo\"]\n",
    ));
    let admitted = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&admitted), 0, "{}", stderr(&admitted));

    let sibling = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "other-owner/another-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&sibling), 1, "{}", stderr(&sibling));
    assert!(
        !stdout(&sibling).contains("faux ran:"),
        "{}",
        stdout(&sibling)
    );
}

#[test]
fn owner_required_with_nothing_declared_anywhere_is_exit_two_and_not_a_pass() {
    // Neither a refusal nor a pass. Nothing here says who this workspace is and
    // there is no origin to guess from, so the question was never answered --
    // and a run that could not look must not exit 0.
    let policy = TARGET_POLICY.replace("owner = \"example-user\"\n", "owner_required = true\n");
    let root = workspace(&policy);
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("owner_required"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_destination_that_could_not_be_resolved_is_exit_two_and_not_a_pass() {
    // The dangerous direction, and the one an unresolvable target invites: no
    // `--repo` on the command line and no remote to read one off. Reading that
    // as "nothing to refuse" would put the whole gap back, because an
    // invocation whose destination this seam could not read is exactly the one
    // that most needs asking about.
    let root = workspace(TARGET_POLICY);
    let output = shim(
        &root,
        &["faux", "issue", "create", "-b", "An ordinary sentence."],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("could not look"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_target_rule_whose_own_scope_does_not_hold_is_stood_down_alone() {
    // The policy answered: this check does not apply to this invocation. The
    // unowned destination goes through because the ONLY rule for it stood down
    // -- which is the declared behaviour, not a gap, and it is the same reading
    // the text path takes.
    let root = workspace(&target_policy(
        "command.scope = { command = { command = \"exit 1\" } }\n",
    ));
    let output = shim(
        &root,
        &[
            "faux",
            "issue",
            "create",
            "-R",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
}

// ── an alias is a verb the match list never sees ─────────────────────

/// A `git` that reports a push instead of making one, and answers the plumbing
/// questions the shim asks -- aliases, refs, HEAD -- out of the real git.
///
/// `forwarding_git` cannot serve here: it forwards anything that is not a
/// push, and a push spelled as an alias IS one, so the real git would try to
/// reach a remote that does not exist.
fn plumbing_git(root: &Path) {
    stub(
        root,
        "git",
        &format!(
            "#!/bin/sh\nfor word in \"$@\"; do\n  case \"$word\" in\n  config|for-each-ref|symbolic-ref|rev-parse) exec {} \
             \"$@\" ;;\nesac\ndone\necho \"git ran: $*\"\n",
            support::real_git().display()
        ),
    );
}

#[test]
fn an_alias_for_a_push_is_expanded_before_the_match_list_is_read() {
    // The gap this closes, reproduced against the built binary on PATH: a
    // `match` list names verbs literally, and `[alias] p = push` presents the
    // verb `p`. No entry contains it, so the shim decided a push to a public
    // forge was none of its business, printed nothing, and exited 0 -- with the
    // branch name it exists to read going out unexamined.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(&root, &["config", "alias.p", "push"]);

    // The persisted alias, and the one written on the command line. `-c`
    // outranks the config file and costs no process to read.
    for form in [
        vec!["git", "p", "origin", "fix/acme-outage"],
        vec![
            "git",
            "-c",
            "alias.q=push",
            "q",
            "origin",
            "fix/acme-outage",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"), "{form:?}");
    }

    // And the half that is easy to lose: an alias whose expansion nothing
    // refuses still reaches the command, spelled the way it was typed.
    let clean = shim(&root, &["git", "p", "origin", "fix/ordinary"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("git ran: p"), "{}", stdout(&clean));
}

#[test]
fn a_relative_dash_c_is_read_from_where_git_was_typed() {
    // The alias probe ran at the policy root, so `git -C ../sibling status`
    // typed in a subdirectory asked git about a `../sibling` beside the root,
    // which does not exist -- and a command git runs was refused (#509).
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(root.join("sibling")).unwrap();
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_uphold"))
            .arg("shim")
            .args(args)
            .current_dir(root.join("sub"))
            .env("PATH", &path)
            .env_remove("UPHOLD_ALLOW")
            .env_remove("UPHOLD_SHIM_INNER")
            .output()
            .unwrap()
    };

    let output = run(&["git", "-C", "../sibling", "status"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("git ran: -C ../sibling status"),
        "{}",
        stdout(&output)
    );

    // A `-C` that names nothing is the operator's to fix, so git's own words
    // and exit code are what the refusal carries.
    let missing = run(&["git", "-C", "no-such-dir", "status"]);
    assert_eq!(code(&missing), 2, "{}", stderr(&missing));
    let said = stderr(&missing);
    assert!(
        said.contains("`git -C no-such-dir config --get alias.status` exited 128"),
        "{said}"
    );
    assert!(said.contains("cannot change to 'no-such-dir'"), "{said}");

    // A `-c` setting can carry a credential in its value or in its key, and
    // the refusal lands in CI logs: neither half is printed.
    for setting in [
        "http.extraHeader=Authorization: Bearer example-token",
        "http.https://user:example-token@example.test/.extraHeader=x",
    ] {
        let secret = run(&["git", "-c", setting, "-C", "no-such-dir", "status"]);
        assert_eq!(code(&secret), 2, "{setting}: {}", stderr(&secret));
        let said = stderr(&secret);
        assert!(
            said.contains("`git -c '<redacted>' -C no-such-dir"),
            "{said}"
        );
        assert!(!said.contains("example-token"), "{said}");
    }

    // `--config-env` names a key too, in both of git's spellings.
    let key = "http.https://user:example-token@example.test/.extraHeader=HOME";
    let attached = format!("--config-env={key}");
    for form in [
        vec!["git", attached.as_str(), "-C", "no-such-dir", "status"],
        vec!["git", "--config-env", key, "-C", "no-such-dir", "status"],
    ] {
        let secret = run(&form);
        assert_eq!(code(&secret), 2, "{form:?}: {}", stderr(&secret));
        let said = stderr(&secret);
        assert!(said.contains("redacted"), "{said}");
        assert!(said.contains("exited 128"), "{said}");
        assert!(!said.contains("example-token"), "{said}");
    }

    // git names a `--config-env` key back when its variable is unset. An
    // earlier key that is a prefix of it must not cut it before it is matched.
    let setting = "http.https://user:example-token@example.test/.extraHeader=UPHOLD_UNSET_FOR_TEST";
    let attached = format!("--config-env={setting}");
    for form in [
        vec!["git", "-c", "http.https=x", attached.as_str(), "status"],
        vec![
            "git",
            "-c",
            "http.https=x",
            "--config-env",
            setting,
            "status",
        ],
    ] {
        let prefixed = run(&form);
        assert_eq!(code(&prefixed), 2, "{form:?}: {}", stderr(&prefixed));
        let said = stderr(&prefixed);
        assert!(said.contains("missing environment variable"), "{said}");
        assert!(!said.contains("example-token"), "{said}");
    }

    // A malformed key git names back in its own stderr, which the refusal
    // carries: the key is taken out of that too.
    let malformed = run(&["git", "-c", "no section example-token=x", "status"]);
    assert_eq!(code(&malformed), 2, "{}", stderr(&malformed));
    let said = stderr(&malformed);
    assert!(said.contains("does not contain a section"), "{said}");
    assert!(!said.contains("example-token"), "{said}");
}

#[test]
fn a_push_through_a_relative_dash_c_checks_the_repository_it_publishes_from() {
    // With no refspec git pushes the current branch of the repository `-C`
    // selects. Read at the policy root, the root's `main` was checked while
    // the sibling's `fix/acme-outage` went out.
    let root = workspace(GIT_REFS_POLICY);
    forwarding_git(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(root.join("other")).unwrap();
    support::git(
        &root.join("other"),
        &["init", "-q", "-b", "fix/acme-outage"],
    );
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["shim", "git", "-C", "../other", "push", "origin"])
        .current_dir(root.join("sub"))
        .env("PATH", &path)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_SHIM_INNER")
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
}

#[test]
fn a_git_alias_chain_is_read_with_its_globals_and_overrides() {
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(&root, &["config", "alias.deploy", "publish"]);
    support::git(&root, &["config", "alias.publish", "push -o 'ci skip'"]);

    for form in [
        vec!["git", "deploy", "origin", "fix/acme-outage"],
        vec![
            "git",
            "-c",
            "alias.start=deploy",
            "start",
            "origin",
            "fix/acme-outage",
        ],
        vec![
            "git",
            "-c",
            "alias.deploy=status",
            "-c",
            "alias.deploy=publish",
            "deploy",
            "origin",
            "fix/acme-outage",
        ],
        vec![
            "git",
            "-c",
            "alias.start=deploy",
            "-c",
            "alias.deploy=status",
            "-c",
            "alias.deploy=publish",
            "start",
            "origin",
            "fix/acme-outage",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"), "{form:?}");
    }

    // Each lookup must use the repository designated by the retained -C.
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    support::git(&nested, &["init", "--quiet"]);
    support::git(&nested, &["config", "alias.deploy", "publish"]);
    support::git(&nested, &["config", "alias.publish", "push"]);
    support::git(&root, &["config", "alias.deploy", "status"]);
    let output = shim(
        &root,
        &["git", "-C", "nested", "deploy", "origin", "fix/acme-outage"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"));

    support::git(&root, &["config", "alias.deploy", "publish"]);
    let clean = shim(&root, &["git", "deploy", "origin", "fix/ordinary"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("git ran: deploy origin fix/ordinary"));

    support::git(&root, &["config", "alias.publish", "status"]);
    let harmless = shim(&root, &["git", "deploy"]);
    assert_eq!(code(&harmless), 0, "{}", stderr(&harmless));
    assert!(stdout(&harmless).contains("git ran: deploy"));
}

#[test]
fn a_git_alias_chain_cannot_hide_a_shell_alias_loop_or_excessive_depth() {
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(&root, &["config", "alias.deploy", "publish"]);
    for (expansion, evidence) in [
        ("!echo deploying", "shell command"),
        ("deploy", "to itself"),
    ] {
        support::git(&root, &["config", "alias.publish", expansion]);
        let output = shim(&root, &["git", "deploy"]);
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(stderr(&output).contains(evidence), "{}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"));
    }

    for index in 1..=8 {
        support::git(
            &root,
            &[
                "config",
                &format!("alias.chain{index}"),
                &format!("chain{}", index + 1),
            ],
        );
    }
    support::git(&root, &["config", "alias.chain9", "status"]);
    let output = shim(&root, &["git", "chain1"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("more than 8 deep"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("git ran:"));

    // Exactly eight links remain usable.
    let output = shim(&root, &["git", "chain2"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("git ran: chain2"));
}

#[test]
fn a_shell_alias_is_a_could_not_look_rather_than_an_absence() {
    // What a shell runs is not an invocation any table can read, and it may
    // well be a push. Reading it as "no alias" is the silence this seam exists
    // to refuse.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(&root, &["config", "alias.deploy", "!echo deploying"]);

    let output = shim(&root, &["git", "deploy"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("shell command"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_quoted_word_in_an_alias_is_one_word_as_git_reads_it() {
    // git splits an alias the way a shell does. Split on whitespace, the
    // quoted push option below was two words: `skip"` read as the remote and
    // `origin` as the refspec, so the branch HEAD names -- the one git pushes
    // when no refspec is given -- went out unread.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(
        &root,
        &["symbolic-ref", "HEAD", "refs/heads/fix/acme-outage"],
    );
    support::git(&root, &["config", "alias.pd", "push -o \"ci skip\""]);
    support::git(&root, &["config", "alias.ps", "push -o 'ci skip'"]);

    for verb in ["pd", "ps"] {
        let output = shim(&root, &["git", verb, "origin"]);
        assert_eq!(code(&output), 1, "{verb}: {}", stderr(&output));
        assert!(!stdout(&output).contains("git ran:"), "{verb}");
    }
}

#[test]
fn an_alias_with_an_unclosed_quote_is_a_could_not_look() {
    // Which words an unclosed quote makes is a guess, and a guess is not a
    // reading. git refuses to run such an alias itself; the shim says so
    // rather than falling back to splitting on whitespace.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(&root, &["config", "alias.pq", "push -o \"ci skip"]);

    let output = shim(&root, &["git", "pq", "origin", "fix/ordinary"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("unclosed quote"),
        "{}",
        stderr(&output)
    );
}

// ── which words the refspecs are ─────────────────────────────────────

#[test]
fn a_value_taking_global_this_grammar_now_knows_does_not_shift_the_refspec() {
    // `--attr-source` takes the word after it and was in neither table, so the
    // collector read `origin` as the refspec and checked the remote's nickname
    // while the branch going onto the forge went out unread.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);

    let refused = shim(
        &root,
        &[
            "git",
            "--attr-source",
            "HEAD",
            "push",
            "origin",
            "fix/acme-outage",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("git ran:"),
        "{}",
        stdout(&refused)
    );

    let clean = shim(
        &root,
        &[
            "git",
            "--attr-source",
            "HEAD",
            "push",
            "origin",
            "fix/ordinary",
        ],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("git ran:"), "{}", stdout(&clean));
}

#[test]
fn refspecs_two_readings_disagree_about_are_not_guessed_at() {
    // An option nothing here can classify shifts every position after it by
    // one, so the words being published are one set under one reading and
    // another under the other. This invocation IS one the shim matched, so
    // picking one is a guess about what goes onto a public forge -- and the
    // answer is the same one a non-UTF-8 argument gets.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);

    let output = shim(
        &root,
        &[
            "git",
            "--fictional-option",
            "value",
            "push",
            "origin",
            "fix/ordinary",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("could not be established"),
        "{}",
        stderr(&output)
    );
}

/// A rule that names the whole ref, so a marker left on the front of one is
/// the difference between a refusal and a pass.
const FORCE_POLICY: &str = r#"
[rule.no-customer-in-a-branch-name]
message = "name a branch for the work, not the customer"
regexp = '^acme-outage$'
subjects = ["ref"]
command.before = ["git"]
files.exclude = ["policy/**"]

[[shim]]
command = "git"
match = ["push:*"]
collect = "git-refs"
scope = "always"
"#;

#[test]
fn the_force_marker_is_grammar_and_no_part_of_a_name() {
    // `+acme-outage` is `acme-outage`, forced. Left on, it is a name no rule
    // recognises -- which made the force-push the documented way past a rule
    // standing in front of the branch it names.
    let root = workspace(FORCE_POLICY);
    plumbing_git(&root);

    let output = shim(&root, &["git", "push", "origin", "+acme-outage"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
}

#[test]
fn a_push_of_every_branch_checks_every_branch() {
    // `--all` names no refspec and publishes many. The fallback read HEAD, so a
    // push of forty branches was checked as one -- the current one -- and the
    // other thirty-nine went out unread.
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(
        &root,
        &[
            "-c",
            "user.email=example@example.test",
            "-c",
            "user.name=Example",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "a commit to hang a branch on",
        ],
    );
    support::git(&root, &["branch", "fix/acme-outage"]);

    // Standing on `main`, so the name that would be refused appears nowhere in
    // argv and nowhere in HEAD.
    let refused = shim(&root, &["git", "push", "--all", "origin"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("git ran:"),
        "{}",
        stdout(&refused)
    );

    // And the same push without `--all` publishes `main` alone, which nothing
    // here refuses.
    let clean = shim(&root, &["git", "push", "origin"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("git ran:"), "{}", stdout(&clean));
}

/// A workspace on `main` with one commit and a `fix/acme-outage` branch beside
/// it, so the name that would be refused is in the repository and not in argv.
fn branch_beside_main() -> PathBuf {
    let root = workspace(GIT_REFS_POLICY);
    plumbing_git(&root);
    support::git(
        &root,
        &[
            "-c",
            "user.email=example@example.test",
            "-c",
            "user.name=Example",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "a commit to hang a branch on",
        ],
    );
    support::git(&root, &["branch", "fix/acme-outage"]);
    root
}

#[test]
fn a_push_of_head_checks_the_branch_head_names() {
    // `git push origin HEAD` publishes the current branch under its own name.
    // Read as a refspec, `HEAD` was the name judged -- the literal word -- and
    // the branch it stands for went out unread. `@` is git's spelling of the
    // same thing.
    let root = branch_beside_main();
    support::git(&root, &["checkout", "-q", "fix/acme-outage"]);
    for spec in ["HEAD", "@", "+HEAD"] {
        let refused = shim(&root, &["git", "push", "origin", spec]);
        assert_eq!(code(&refused), 1, "{spec}: {}", stderr(&refused));
        assert!(!stdout(&refused).contains("git ran:"), "{spec}");
    }

    // With a destination named, the destination is the name published: the
    // current branch's name stays on this machine.
    let clean = shim(&root, &["git", "push", "origin", "HEAD:refs/heads/topic"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("git ran:"), "{}", stdout(&clean));
}

#[test]
fn a_glob_refspec_checks_every_branch_it_matches() {
    // `refs/heads/*:refs/heads/*` publishes every branch, and was judged as the
    // name `*`. Standing on `main`, the refused name is in no argument.
    let root = branch_beside_main();
    for spec in [
        "refs/heads/*:refs/heads/*",
        "refs/heads/fix/*:refs/heads/fix/*",
        "+refs/heads/*:refs/heads/*",
        ":",
    ] {
        let refused = shim(&root, &["git", "push", "origin", spec]);
        assert_eq!(code(&refused), 1, "{spec}: {}", stderr(&refused));
        assert!(!stdout(&refused).contains("git ran:"), "{spec}");
    }

    // A glob renames on the way out: the published name is the destination's.
    let clean = shim(
        &root,
        &["git", "push", "origin", "refs/heads/main:refs/heads/topic"],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
}

#[test]
fn an_abbreviated_option_that_publishes_every_branch_checks_every_branch() {
    // git takes any unambiguous prefix of a long option, so `--mir` is
    // `--mirror`. Matched by exact spelling, the prefix named no option this
    // collector knew, and the push of every ref was checked as the current
    // branch alone. `--branches` is `--all` under its newer name.
    let root = branch_beside_main();
    for flag in ["--al", "--branches", "--bra", "--mir", "--mirr"] {
        let refused = shim(&root, &["git", "push", flag, "origin"]);
        assert_eq!(code(&refused), 1, "{flag}: {}", stderr(&refused));
        assert!(!stdout(&refused).contains("git ran:"), "{flag}");
    }
}

/// A `git push` shim scoped to public destinations, over a checkout whose
/// `origin` is private and whose `public-fork` is not.
const PUSH_DESTINATION_POLICY: &str = r#"
[rule.no-published-branch-name]
message = "that name goes onto a public forge in the ref list"
exec = 'if grep -q acme; then echo "the name names a private owner" >&2; exit 1; fi'

[rule.no-published-branch-name.command]
before = ["git"]

[[shim]]
command = "git"
match = ["push:*"]
target = "git-remote"
scope = "public-target"
collect = "git-refs"
"#;

const PRIVATE_ORIGIN: &str = "https://github.com/example-user/private.git";
const PUBLIC_FORK: &str = "https://github.com/example-user/public.git";

fn push_destination_workspace() -> PathBuf {
    let root = workspace(PUSH_DESTINATION_POLICY);
    // A `git` that reports a push and is the real git for everything the
    // shim asks on the way: refs, config, and which url a remote pushes to.
    stub(
        &root,
        "git",
        &format!(
            "#!/bin/sh\nfor word in \"$@\"; do\n  case \"$word\" in\n  \
             config|for-each-ref|symbolic-ref|rev-parse|remote) exec {} \"$@\" ;;\nesac\ndone\n\
             echo \"git ran: $*\"\n",
            support::real_git().display()
        ),
    );
    // The forge's answer, per repository.
    stub(
        &root,
        "gh",
        "#!/bin/sh\ncase \"$*\" in\n  *example-user/public*) echo public ;;\n  \
         *example-user/private*) echo private ;;\n  *) exit 1 ;;\nesac\n",
    );
    support::git(
        &root,
        &[
            "-c",
            "user.email=example@example.test",
            "-c",
            "user.name=Example",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "a commit to hang a branch on",
        ],
    );
    support::git(&root, &["branch", "fix/acme-outage"]);
    support::git(&root, &["remote", "add", "origin", PRIVATE_ORIGIN]);
    support::git(&root, &["remote", "add", "public-fork", PUBLIC_FORK]);
    root
}

#[test]
fn a_push_is_judged_by_the_remote_it_goes_to_and_not_by_origin() {
    // The destination was read off `origin` whatever the command named, so a
    // push to a public remote from a checkout whose origin is private stood
    // every `public-target` rule down.
    let root = push_destination_workspace();
    let branch = "fix/acme-outage";

    let private = shim(&root, &["git", "push", "origin", branch]);
    assert_eq!(code(&private), 0, "{}", stderr(&private));
    assert!(
        stdout(&private).contains("git ran:"),
        "{}",
        stdout(&private)
    );

    for form in [
        vec!["git", "push", "public-fork", branch],
        vec!["git", "push", PUBLIC_FORK, branch],
        vec!["git", "-C", ".", "push", "public-fork", branch],
    ] {
        let refused = shim(&root, &form);
        assert_eq!(code(&refused), 1, "{form:?}: {}", stderr(&refused));
        assert!(!stdout(&refused).contains("git ran:"), "{form:?}");
    }

    // Named by no argument: `--repo`, and the remote config chooses.
    support::git(&root, &["checkout", "-q", branch]);
    let refused = shim(&root, &["git", "push", "--repo=public-fork"]);
    assert_eq!(code(&refused), 1, "--repo: {}", stderr(&refused));
    support::git(&root, &["config", "remote.pushDefault", "public-fork"]);
    let refused = shim(&root, &["git", "push"]);
    assert_eq!(code(&refused), 1, "pushDefault: {}", stderr(&refused));
    support::git(&root, &["config", "--unset", "remote.pushDefault"]);

    // `--repo` with its value as the next word, which the grammar takes as the
    // option's and never as the repository word.
    let refused = shim(&root, &["git", "push", "--repo", "public-fork"]);
    assert_eq!(code(&refused), 1, "--repo <r>: {}", stderr(&refused));

    // `origin` whose pushes go somewhere else is judged where they go.
    support::git(&root, &["config", "remote.origin.pushurl", PUBLIC_FORK]);
    let refused = shim(&root, &["git", "push", "origin", branch]);
    assert_eq!(code(&refused), 1, "pushurl: {}", stderr(&refused));
}

#[test]
fn an_option_value_in_front_of_the_remote_is_not_read_as_the_remote() {
    // `--recurse-submodules check` and `--push-opt ci.skip` are an option and
    // its value. Read as an option that takes nothing, the value became the
    // remote: no remote by that name, so a path on this machine, so not public,
    // and the push to the public fork ran unread.
    let root = push_destination_workspace();
    let branch = "fix/acme-outage";
    for form in [
        vec![
            "git",
            "push",
            "--recurse-submodules",
            "check",
            "public-fork",
            branch,
        ],
        vec![
            "git",
            "push",
            "--recurse-sub",
            "check",
            "public-fork",
            branch,
        ],
        vec![
            "git",
            "push",
            "--push-opt",
            "ci.skip",
            "public-fork",
            branch,
        ],
        vec!["git", "push", "-uf", "public-fork", branch],
        vec!["git", "push", "-fu", "public-fork", branch],
        vec!["git", "push", "--force-with", "public-fork", branch],
    ] {
        let refused = shim(&root, &form);
        assert_eq!(code(&refused), 1, "{form:?}: {}", stderr(&refused));
        assert!(!stdout(&refused).contains("git ran:"), "{form:?}");
    }
    // The same spellings to the private origin are a push like any other.
    for form in [
        vec!["git", "push", "-uf", "origin", branch],
        vec!["git", "push", "--push-opt", "ci.skip", "origin", branch],
    ] {
        let ran = shim(&root, &form);
        assert_eq!(code(&ran), 0, "{form:?}: {}", stderr(&ran));
        assert!(stdout(&ran).contains("git ran:"), "{form:?}");
    }

    // With no refspec both readings publish the current branch, and they
    // differ only in where: that is a destination nobody established.
    support::git(&root, &["checkout", "-q", branch]);
    support::git(&root, &["config", "remote.pushDefault", "public-fork"]);
    let refused = shim(&root, &["git", "push", "--push-opt", "ci.skip"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    let unknown = shim(&root, &["git", "push", "--no-such-option", "word"]);
    assert_eq!(code(&unknown), 2, "{}", stderr(&unknown));
    assert!(!stdout(&unknown).contains("git ran:"));

    // A word that is no remote, no url and no path is not a local path.
    let nowhere = shim(&root, &["git", "push", "nowhere", "main"]);
    assert_eq!(code(&nowhere), 2, "{}", stderr(&nowhere));
    assert!(!stdout(&nowhere).contains("git ran:"));
}

#[test]
fn a_push_with_more_than_one_destination_is_not_judged_by_one_of_them() {
    let root = push_destination_workspace();
    let branch = "fix/acme-outage";

    // Two push urls: git sends to both, and the first is the private one.
    support::git(&root, &["remote", "add", "two", PRIVATE_ORIGIN]);
    support::git(
        &root,
        &["config", "--add", "remote.two.pushurl", PRIVATE_ORIGIN],
    );
    support::git(
        &root,
        &["config", "--add", "remote.two.pushurl", PUBLIC_FORK],
    );
    let both = shim(&root, &["git", "push", "two", branch]);
    assert_eq!(code(&both), 2, "{}", stderr(&both));
    assert!(!stdout(&both).contains("git ran:"), "{}", stdout(&both));

    // A group is every remote in it.
    support::git(
        &root,
        &["config", "remotes.everywhere", "origin public-fork"],
    );
    let group = shim(&root, &["git", "push", "everywhere", branch]);
    assert_eq!(code(&group), 2, "{}", stderr(&group));
    assert!(!stdout(&group).contains("git ran:"), "{}", stdout(&group));
}

#[test]
fn names_a_push_publishes_through_configuration_are_read() {
    let root = push_destination_workspace();
    support::git(&root, &["remote", "add", "elsewhere", PUBLIC_FORK]);

    // `--follow-tags` sends annotated tags nobody typed.
    support::git(&root, &["tag", "acme-v1"]);
    let tags = shim(
        &root,
        &["git", "push", "--follow-tags", "public-fork", "main"],
    );
    assert_eq!(code(&tags), 1, "{}", stderr(&tags));
    support::git(&root, &["config", "push.followTags", "true"]);
    let configured = shim(&root, &["git", "push", "public-fork", "main"]);
    assert_eq!(code(&configured), 1, "{}", stderr(&configured));
    support::git(&root, &["config", "--unset", "push.followTags"]);
    support::git(&root, &["tag", "-d", "acme-v1"]);

    // `remote.<name>.mirror` is `--mirror` in the config.
    let plain = shim(&root, &["git", "push", "elsewhere"]);
    assert_eq!(code(&plain), 0, "{}", stderr(&plain));
    support::git(&root, &["config", "remote.elsewhere.mirror", "true"]);
    let mirror = shim(&root, &["git", "push", "elsewhere"]);
    assert_eq!(code(&mirror), 1, "{}", stderr(&mirror));
    support::git(&root, &["config", "--unset", "remote.elsewhere.mirror"]);

    // Under `push.default=upstream` the name sent is the one merged from.
    support::git(&root, &["config", "push.default", "upstream"]);
    support::git(&root, &["config", "branch.main.remote", "public-fork"]);
    support::git(
        &root,
        &["config", "branch.main.merge", "refs/heads/acme-up"],
    );
    let upstream = shim(&root, &["git", "push"]);
    assert_eq!(code(&upstream), 1, "{}", stderr(&upstream));
}

#[test]
fn a_push_through_dash_c_is_judged_by_the_other_repository_remote() {
    // `-C other`, whose `origin` is public, from a checkout whose origin is
    // private: the destination is other's, not this checkout's.
    let root = push_destination_workspace();
    let other = root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    support::git(&other, &["init", "-q", "-b", "fix/acme-outage"]);
    support::git(&other, &["remote", "add", "origin", PUBLIC_FORK]);
    let refused = shim(
        &root,
        &["git", "-C", "other", "push", "origin", "fix/acme-outage"],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("git ran:"),
        "{}",
        stdout(&refused)
    );
}

#[test]
fn a_push_to_a_path_is_not_public_and_one_to_an_unknown_host_is_asked() {
    // A path on this machine is no forge, so no `public-target` rule applies:
    // the push runs. It used to be judged as `origin`.
    let root = push_destination_workspace();
    let branch = "fix/acme-outage";
    for destination in [
        "../mirror.git",
        "/srv/example/mirror.git",
        "file:///srv/example/m.git",
    ] {
        let output = shim(&root, &["git", "push", destination, branch]);
        assert_eq!(code(&output), 0, "{destination}: {}", stderr(&output));
        assert!(stdout(&output).contains("git ran:"), "{destination}");
    }
    // A host no forge here can answer for is a destination whose visibility
    // could not be established: refused under the default `unresolved`.
    let output = shim(
        &root,
        &[
            "git",
            "push",
            "https://git.example.test/team/repo.git",
            branch,
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("git ran:"), "{}", stdout(&output));
}

#[test]
fn a_push_with_no_refspec_reads_the_refspecs_the_remote_configures() {
    // With no refspec typed, `remote.<name>.push` and `push.default=matching`
    // decide what goes out, and both can publish every branch.
    let root = push_destination_workspace();
    let refused = shim(
        &root,
        &["git", "-c", "push.default=matching", "push", "public-fork"],
    );
    assert_eq!(code(&refused), 1, "matching: {}", stderr(&refused));
    support::git(
        &root,
        &[
            "config",
            "remote.public-fork.push",
            "refs/heads/*:refs/heads/*",
        ],
    );
    let refused = shim(&root, &["git", "push", "public-fork"]);
    assert_eq!(code(&refused), 1, "remote.push: {}", stderr(&refused));

    // The current branch alone, `main`, is what a plain push sends.
    support::git(&root, &["config", "--unset", "remote.public-fork.push"]);
    let clean = shim(&root, &["git", "push", "public-fork"]);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
}

/// The plumbing `push` is built on, which publishes the same names from the
/// same positions and was named by no `match` list.
const SEND_PACK_POLICY: &str = r#"
[rule.no-customer-in-a-branch-name]
message = "name a branch for the work, not the customer"
regexp = "acme-outage"
subjects = ["ref"]
command.before = ["git"]
files.exclude = ["policy/**"]

[[shim]]
command = "git"
match = ["push:*", "send-pack:*"]
collect = "git-refs"
scope = "always"
"#;

#[test]
fn the_plumbing_a_push_is_built_on_is_named_too() {
    let initialized = initialized_workspace();
    let initialized_policy =
        std::fs::read_to_string(initialized.join("policy/principles.toml")).unwrap();
    for (source, mut table) in [
        ("fixture", shim_table(SEND_PACK_POLICY, "git")),
        ("init", shim_table(&initialized_policy, "git")),
    ] {
        table.insert("scope".into(), "always".into());
        table.remove("target");
        let mut policy: toml::Table = SEND_PACK_POLICY.parse().unwrap();
        policy.insert("shim".into(), toml::Value::Array(vec![table.into()]));
        let root = workspace(&toml::to_string(&policy).unwrap());
        plumbing_git(&root);

        let output = shim(&root, &["git", "send-pack", "origin", "fix/acme-outage"]);
        assert_eq!(code(&output), 1, "{source}: {}", stderr(&output));
        assert!(
            !stdout(&output).contains("git ran:"),
            "{source}: {}",
            stdout(&output)
        );
        assert!(
            stderr(&output).contains("no-customer-in-a-branch-name"),
            "{source}: {}",
            stderr(&output)
        );
    }
}

// ── a scope that could not be evaluated ──────────────────────────────

/// `unresolved` on a table no reading of which can reach `public-target`.
const UNREAD_UNRESOLVED: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"
command.before = ["faux"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title"]
scope = "always"
unresolved = "run"
"#;

#[test]
fn unresolved_beside_a_scope_that_always_answers_is_refused_at_load() {
    // `public-target` is the one predicate that asks somebody else, so it is
    // the only one that can fail to answer. Beside any other scope the field is
    // read by nothing, which is configuration that looks like it works.
    let root = workspace(UNREAD_UNRESOLVED);
    let output = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("unresolved"),
        "{}",
        stderr(&output)
    );
}

/// The `gh` table as this repository ships it, narrowed to the verb under test.
///
/// The command is `gh` and not `faux` because the `api` grammar belongs to the
/// forge CLIs rather than to a table: `-F` is `--body-file` on `gh pr create`
/// and `--field` on `gh api`, and which of the two a word means is a fact about
/// `gh`.
const API_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["gh"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "gh"
match = ["pr:create", "api:*"]
text_flags = ["-b", "--body"]
file_flags = ["-F", "--body-file"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"
"#;

/// A `gh` that reports the call instead of making one.
fn stub_gh(root: &Path) {
    stub(root, "gh", "#!/bin/sh\necho \"gh ran: $*\"\n");
}

#[test]
fn a_field_read_from_a_file_is_checked_before_the_api_call_is_made() {
    // The gap this closes, as it happened. `gh pr edit` was unavailable to an
    // agent whose token lacked read:org, so it ran the same edit through
    // `gh api -X PATCH ... -F body=@file` -- and no `match` list named `api`,
    // so the shim exec'd it with nothing printed and exit 0.
    let root = workspace(API_POLICY);
    stub_gh(&root);
    std::fs::write(root.join("body.md"), "Generated with Claude Code\n").unwrap();
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "PATCH",
            "repos/example-user/example-repo/pulls/1",
            "-F",
            "body=@body.md",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("Nothing was published"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_get_with_no_fields_publishes_nothing_and_is_not_this_shims_business() {
    // The half that is easy to lose, and here it is load-bearing twice over:
    // `api` is one verb over both halves of a forge, and the read half is what
    // the `public-target` lookup itself runs. A shim standing in front of its
    // own lookup is a loop.
    let root = workspace(API_POLICY);
    stub_gh(&root);
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "repos/example-user/example-repo",
            "--jq",
            ".visibility",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn an_input_file_of_json_is_judged_one_string_value_at_a_time() {
    // A body that is JSON hides its text behind the encoding: read whole, the
    // document is escapes and punctuation, and the sentence a rule stands in
    // front of is inside one string.
    let root = workspace(API_POLICY);
    stub_gh(&root);
    std::fs::write(
        root.join("payload.json"),
        "{\"title\": \"an ordinary title\", \"body\": \"Generated with Claude Code\"}\n",
    )
    .unwrap();
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-user/example-repo/issues",
            "--input",
            "payload.json",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    // And it is the value being read rather than the verb being refused
    // wholesale: an ordinary payload goes through.
    std::fs::write(
        root.join("payload.json"),
        "{\"title\": \"an ordinary title\", \"body\": \"an ordinary sentence\"}\n",
    )
    .unwrap();
    let clean = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-user/example-repo/issues",
            "--input",
            "payload.json",
        ],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("gh ran:"), "{}", stdout(&clean));
}

/// A `gh` that answers the ownership probe with a no, and reports the rest.
///
/// The destination guard asks the forge about a destination its allow-list has
/// already refused, and a forge that cannot be asked is exit 2 rather than a
/// refusal -- so a test whose subject is the allow-list has to say what the
/// forge said. Everything that is not the probe still echoes the way
/// [`stub_gh`] does, because the other half of these tests is the invocation
/// actually running.
fn stub_gh_says_no(root: &Path) {
    stub(
        root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api user --jq .login'*) echo not-the-owner ;;\n\
         'api repos/'*' --jq .permissions.admin'*) echo false ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
}

/// The destination guard standing in front of the same verb.
const API_TARGET_POLICY: &str = r#"
[rule.unowned-forge-target]
builtin = "prevent-unowned-target"
owner = "example-user"
command.before = ["gh"]

[[shim]]
command = "gh"
match = ["api:*"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"
"#;

#[test]
fn an_api_repository_template_retains_text_checks_without_inventing_a_destination() {
    for endpoint in ["repos/{owner}/{repo}/issues", "repos/:owner/:repo/issues"] {
        for (policy, expected) in [(API_POLICY, 0), (API_TARGET_POLICY, 2)] {
            let root = workspace(policy);
            stub_gh_says_no(&root);
            support::git(
                &root,
                &[
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/example-user/widget.git",
                ],
            );
            let output = shim(
                &root,
                &["gh", "api", "-X", "POST", endpoint, "-f", "title=Ordinary"],
            );
            assert_eq!(code(&output), expected, "{}", stderr(&output));
            assert_eq!(stdout(&output).contains("gh ran:"), expected == 0);
            if expected == 2 {
                assert!(
                    stderr(&output).contains("repository placeholders"),
                    "{}",
                    stderr(&output)
                );
                assert!(
                    stderr(&output).contains("Nothing was published"),
                    "{}",
                    stderr(&output)
                );
            }
        }
    }
}

#[test]
fn an_api_repository_template_keeps_public_target_visibility_checks() {
    let root = workspace(&API_POLICY.replace("scope = \"always\"", "scope = \"public-target\""));
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/widget.git",
        ],
    );
    stub(
        &root,
        "gh",
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/../gh.asked\"\ncase \"$*\" in\n'api repos/{owner}/{repo} --jq .visibility' | 'api repos/:owner/:repo --jq .visibility') echo public ;;\n*) echo \"gh ran: $*\" ;;\nesac\n",
    );
    for repository in ["{owner}/{repo}", ":owner/:repo"] {
        let endpoint = format!("repos/{repository}/issues");
        for (title, expected) in [("Ordinary", 0), ("Generated with Claude Code", 1)] {
            let output = shim(
                &root,
                &[
                    "gh",
                    "api",
                    "-X",
                    "POST",
                    &endpoint,
                    "-f",
                    &format!("title={title}"),
                ],
            );
            assert_eq!(code(&output), expected, "{}", stderr(&output));
            assert_eq!(stdout(&output).contains("gh ran:"), expected == 0);
        }
        let queries = std::fs::read_to_string(root.join("gh.asked")).unwrap();
        assert!(
            queries.contains(&format!("api repos/{repository} --jq .visibility")),
            "{queries}"
        );
    }
}

#[test]
fn a_body_bound_for_a_repository_this_workspace_does_not_own_is_refused() {
    // The text is ordinary prose. What is wrong with this call is where it is
    // going, and the path is the only place `gh api` says so -- there is no
    // `--repo` on this verb to read.
    let root = workspace(API_TARGET_POLICY);
    stub_gh_says_no(&root);
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/other-owner/their-repo/issues",
            "-f",
            "title=An ordinary title",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("other-owner/their-repo"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("Fix the destination"),
        "{}",
        stderr(&output)
    );

    // The same call under this workspace's own owner runs, which is what says
    // the guard read the path rather than refused the verb.
    let ours = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-user/example-repo/issues",
            "-f",
            "title=An ordinary title",
        ],
    );
    assert_eq!(code(&ours), 0, "{}", stderr(&ours));
    assert!(stdout(&ours).contains("gh ran:"), "{}", stdout(&ours));
}

/// The invocation that started this: a public repository the operator owns.
///
/// The workspace is pinned to one organisation, which is the right first
/// answer and stays first. What the pin could not express is a destination the
/// same operator owns elsewhere -- a bundled rule takes no parameter, so the
/// only lever left was `UPHOLD_ALLOW`, which switches the guard off rather than
/// answering it. Ownership is a fact the forge holds, and a repointed remote
/// cannot move it, so asking it is not the tautology the pin exists to refuse.
///
/// Both questions are driven, because either alone is passed by a wrong guard:
/// an operator's own login answers for their personal repositories, and the
/// admin permission is what answers for an organisation they run.
#[test]
fn a_destination_the_forge_says_the_operator_owns_is_published_to() {
    let root = workspace(API_TARGET_POLICY);
    let publish = |root: &Path| {
        shim(
            root,
            &[
                "gh",
                "api",
                "-X",
                "POST",
                "repos/other-owner/their-repo/issues",
                "-f",
                "title=An ordinary title",
            ],
        )
    };

    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api user --jq .login') echo Other-Owner ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
    let output = publish(&root);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));

    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api user --jq .login'*) echo not-the-owner ;;\n\
         'api repos/'*' --jq .permissions.admin') echo true ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
    let output = publish(&root);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

/// A forge that could not be asked is exit 2, and the command does not run.
///
/// Not a refusal, because nothing found the destination wrong; not a pass,
/// because nothing found it right either. A question that could not be asked
/// has never been a pass anywhere in this binary, and the seam that decides
/// where an agent publishes is the last place to start.
#[test]
fn a_forge_that_could_not_be_asked_stops_the_publication_at_exit_two() {
    let root = workspace(API_TARGET_POLICY);
    stub(
        &root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api user'*) echo 'gh: To get started with GitHub CLI, please run:  gh auth login' >&2\n\
         exit 1 ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/other-owner/their-repo/issues",
            "-f",
            "title=An ordinary title",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let text = stderr(&output);
    assert!(text.contains("is not on the allow-list"), "{text}");
    assert!(text.contains("The forge could not be asked"), "{text}");
    assert!(text.contains("gh auth login"), "{text}");
}

#[test]
fn a_gitlab_project_id_is_the_same_destination_with_its_separator_escaped() {
    let root = workspace(
        API_TARGET_POLICY
            .replace("before = [\"gh\"]", "before = [\"glab\"]")
            .replace("command.before = [\"gh\"]", "command.before = [\"glab\"]")
            .replace("command = \"gh\"", "command = \"glab\"")
            .as_str(),
    );
    stub(&root, "glab", "#!/bin/sh\necho \"glab ran: $*\"\n");
    let output = shim(
        &root,
        &[
            "glab",
            "api",
            "--method",
            "POST",
            "projects/other-owner%2Ftheir-repo/issues",
            "-f",
            "title=An ordinary title",
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("glab ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("other-owner/their-repo"),
        "{}",
        stderr(&output)
    );
}

// ── the destination guard, arriving from a set ───────────────────────

/// What a consuming repository writes once `published-text` carries the
/// destination guard: an `owner`, the inherit line, and its own shim tables.
/// Nothing in this file declares `unowned-forge-target`; the set does.
///
/// The `gh` table is scoped `public-target` on purpose. The set's rule
/// carries `command.scope = "always"`, and this fixture is where that override
/// is shown to arrive with the rule: a destination the forge calls private is
/// still judged for whose it is.
const INHERITED_TARGET_POLICY: &str = r#"
owner = "example-user"

[inherit]
sets = ["published-text"]

[[shim]]
command = "gh"
match = ["pr:create"]
text_flags = ["-b", "--body"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "public-target"

[[shim]]
command = "git"
match = ["push:*"]
"#;

/// A `gh` that answers every question the seam can put to it with a no: the
/// destination is private, the login is somebody else's, and the token does
/// not administer it. Anything else is the real command running.
fn stub_gh_says_private_and_no(root: &Path) {
    stub(
        root,
        "gh",
        "#!/bin/sh\n\
         case \"$*\" in\n\
         'api user --jq .login'*) echo not-the-owner ;;\n\
         'api repos/'*' --jq .permissions.admin'*) echo false ;;\n\
         'api repos/'*' --jq .visibility') echo private ;;\n\
         *) echo \"gh ran: $*\" ;;\n\
         esac\n",
    );
}

#[test]
fn the_destination_guard_arrives_from_published_text_and_names_the_set_when_it_refuses() {
    // The promotion. This policy declares no destination rule of its own, so a
    // reader who greps it for the id that refused them finds nothing -- which
    // is why the refusal names the set beside the id.
    let root = workspace(INHERITED_TARGET_POLICY);
    stub_gh_says_private_and_no(&root);
    let refused = shim(
        &root,
        &[
            "gh",
            "pr",
            "create",
            "--repo",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence about an ordinary thing.",
        ],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("gh ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        stderr(&refused).contains("unowned-forge-target [set: published-text]"),
        "{}",
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains("other-owner/their-repo"),
        "{}",
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains("pinned to example-user"),
        "{}",
        stderr(&refused)
    );

    // The same verb under this workspace's own owner runs, which is what says
    // the set brought a destination check and not a refusal of `gh pr create`.
    let ours = shim(
        &root,
        &[
            "gh",
            "pr",
            "create",
            "-R",
            "example-user/widget",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&ours), 0, "{}", stderr(&ours));
    assert!(stdout(&ours).contains("gh ran:"), "{}", stdout(&ours));
}

#[test]
fn the_inherited_destination_guard_refuses_to_guess_who_this_repository_is() {
    // `owner_required = true` is in the bundled declaration, so a repository
    // that inherits the set and has not said who it is hears so -- exit 2,
    // naming the line to write -- rather than being told its publications are
    // fine by a rule that read the owner off `origin`.
    let root = workspace(&INHERITED_TARGET_POLICY.replace("owner = \"example-user\"\n", ""));
    stub_gh_says_private_and_no(&root);
    let output = shim(
        &root,
        &[
            "gh",
            "pr",
            "create",
            "--repo",
            "other-owner/their-repo",
            "-b",
            "An ordinary sentence.",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("owner_required"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("owner = \""),
        "{}",
        stderr(&output)
    );
}

#[test]
fn inheriting_the_destination_guard_without_a_gh_shim_is_refused_at_load() {
    // The set supplies the checker and never the shim. A repository that
    // inherits it without the `gh` table is refused before
    // anything runs, with the cure that is actually available to it -- there
    // is no `command.before` entry in this file to drop.
    let root = workspace(
        &INHERITED_TARGET_POLICY
            .replace(
                "[[shim]]\ncommand = \"gh\"\nmatch = [\"pr:create\"]\ntext_flags = [\"-b\", \"--body\"]\ntarget_flags = [\"-R\", \"--repo\"]\ntarget = \"forge-repo\"\nscope = \"public-target\"\n\n",
                "",
            ),
    );
    stub_gh_says_private_and_no(&root);
    let output = shim(
        &root,
        &["gh", "pr", "create", "-R", "example-user/widget", "-b", "x"],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let text = stderr(&output);
    assert!(text.contains("published-text"), "{text}");
    assert!(text.contains("command = \"gh\""), "{text}");
    assert!(text.contains("[[shim]]"), "{text}");
}

// ── a visibility this repository already declared ────────────────────

/// A `public-target` shim over a repository that says what it is.
///
/// The `visibility` line is the whole point of the fixture: it is the same
/// declaration `guard::names::target_is_public` has always read, written where
/// a policy writes it, and the question it answers is exactly the one the shim
/// was sending to a forge.
const DECLARED_POLICY: &str = r#"
visibility = "private"

[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["faux"]

[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["-t", "--title"]
target_flags = ["-R", "--repo"]
target = "git-remote"
scope = "public-target"
"#;

/// The workspace above with an `origin`, and a `gh` that records being run.
///
/// The stub fails rather than answering, and writes its marker before it does:
/// "asked, and could not be told" and "never asked" are then two different
/// states on disk rather than one exit code, which is what makes a forge call
/// that should not have happened visible at all. It is also what a rate-limited
/// account looks like, which is the failure this behaviour was reported from.
fn declared_workspace(policy: &str, origin: &str) -> PathBuf {
    let root = workspace(policy);
    stub(
        &root,
        "gh",
        "#!/bin/sh\necho asked >> \"$(dirname \"$0\")/../gh.asked\"\nexit 1\n",
    );
    support::git(&root, &["remote", "add", "origin", origin]);
    root
}

fn forge_was_asked(root: &Path) -> bool {
    root.join("gh.asked").exists()
}

#[test]
fn a_declared_private_visibility_answers_the_scope_with_no_forge_call() {
    // The report: a repository whose policy says `private` still ran `gh api
    // repos/<owner>/<repo>` on every `git push`, and when the account was
    // rate-limited the lookup failed, the standing was could-not-tell, and the
    // default `unresolved` refused every push in every tree -- over a fact the
    // policy had stated offline the whole time.
    let root = declared_workspace(DECLARED_POLICY, "https://github.com/acme/widget.git");
    let output = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    // Out of scope, so the checks do not apply and the command runs -- which is
    // the policy's own answer about its own destination, not a check skipped.
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran:"), "{}", stdout(&output));
    assert!(
        !forge_was_asked(&root),
        "the forge was asked about a repository whose policy had already answered"
    );
}

#[test]
fn a_declared_public_visibility_puts_the_checks_in_scope_with_no_forge_call() {
    // The half that must not be lost. Reading the declaration is only safe if
    // `public` reaches the checkers exactly as a forge saying `public` did:
    // standing checks down on a word nobody read would be the failure this
    // change could cause.
    let root = declared_workspace(
        DECLARED_POLICY
            .replace("visibility = \"private\"", "visibility = \"public\"")
            .as_str(),
        "https://github.com/acme/widget.git",
    );
    let output = shim(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        !forge_was_asked(&root),
        "the forge was asked about a repository whose policy had already answered"
    );
}

#[test]
fn a_declaration_about_this_repository_is_not_read_at_somebody_elses() {
    // Where the shim is stricter than the guard, and it has to be: `-R
    // other-owner/their-repo` is an explicit foreign destination, and what this
    // policy says about this tree says nothing whatever about that one. So the
    // forge is asked, it cannot answer, and a question that could not be asked
    // has never been a pass here.
    let root = declared_workspace(DECLARED_POLICY, "https://github.com/acme/widget.git");
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-R",
            "other-owner/their-repo",
            "-t",
            "An ordinary title",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("other-owner/their-repo"),
        "{}",
        stderr(&output)
    );
    assert!(
        forge_was_asked(&root),
        "a foreign destination was answered out of this repository's own declaration"
    );
}

#[test]
fn a_private_declaration_does_not_answer_for_the_gh_repo_destination() {
    let root = declared_workspace(
        &DECLARED_POLICY
            .replace("faux", "gh")
            .replace("git-remote", "forge-repo"),
        "https://github.com/acme/widget.git",
    );
    stub(
        &root,
        "gh",
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/../gh.asked\"\ncase \"$*\" in\n'api repos/other-owner/public-widget --jq .visibility'*) echo public ;;\n*) echo \"gh ran: $*\" ;;\nesac\n",
    );
    for (repository, ambient_host) in [
        ("other-owner/public-widget", "github.com"),
        (
            "github.com/other-owner/public-widget",
            "github.enterprise.example",
        ),
    ] {
        let output = shim_with(
            &root,
            &["gh", "pr", "create", "-t", "Generated with Claude Code"],
            &[("GH_REPO", repository), ("GH_HOST", ambient_host)],
        );
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    }
    let queries = std::fs::read_to_string(root.join("gh.asked")).unwrap();
    assert!(
        queries.contains("api repos/other-owner/public-widget --jq .visibility\n"),
        "{queries}"
    );
    assert!(
        queries
            .contains("api repos/other-owner/public-widget --jq .visibility --hostname github.com"),
        "{queries}"
    );
    assert!(!queries.contains("repos/acme/widget"), "{queries}");
}

#[test]
fn a_repository_that_declares_nothing_still_asks_the_forge() {
    // The unchanged path, asserted rather than assumed: a policy with no
    // `visibility` line has said nothing, and silence is not an answer this
    // seam may supply on the repository's behalf.
    let root = declared_workspace(
        DECLARED_POLICY
            .replace("visibility = \"private\"\n", "")
            .as_str(),
        "https://github.com/acme/widget.git",
    );
    let output = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        forge_was_asked(&root),
        "nothing was declared and nothing was asked either"
    );
}

#[test]
fn a_rate_limited_forge_says_so_where_the_scope_could_not_be_established() {
    // The shim seam drew no line at all: every non-zero exit from `gh` was one
    // indistinguishable "the forge did not say", so the sentence that reached
    // the user over a rate limit was the same sentence a deleted repository
    // would have produced -- and neither named the thing to do about it.
    let root = workspace(
        DECLARED_POLICY
            .replace("visibility = \"private\"\n", "")
            .as_str(),
    );
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 8 * 60;
    stub(
        &root,
        "gh",
        &format!(
            "#!/bin/sh\ncase \"$*\" in\n\
             'api rate_limit --jq .rate.reset') echo {reset} ;;\n\
             *) echo 'gh: API rate limit exceeded for user ID 1. (HTTP 403)' >&2; exit 1 ;;\n\
             esac\n"
        ),
    );
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );

    let output = shim(&root, &["faux", "pr", "create", "-t", "An ordinary title"]);
    // Still exit 2. The verdict was never the question -- a scope that could not
    // be evaluated is not a scope that said no, and that is unchanged.
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(
        text.contains("did not say whether acme/widget is public"),
        "{text}"
    );
    assert!(text.contains("rate-limiting this client"), "{text}");
    assert!(text.contains("resets in about 8 minutes"), "{text}");
}

#[test]
fn a_typed_destination_naming_this_repository_is_still_asked_about() {
    // The narrowing at the case that looks safest, and the reason the shim is
    // stricter than the guard even here. `-R acme/widget` inside `acme/widget`
    // names what appears to be this repository -- but a typed `owner/repo`
    // carries no host, so under a `--hostname` or a `GH_HOST` those same two
    // names are a different forge's repository with its own visibility, and two
    // matching path segments cannot tell the two apart. So the declaration
    // answers only for the destination `origin` supplied, and everything
    // somebody typed goes to the forge exactly as it did before.
    let root = declared_workspace(DECLARED_POLICY, "https://github.com/acme/widget.git");
    let output = shim(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-R",
            "acme/widget",
            "-t",
            "Generated with Claude Code",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("faux ran:"),
        "{}",
        stdout(&output)
    );
    assert!(
        forge_was_asked(&root),
        "a typed destination was answered out of this repository's own declaration"
    );
}

// A shim that can be handed its own probe.
//
// On 2026-09-02 the released binary fork-bombed a workstation from inside this
// repository's own checkout: `git push` reached a `public-target` scope, the
// scope asked the forge what the target's visibility was, the question was
// asked by running `gh`, and PATH answers `gh` with the shim. The tree's policy
// listed `api:*` for `gh` by then, so the probe matched itself and asked again
// -- around two hundred and fifty processes a second, a load average of three
// thousand, and nothing short of `kill -9` on the process group stopped it.
//
// The `api:*` trigger is closed (a bodyless GET is exempt), so these cases go
// at the shape rather than at that entry: a `match` list of `*` over `git`,
// which is a policy anyone may write and which puts the shim in front of the
// `git remote get-url` the target resolver runs. Nothing about the released
// binary would have stopped that one either.
const OWN_PROBE_POLICY: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["git"]

[[shim]]
command = "git"
match = ["*"]
argv_subject = true
target = "git-remote"
scope = "public-target"
"#;

/// Run the shim with a wall-clock bound, and with extra environment.
///
/// Bounded because the defect under test is not a wrong answer: it is an
/// unbounded chain of processes, and a test that merely calls `output()` on one
/// hangs the suite and takes the machine with it. The bound is generous --
/// nothing here is meant to take a second -- so a failure is the shape rather
/// than a slow runner.
fn bounded(root: &Path, args: &[&str], environment: &[(&str, &str)]) -> (i32, String, String) {
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = root.join("bounded.out");
    let err = root.join("bounded.err");
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .arg("shim")
        .args(args)
        .current_dir(root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_SHIM_INNER")
        .stdout(Stdio::from(std::fs::File::create(&out).unwrap()))
        .stderr(Stdio::from(std::fs::File::create(&err).unwrap()));
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the shim did not finish within the bound, which is what an invocation that stands \
             in front of its own probe looks like"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    (
        status.code().unwrap_or(-1),
        std::fs::read_to_string(&out).unwrap(),
        std::fs::read_to_string(&err).unwrap(),
    )
}

/// The workspace above, with `git` on PATH being this binary and a real one
/// behind it.
fn own_probe_workspace() -> PathBuf {
    let root = workspace(OWN_PROBE_POLICY);
    // The shim, installed the way `uphold shim --install` installs one: a link
    // named for the command, landing on this binary. Every `git` the run spawns
    // for its own purposes resolves to this first.
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), root.join("bin/git")).unwrap();
    // The forge answer, so no case here needs a network or a token. `gh api
    // ... --jq .visibility` prints one word -- and records the marker it was
    // handed, which is the only place a probe's environment is visible from
    // outside: every internal spawn is read with `output()`, so what the inner
    // pass prints on stderr is captured by the outer one and goes nowhere.
    stub(
        &root,
        "gh",
        "#!/bin/sh\nprintf '%s' \"$UPHOLD_SHIM_INNER\" > \"$(dirname \"$0\")/../probe.depth\"\necho public\n",
    );
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );
    root
}

#[test]
fn a_shim_handed_its_own_probe_answers_it_once_rather_than_forever() {
    let root = own_probe_workspace();
    // `status` rather than `push`: the match list is `*`, so this is a matched
    // invocation like any other, and the command that runs at the end of it
    // touches no network.
    let (code, stdout, stderr) = bounded(&root, &["git", "status", "--short"], &[]);
    // Finishing at all is the assertion. Under the released binary this
    // invocation resolves `git remote get-url origin` to the shim, which
    // resolves it again, and the run ends when the machine does.
    assert_eq!(code, 0, "{stderr}");
    // The probes carried the marker, which is what made the pass through them
    // transparent rather than another round of the same question.
    assert_eq!(
        std::fs::read_to_string(root.join("probe.depth")).unwrap(),
        "1",
        "the forge probe was not marked as uphold's own"
    );
    // And the outer invocation still reached the real command afterwards: this
    // repository has an untracked `policy/` in it and `git status --short`
    // says so.
    assert!(stdout.contains("?? policy/"), "{stdout}");
}

#[test]
fn the_marker_exported_by_hand_says_the_command_ran_unchecked() {
    // Not a bypass anybody gains anything by: it is `UPHOLD_ALLOW=all` under
    // another name, and it is printed the way that one is, every time, so a
    // habit of it shows up in a shell history and in a CI log.
    let root = workspace(POLICY);
    let (code, stdout, stderr) = bounded(
        &root,
        &["faux", "pr", "create", "-t", "An ordinary title"],
        &[("UPHOLD_SHIM_INNER", "1")],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("faux ran unchecked, by UPHOLD_SHIM_INNER=1"),
        "{stderr}"
    );
    assert!(stdout.contains("faux ran:"), "{stdout}");
}

#[test]
fn a_marker_past_the_depth_a_probe_needs_is_the_loop_and_refuses() {
    // The second layer, which only matters if the first has been undone: a
    // marker deeper than any real chain reaches means something is calling
    // itself, and the honest answer is to name it and run nothing.
    let root = workspace(POLICY);
    let (code, stdout, stderr) = bounded(
        &root,
        &["faux", "pr", "create", "-t", "An ordinary title"],
        &[("UPHOLD_SHIM_INNER", "3")],
    );
    assert_eq!(code, 2, "{stderr}");
    assert!(!stdout.contains("faux ran:"), "{stdout}");
    assert!(stderr.contains("UPHOLD_SHIM_INNER=3"), "{stderr}");
    assert!(stderr.contains("Nothing was published"), "{stderr}");
}

/// A rule that refuses one verb by its command line, through a shim whose other
/// verbs are judged by their flags alone.
const ARGV_PER_VERB_POLICY: &str = r#"
[rule.no-release-create]
message = "Cut a release from the release workflow, not by hand."
regexp = '^release create'
subjects = ["argv"]
command.before = ["faux"]
command.scope = "always"

[[shim]]
command = "faux"
match = ["release:create", "pr:create"]
text_flags = ["-b", "--body"]
scope = "always"

  [[shim.verbs]]
  match = ["release:create"]
  text_flags = ["-n", "--notes"]
  argv_subject = true
"#;

#[test]
fn a_verbs_entry_can_hand_the_rules_the_command_line_for_that_verb_alone() {
    let root = workspace(ARGV_PER_VERB_POLICY);
    let refused = shim(&root, &["faux", "release", "create", "v1.0.0"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        !stdout(&refused).contains("faux ran:"),
        "{}",
        stdout(&refused)
    );
    assert!(
        stderr(&refused).contains("no-release-create"),
        "{}",
        stderr(&refused)
    );

    // The table leaves `argv_subject` off, so a verb the entry does not name
    // is never judged by its command line: a body that starts with the refused
    // words is text, and text is not what the rule asks about.
    let other = shim(&root, &["faux", "pr", "create", "-b", "release create"]);
    assert_eq!(code(&other), 0, "{}", stderr(&other));
    assert!(stdout(&other).contains("faux ran:"), "{}", stdout(&other));
}

#[test]
fn glab_work_items_judge_titles_descriptions_files_and_attachment_names() {
    let root = own_glab_workspace();
    let hidden = "a\u{200B}b";
    let attachment = format!("./{hidden}.png");
    let body_file = root.join("description.md");
    std::fs::write(&body_file, hidden).unwrap();
    for verb in ["create", "update"] {
        let mut command = vec!["glab", "work-items", verb];
        if verb == "update" {
            command.push("42");
        }
        for flag in ["-t", "--title", "-d", "--description"] {
            let mut args = command.clone();
            args.extend([flag, hidden]);
            refuses_each(&root, &[args], "glab ran:");
        }
        for pair in [
            ("--description-file", body_file.to_str().unwrap()),
            ("--attach", attachment.as_str()),
        ] {
            let mut args = command.clone();
            args.extend(<[&str; 2]>::from(pair));
            refuses_each(&root, &[args], "glab ran:");
        }
        let mut title = command.clone();
        title.extend(["--title", LOOKALIKE]);
        let output = shim(&root, &title);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        assert!(stderr(&output).contains("SUBJECT LINE"));
        assert!(!stdout(&output).contains("glab ran:"));

        let mut args = command.clone();
        args.extend(["--description-file", "-"]);
        let output = shim_fed(&root, &args, hidden);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        assert!(!stdout(&output).contains("glab ran:"));

        let mut args = command;
        args.extend([
            "-tClean title",
            "--description=Clean body",
            "--attach",
            "./plain.png",
        ]);
        if verb == "create" {
            args.extend(["-Tissue", "--output=json"]);
        } else {
            // This is a milestone, not the table's parent-level message flag.
            args.extend(["-m", hidden]);
        }
        let output = shim(&root, &args);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stdout(&output).contains("glab ran:"));
        assert!(!stderr(&output).contains("editor"));
    }
}

#[test]
fn glab_work_items_refuse_unread_editor_text_and_group_targets() {
    let root = own_glab_workspace();
    for verb in ["create", "update"] {
        for flag in ["-d", "--description"] {
            unreadable_each(
                &root,
                &[vec!["glab", "work-items", verb, flag, "-"]],
                "pass the text with `--description-file` instead",
                "glab ran:",
            );
        }
        for flag in ["-gteam", "--group=team"] {
            unreadable_each(
                &root,
                &[vec!["glab", "work-items", verb, flag, "-tClean"]],
                "targets a group",
                "glab ran:",
            );
        }
    }
}

#[test]
fn glab_work_items_group_environment_requires_a_project_override() {
    let root = own_glab_workspace();
    for verb in ["create", "update"] {
        let command = ["glab", "work-items", verb, "-tClean"];
        let output = shim_with(&root, &command, &[("GITLAB_GROUP", "team")]);
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(stderr(&output).contains("`GITLAB_GROUP` targets a group"));
        assert!(!stdout(&output).contains("glab ran:"));
        let mut args = command.to_vec();
        args.extend(["--repo", "team/project"]);
        let output = shim_with(&root, &args, &[("GITLAB_GROUP", "team")]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stdout(&output).contains("glab ran:"));
    }
}

// ── UPHOLD_JUNIT: what one invocation decided, as one JUnit document ──

/// [`shim_with`], with `UPHOLD_JUNIT` naming `junit`.
fn shim_recorded(root: &Path, args: &[&str], junit: &Path, variables: &[(&str, &str)]) -> Output {
    let mut all = vec![("UPHOLD_JUNIT", junit.to_str().unwrap())];
    all.extend_from_slice(variables);
    shim_with(root, args, &all)
}

/// The evidence directory of a fixture, made.
fn evidence(root: &Path) -> PathBuf {
    let directory = root.join("evidence");
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// The shim runs many times in one act, so a directory gets one file per
/// invocation -- two `faux` calls leave two documents, and neither replaced
/// the other. Each is the `uphold shim <command>` suite, one testcase per rule
/// with the kind of subject it read, and the answer the stderr report gave.
#[test]
fn each_invocation_writes_its_own_document_and_two_leave_two() {
    let root = workspace(BUILTIN_CHECKER);
    let directory = evidence(&root);
    let refused = shim_recorded(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "this fixes acme-private/thing",
        ],
        &directory,
        &[],
    );
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    let clean = shim_recorded(
        &root,
        &["faux", "pr", "create", "-b", "an ordinary change"],
        &directory,
        &[],
    );
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
    assert!(stdout(&clean).contains("faux ran"), "{}", stdout(&clean));

    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 2, "{files:?}");
    let mut states = Vec::new();
    for path in &files {
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with("uphold-shim-faux-")
                && path.extension().is_some_and(|extension| extension == "xml"),
            "{name}"
        );
        let (suite, text) = support::junit::suite(path);
        assert_eq!(suite.name.as_str(), "uphold shim faux");
        assert_eq!(support::junit::package(&suite), Some("uphold"));
        assert_eq!(suite.tests, 1, "{suite:?}");
        let case = support::junit::case(&suite, "no-private-repo-names");
        assert_eq!(
            support::junit::property(case, "builtin"),
            Some("no-private-repo-names")
        );
        assert_eq!(support::junit::properties(case, "subject"), ["text"]);
        assert_eq!(support::junit::property(case, "seam"), Some("shim"));
        assert!(!text.contains("acme-private"), "{text}");
        assert!(!text.contains("ordinary"), "{text}");
        states.push(support::junit::state(case).0);
    }
    states.sort_unstable();
    assert_eq!(states, ["failure", "pass"]);
}

/// A program the shim consults is the shim's own dispatch, and its answer is
/// a testcase under the rule that named it. The program here is `uphold guard
/// --text`, which would write a document of its own about the same body if
/// it inherited the variable -- one refusal, counted twice.
#[test]
fn a_consulted_checker_writes_no_document_of_its_own() {
    let root = workspace(POLICY);
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
        &directory,
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, _) = support::junit::suite(files.first().unwrap());
    assert_eq!(suite.name.as_str(), "uphold shim faux");
    let case = support::junit::case(&suite, "no-published-markers");
    assert_eq!(
        support::junit::state(case),
        ("failure", Some("no-published-markers refused"))
    );
    assert_eq!(support::junit::property(case, "builtin"), None);
}

/// An exit 2 no one rule owns -- here, a body nothing stands in front of --
/// still leaves a document, and the document does not read as a pass: it
/// carries an error testcase for the run itself.
#[test]
fn an_exit_two_no_rule_owns_is_an_error_in_the_document() {
    let root = workspace(NARROWED_CHECKER);
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &["faux", "issue", "create", "-t", "An ordinary title"],
        &directory,
        &[],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, _) = support::junit::suite(files.first().unwrap());
    assert_eq!((suite.tests, suite.errors), (1, 1), "{suite:?}");
    assert_eq!(
        support::junit::state(support::junit::case(&suite, "uphold")),
        ("error", Some("uphold could not look"))
    );
}

/// A file value at the shim would be replaced by every `gh` call in one act,
/// so it is exit 2 naming the value -- refused before the wrapped command
/// runs, as every other exit 2 here is, and nothing is written.
#[test]
fn a_file_value_is_exit_two_and_the_command_never_runs() {
    let root = workspace(BUILTIN_CHECKER);
    let file = root.join("shim.xml");
    let output = shim_recorded(
        &root,
        &["faux", "pr", "create", "-b", "an ordinary change"],
        &file,
        &[],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains(&format!("UPHOLD_JUNIT={}", file.display())),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
    assert!(!file.exists());
}

/// `UPHOLD_ALLOW=all` runs the command before a rule is read, so there is no
/// rule to give a testcase. The suite still says what happened: no tests, and
/// a suite property `allowed=all`, so "ran unchecked" is a document rather
/// than an absence.
#[test]
fn allow_all_writes_a_suite_of_no_rules_that_says_so() {
    let root = workspace(BUILTIN_CHECKER);
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "-b",
            "this fixes acme-private/thing",
        ],
        &directory,
        &[("UPHOLD_ALLOW", "all")],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, _) = support::junit::suite(files.first().unwrap());
    assert_eq!(suite.name.as_str(), "uphold shim faux");
    assert_eq!(suite.tests, 0, "{suite:?}");
    let allowed: Vec<(&str, &str)> = suite
        .properties
        .iter()
        .map(|property| (property.name.as_str(), property.value.as_str()))
        .collect();
    assert_eq!(allowed, [("allowed", "all")]);
}

/// A rule whose own scope did not hold here neither ran nor was bypassed: it
/// is a skipped testcase saying the destination stood it down, so a reader
/// asking whether it ran on this body is answered by the file.
#[test]
fn a_rule_stood_down_at_this_destination_is_skipped_with_its_scope() {
    let root = workspace(NARROWER_RULE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
        &directory,
        &[],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, _) = support::junit::suite(files.first().unwrap());
    assert_eq!((suite.tests, suite.skipped), (1, 1), "{suite:?}");
    let case = support::junit::case(&suite, "no-published-markers");
    assert_eq!(
        support::junit::state(case),
        ("skipped", Some("out of scope for this invocation"))
    );
    assert_eq!(support::junit::property(case, "scope"), Some("invocation"));
    assert_eq!(support::junit::property(case, "allowed"), None);
}

/// A consultation is dispatch, not judgment: the rules it ran each get a
/// testcase, and it gets none, since both would count one refusal twice.
#[test]
fn a_consultation_records_the_rules_it_ran_and_not_itself() {
    let root = workspace(WIDER_RULE_POLICY);
    std::fs::remove_file(root.join("bin/uphold")).unwrap();
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &["faux", "pr", "create", "-t", "Generated with Claude Code"],
        &directory,
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let files = support::junit::files_in(&directory);
    let (suite, _) = support::junit::suite(files.first().unwrap());
    assert_eq!((suite.tests, suite.failures), (1, 1), "{suite:?}");
    assert_eq!(
        support::junit::state(support::junit::case(&suite, "prevent-ai-author")),
        ("failure", Some("prevent-ai-author refused"))
    );
}

/// A pull-request body refused on its way to a private repository.
const PRIVATE_DESTINATION_POLICY: &str = r#"
[[shim]]
command = "faux"
match = ["pr:create"]
title_flags = ["-t", "--title"]
text_flags = ["-b", "--body"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"

[rule.prevent-ai-author]
builtin = "prevent-ai-author"
command.before = ["faux"]

[rule.no-private-repo-names]
builtin = "no-private-repo-names"
visibility = "public"
command.before = ["faux"]

[rule.no-running-os-identity-metadata]
message = "Do not publish host identity."
forbidden_literals = "running-os-identity"
files.include = ["evidence"]
files.word = true
"#;

/// The repository a shim invocation publishes to is what a private-names rule
/// protects, so the record of that invocation names none of it: no owner, no
/// repository, no URL, no title, no body -- only rule ids and the kinds of
/// subject they read. And it is held to the rule the fleet holds a published
/// file to: the identity scan reads this machine's user name, home path and
/// hostname and finds none of them in it.
#[test]
fn a_refused_body_to_a_private_destination_leaves_no_trace_of_it_in_the_file() {
    let root = checkout_under(PRIVATE_DESTINATION_POLICY);
    let directory = evidence(&root);
    let output = shim_recorded(
        &root,
        &[
            "faux",
            "pr",
            "create",
            "--repo",
            "example-org/private-repo",
            "-t",
            "Fix the parser",
            "-b",
            "Refs example-org/private-repo#1\n\nGenerated with Claude Code",
        ],
        &directory,
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("attribution"),
        "{}",
        stderr(&output)
    );

    let files = support::junit::files_in(&directory);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, text) = support::junit::suite(files.first().unwrap());
    let ai = support::junit::case(&suite, "prevent-ai-author");
    assert_eq!(support::junit::state(ai).0, "failure");
    assert_eq!(
        support::junit::properties(ai, "subject"),
        ["title", "text"],
        "{suite:?}"
    );
    let names = support::junit::case(&suite, "no-private-repo-names");
    assert_eq!(support::junit::state(names), ("pass", None));
    for absent in [
        // The repository half alone is a substring of the rule's own id, so
        // the owner and the whole name are what is looked for.
        "example-org",
        "example-org/private-repo",
        "github.com",
        "https://",
        "Fix the parser",
        "Refs",
        "Generated",
        "main",
        "faux pr",
    ] {
        assert!(!text.contains(absent), "{absent:?} in {text}");
    }

    support::git(&root, &["add", "-A"]);
    let scan = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("scan")
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .output()
        .unwrap();
    assert_eq!(code(&scan), 0, "{}", stderr(&scan));
}

// ── who a `gh` write runs as ─────────────────────────────────────────

/// The declaration: every write the `gh` table matches runs as one App.
///
/// The table's own scope is `always` so no case needs a forge to say whether
/// the destination is public; the rule writes `always` itself, as the loader
/// requires of it.
const ACTOR_POLICY: &str = r#"
[rule.app-actor]
builtin = "prevent-actor-mismatch"
actor = "example-app[bot]"
command.before = ["gh"]
command.scope = "always"

[[shim]]
command = "gh"
match = ["pr:create", "pr:comment", "pr:merge", "api:*"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"
"#;

/// A `gh` that answers the identity probe by the token in its environment,
/// writes the probe's argv to `viewer-argv` in the fixture, and otherwise
/// reports the call instead of making one.
///
/// The token decides because that is what the forge does. One per answer:
/// the declared App, another App, a forge that cannot be reached, and a forge
/// that answers with no login.
fn stub_gh_viewer(root: &Path) {
    stub(
        root,
        "gh",
        &format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
             *viewer*)\n\
               printf '%s\\n' \"$*\" >> '{}'\n\
               token=\"${{GH_TOKEN:-$GITHUB_TOKEN}}\"\n\
               case \"$token\" in\n\
               ghs_declared*) echo '{{\"data\":{{\"viewer\":{{\"login\":\"example-app[bot]\"}}}}}}' ;;\n\
               ghs_other*) echo '{{\"data\":{{\"viewer\":{{\"login\":\"other-app[bot]\"}}}}}}' ;;\n\
               ghs_garbled*) echo '{{\"data\":{{}}}}' ;;\n\
               *) echo 'error connecting to api.github.com' >&2; exit 1 ;;\n\
               esac ;;\n\
             *) echo \"gh ran: $*\" ;;\n\
             esac\n",
            root.join("viewer-argv").display()
        ),
    );
}

/// The fixture for this section: the declaration, the stub, nothing asked yet.
fn actor_workspace(policy: &str) -> PathBuf {
    let root = workspace(policy);
    stub_gh_viewer(&root);
    root
}

/// What the identity probe was run with, one line per run.
fn viewer_argv(root: &Path) -> Vec<String> {
    std::fs::read_to_string(root.join("viewer-argv"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The write every case below attempts, unless it says otherwise.
/// Both halves of the message are given, so the forge is not asked what it
/// would compose: that lookup is the text guards' business, and the stub here
/// answers only the identity probe.
const MERGE: &[&str] = &[
    "gh",
    "pr",
    "merge",
    "1",
    "--squash",
    "-t",
    "Fix the parser",
    "-b",
    "Ordinary body",
];

#[test]
fn a_write_with_no_token_is_the_stored_personal_login_and_is_refused() {
    // The incident, as it happened: plain `gh` in a workspace that declared
    // its App, and `gh` falling back to the login it stores, which is the
    // operator's. Refused without asking anybody.
    let root = actor_workspace(ACTOR_POLICY);
    let output = shim(&root, MERGE);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    let text = stderr(&output);
    for says in [
        "app-actor: `gh pr merge` would run as a personal login",
        "neither GH_TOKEN nor GITHUB_TOKEN",
        "run as example-app[bot]",
        "change `actor` on rule \"app-actor\"",
        "Nothing was published. Fix the credential, or override once with UPHOLD_ALLOW.",
    ] {
        assert!(text.contains(says), "{says:?} not in {text}");
    }
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn every_personal_token_kind_is_refused_without_asking_the_forge() {
    let root = actor_workspace(ACTOR_POLICY);
    for (variable, token, kind) in [
        (
            "GH_TOKEN",
            "ghp_0123456789abcdef",
            "classic personal access token",
        ),
        (
            "GITHUB_TOKEN",
            "github_pat_0123456789",
            "fine-grained personal access token",
        ),
        ("GH_TOKEN", "gho_0123456789abcdef", "OAuth token"),
        ("GH_TOKEN", "ghu_0123456789abcdef", "user-to-server token"),
    ] {
        let output = shim_with(&root, MERGE, &[(variable, token)]);
        assert_eq!(code(&output), 1, "{token}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"));
        let text = stderr(&output);
        assert!(text.contains("would run as a personal login"), "{text}");
        assert!(text.contains(&format!("{variable} holds")), "{text}");
        assert!(text.contains(kind), "{kind:?} not in {text}");
        assert!(!text.contains(token), "the token was printed: {text}");
    }
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn another_apps_installation_token_is_refused_by_the_login_the_forge_reports() {
    let root = actor_workspace(ACTOR_POLICY);
    let token = "ghs_other0123456789";
    let output = shim_with(&root, MERGE, &[("GH_TOKEN", token)]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    let text = stderr(&output);
    assert!(text.contains("would run as other-app[bot]"), "{text}");
    assert!(text.contains("run as example-app[bot]"), "{text}");
    assert!(!text.contains(token), "the token was printed: {text}");
    // Asked once, of `gh`, with the token in its environment and not on its
    // command line.
    let asked = viewer_argv(&root);
    assert_eq!(asked.len(), 1, "{asked:?}");
    let probe = asked.first().unwrap();
    assert!(!probe.contains(token), "the token was in argv: {asked:?}");
    assert!(probe.contains("--hostname github.com"), "{asked:?}");
}

#[test]
fn the_declared_apps_installation_token_runs_the_write() {
    let root = actor_workspace(ACTOR_POLICY);
    for variable in ["GH_TOKEN", "GITHUB_TOKEN"] {
        let output = shim_with(&root, MERGE, &[(variable, "ghs_declared0123456789")]);
        assert_eq!(code(&output), 0, "{variable}: {}", stderr(&output));
        assert!(
            stdout(&output).contains("gh ran: pr merge 1"),
            "{}",
            stdout(&output)
        );
    }
    let asked = viewer_argv(&root);
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(asked.iter().all(|argv| !argv.contains("ghs_")), "{asked:?}");
}

#[test]
fn a_forge_that_could_not_say_whose_token_it_is_is_exit_2() {
    let root = actor_workspace(ACTOR_POLICY);
    for (token, said) in [
        (
            "ghs_offline0123456789",
            "error connecting to api.github.com",
        ),
        ("ghs_garbled0123456789", "no `data.viewer.login`"),
    ] {
        let output = shim_with(&root, MERGE, &[("GH_TOKEN", token)]);
        assert_eq!(code(&output), 2, "{token}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"));
        let text = stderr(&output);
        assert!(text.contains("could not be established"), "{text}");
        assert!(text.contains(said), "{said:?} not in {text}");
        assert!(text.contains("UPHOLD_ALLOW=app-actor"), "{text}");
        assert!(!text.contains(token), "the token was printed: {text}");
    }
}

#[test]
fn a_mutating_api_call_is_a_write_and_a_bodyless_get_is_not() {
    let root = actor_workspace(ACTOR_POLICY);
    for write in [
        &[
            "gh",
            "api",
            "-X",
            "DELETE",
            "repos/example-user/widget/issues/comments/1",
        ][..],
        &["gh", "api", "graphql", "-f", "query=mutation { x }"][..],
        &["gh", "pr", "comment", "1", "-b", "Ordinary body"][..],
    ] {
        let output = shim(&root, write);
        assert_eq!(code(&output), 1, "{write:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{write:?}");
    }
    // A read is never guarded: a GET with no field, which is also what this
    // tool's own lookups run, and a verb the table does not name as a write.
    for read in [
        &["gh", "api", "repos/example-user/widget"][..],
        &["gh", "pr", "view", "1"][..],
        &["gh", "pr", "list"][..],
    ] {
        let output = shim(&root, read);
        assert_eq!(code(&output), 0, "{read:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{read:?}");
    }
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn a_write_to_another_host_is_exit_2_rather_than_judged_against_github_com() {
    let root = actor_workspace(ACTOR_POLICY);
    let output = shim_with(
        &root,
        &[
            "gh",
            "api",
            "--hostname",
            "github.example.com",
            "-X",
            "POST",
            "repos/example-user/widget/issues",
        ],
        &[("GH_TOKEN", "ghs_declared0123456789")],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    assert!(
        stderr(&output).contains("reaches github.example.com"),
        "{}",
        stderr(&output)
    );
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn gh_api_reaches_gh_host_and_not_the_checkouts_remote() {
    // `gh api` takes its host from `--hostname`, then `GH_HOST`, and never from
    // the remote: read off the remote, this write to another host was judged
    // as a github.com one, against a token `gh` does not send there.
    let root = actor_workspace(ACTOR_POLICY);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/widget.git",
        ],
    );
    let output = shim_with(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "POST",
            "repos/example-user/widget/issues",
            "-f",
            "title=x",
        ],
        &[
            ("GH_TOKEN", "ghs_declared0123456789"),
            ("GH_HOST", "github.example.com"),
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    assert!(
        stderr(&output).contains("reaches github.example.com"),
        "{}",
        stderr(&output)
    );
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn the_actor_refusal_is_given_before_the_tables_scope_asks_the_forge() {
    // A `public-target` table asks the forge whether the destination is
    // public, with the credential in question. Asked first, a forge that could
    // not answer ended the run with exit 2 and the actor refusal was never
    // seen.
    let root = workspace(&ACTOR_POLICY.replace(
        "target = \"forge-repo\"\nscope = \"always\"",
        "target = \"forge-repo\"\nscope = \"public-target\"",
    ));
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/widget.git",
        ],
    );
    stub(
        &root,
        "gh",
        &format!(
            "#!/bin/sh\n\
             case \"$*\" in\n\
             *visibility*) echo \"$*\" >> '{}'; echo 'error connecting to api.github.com' >&2; exit 1 ;;\n\
             *) echo \"gh ran: $*\" ;;\n\
             esac\n",
            root.join("visibility-asked").display()
        ),
    );
    let output = shim(&root, MERGE);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("would run as a personal login"),
        "{}",
        stderr(&output)
    );
    assert!(
        !root.join("visibility-asked").exists(),
        "the forge was asked first"
    );
}

#[test]
fn uphold_allow_names_the_rule_and_records_the_bypass() {
    let root = actor_workspace(ACTOR_POLICY);
    let junit = evidence(&root);
    let output = shim_recorded(&root, MERGE, &junit, &[("UPHOLD_ALLOW", "app-actor")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"));
    let files = support::junit::files_in(&junit);
    assert_eq!(files.len(), 1, "{files:?}");
    let (suite, _) = support::junit::suite(files.first().unwrap());
    let case = support::junit::case(&suite, "app-actor");
    assert_eq!(support::junit::state(case).0, "skipped", "{suite:?}");
    assert_eq!(support::junit::property(case, "allowed"), Some("id"));
}

#[test]
fn without_the_declaration_a_write_under_a_personal_login_runs_as_before() {
    // A repository that is a person's own declares nothing, and nothing here
    // changes for it: no token, a personal token, and nobody asked.
    let root = actor_workspace(
        r#"
[rule.no-outage-names]
message = "name a change for the work, not the customer"
regexp = "acme-outage"
command.before = ["gh"]
files.exclude = ["policy/**"]

[[shim]]
command = "gh"
match = ["pr:create", "pr:comment", "pr:merge", "api:*"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
scope = "always"
"#,
    );
    for variables in [&[][..], &[("GH_TOKEN", "ghp_0123456789abcdef")][..]] {
        let output = shim_with(&root, MERGE, variables);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stdout(&output).contains("gh ran: pr merge 1"));
    }
    assert!(viewer_argv(&root).is_empty(), "the forge was asked");
}

#[test]
fn a_malformed_declaration_is_refused_before_anything_runs() {
    let root = actor_workspace(&ACTOR_POLICY.replace("example-app[bot]", "example-user"));
    let output = shim_with(&root, MERGE, &[("GH_TOKEN", "ghs_declared0123456789")]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!stdout(&output).contains("gh ran:"));
    assert!(
        stderr(&output).contains("is not an App's bot login"),
        "{}",
        stderr(&output)
    );
}

// ── a merge commit with no subject ───────────────────────────────────

/// A consuming repository: the inherit line, an owner, a remote, and its own
/// shim tables. The merge-subject rule is the set's and nowhere in this file,
/// so every case below is judged by the one rule body that ships.
const MERGE_SUBJECT_POLICY: &str = r#"
owner = "example-user"

[inherit]
sets = ["published-text"]

[[shim]]
command = "gh"
match = ["pr:merge", "api:*"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--subject"]
file_flags = ["-F", "--body-file"]
target_flags = ["-R", "--repo"]
target = "forge-repo"
scope = "always"

[[shim]]
command = "git"
match = ["push:*"]
"#;

/// The rule's id: a contract, since a caller that relies on this verdict names
/// it and checks that it is in force.
const MERGE_SUBJECT_RULE: &str = "no-empty-merge-subject";

/// The fixture: the policy, a remote the destination guard owns, and a `gh`
/// that can say what the forge would compose for a merge whose subject was not
/// given, which is the forge's to write and is allowed.
fn merge_workspace() -> PathBuf {
    let root = workspace(MERGE_SUBJECT_POLICY);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-user/widget.git",
        ],
    );
    forge_stub(&root);
    root
}

/// `gh pr merge 1 --squash` with `extra` after it.
fn merge_with(extra: &[&str]) -> Vec<String> {
    ["gh", "pr", "merge", "1", "--squash"]
        .iter()
        .chain(extra)
        .map(|word| (*word).to_owned())
        .collect()
}

fn run_merge(root: &Path, args: &[String]) -> Output {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    shim(root, &args)
}

/// `uphold guard --text -` over `message`, in `root`.
fn guard_text(root: &Path, message: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--text", "-"])
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), message.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// The GitHub MCP server's merge tool, as Claude Code names it.
const MCP_MERGE_TOOL: &str = "mcp__github__merge_pull_request";

/// `uphold hook claude-code` over a pending call of `tool` with `input`, in
/// `root`. The verdict is the harness's document: a refusal is a `deny` on
/// stdout at exit 0, and a pass is exit 0 and nothing on stdout.
fn hook_call(root: &Path, tool: &str, input: &serde_json::Value) -> Output {
    let event = serde_json::json!({"tool_name": tool, "tool_input": input}).to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["hook", "claude-code"])
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), event.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

/// Whether the harness was told to deny the call. Exit 0 either way: exit 1
/// is a failure of the hook, which the harness lets the call through on.
fn hook_denied(output: &Output) -> bool {
    assert_eq!(code(output), 0, "{}", stderr(output));
    if output.stdout.is_empty() {
        return false;
    }
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    document.pointer("/hookSpecificOutput/permissionDecision") == Some(&serde_json::json!("deny"))
}

/// A pending `merge_pull_request` call: the arguments the tool takes, and
/// `extra` beside them.
fn mcp_merge(extra: &serde_json::Value) -> serde_json::Value {
    let mut input = serde_json::json!({
        "owner": "example-user",
        "repo": "widget",
        "pullNumber": 1,
        "merge_method": "squash",
    });
    input
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    input
}

/// The merge endpoint as a path.
const MERGE_ENDPOINT: &str = "repos/example-user/widget/pulls/1/merge";

/// The merge endpoint, in the two spellings an agent writes.
const MERGE_ENDPOINTS: &[&str] = &[
    MERGE_ENDPOINT,
    "https://api.github.com/repos/example-user/widget/pulls/1/merge",
];

#[test]
fn one_rule_gives_one_verdict_at_the_shim_the_hook_and_the_text_seam() {
    // The same subjects through every seam. At the shim, the REST merge sends
    // `commit_title` as written; at the hook, the GitHub MCP server's merge
    // tool sends it untrimmed and leaves an exactly empty one out (go-github
    // v92.0.0, github/pulls.go:514, `omitempty`), so the forge writes the pull
    // request's title and the hook judges nothing; at the text seam, the same
    // subject is the first line of the message the squash merge would have
    // stored -- with the forge's ` (#N)` already on it, which is the case the
    // suffix is for.
    let root = merge_workspace();
    for (subject, refused) in [
        ("", true),
        (" ", true),
        ("\t", true),
        (" (#12)", true),
        ("(#12)", true),
        ("  (#12)  ", true),
        ("Fix x (#12)", false),
        ("Fix x", false),
        ("(#12) Fix x", false),
        ("(wip) Fix x", false),
    ] {
        let expected = i32::from(refused);
        let field = format!("commit_title={subject}");
        let at_shim = shim(
            &root,
            &["gh", "api", "-X", "PUT", MERGE_ENDPOINT, "-f", &field],
        );
        assert_eq!(
            code(&at_shim),
            expected,
            "shim {subject:?}: {}",
            stderr(&at_shim)
        );
        assert_eq!(
            !stdout(&at_shim).contains("gh ran:"),
            refused,
            "{subject:?}"
        );
        let at_hook = hook_call(
            &root,
            MCP_MERGE_TOOL,
            &mcp_merge(&serde_json::json!({"commit_title": subject})),
        );
        let sent_by_the_server = !subject.is_empty();
        assert_eq!(
            hook_denied(&at_hook),
            refused && sent_by_the_server,
            "hook {subject:?}: {}",
            stderr(&at_hook)
        );
        for message in [
            subject.to_owned(),
            format!("{subject}\n\nWhy it changed.\n"),
        ] {
            let at_text = guard_text(&root, &message);
            assert_eq!(
                code(&at_text),
                expected,
                "text {message:?}: {}",
                stderr(&at_text)
            );
        }
        if refused {
            let text = stderr(&at_shim);
            assert!(
                text.contains(&format!("{MERGE_SUBJECT_RULE}: the title subject")),
                "{text}"
            );
            assert!(
                text.contains("the title subject does not satisfy"),
                "{text}"
            );
            assert!(
                stderr(&guard_text(&root, subject)).contains("(in subject line)"),
                "{subject:?}"
            );
        }
        if refused && sent_by_the_server {
            let text = stderr(&at_hook);
            assert!(
                text.contains(&format!("{MERGE_SUBJECT_RULE}: the title subject")),
                "{text}"
            );
            assert!(
                text.contains(&format!("{MCP_MERGE_TOOL} commit_title")),
                "{text}"
            );
        }
    }
}

#[test]
fn an_mcp_merge_is_judged_on_its_subject_and_never_on_its_body() {
    let root = merge_workspace();
    for (extra, refused) in [
        // An empty or blank body is how the list of the branch's commits is
        // kept out of a squash commit, by any route.
        (
            serde_json::json!({"commit_title": "Fix x", "commit_message": ""}),
            false,
        ),
        (
            serde_json::json!({"commit_title": "Fix x", "commit_message": " "}),
            false,
        ),
        // Left off: the forge writes the pull request's title.
        (serde_json::json!({}), false),
        (serde_json::json!({"commit_message": ""}), false),
        // Exactly empty is left out by the server, whatever the body says.
        (
            serde_json::json!({"commit_title": "", "commit_message": ""}),
            false,
        ),
        (
            serde_json::json!({"commit_title": " ", "commit_message": "Why."}),
            true,
        ),
    ] {
        let output = hook_call(&root, MCP_MERGE_TOOL, &mcp_merge(&extra));
        assert_eq!(
            hook_denied(&output),
            refused,
            "{extra}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn an_empty_title_the_mcp_server_sends_is_still_judged() {
    // Only `commit_title` is taken out when empty: `update_pull_request` sends
    // an empty `title` as written (github-mcp-server v2.0.2,
    // pkg/github/pullrequests.go:1039), and the pull request's title is what a
    // squash merge left without a subject is given.
    let root = merge_workspace();
    let output = hook_call(
        &root,
        "mcp__github__update_pull_request",
        &serde_json::json!({"owner": "example-user", "repo": "widget", "pullNumber": 1, "title": ""}),
    );
    assert!(hook_denied(&output), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("mcp__github__update_pull_request title"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn the_rule_is_listed_as_in_force_at_every_seam() {
    // What a caller that relies on the verdict reads to fail closed when the
    // rule is missing: the id, and the seams it runs at.
    let root = merge_workspace();
    let listed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["rules", "--effective", "--json"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let rules: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let rule = rules
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["id"] == MERGE_SUBJECT_RULE)
        .unwrap();
    assert_eq!(
        rule["seams"],
        serde_json::json!(["shim", "hook", "text", "guard-text"]),
        "{rule}"
    );
}

#[test]
fn a_merge_given_a_whitespace_subject_is_refused() {
    // `gh` sends a subject of whitespace as the headline, and the forge then
    // writes ` (#N)` -- or a line of spaces before it -- onto the base branch.
    let root = merge_workspace();
    for extra in [
        &["--subject", " "][..],
        &["--subject= \t"][..],
        &["-t", "   ", "--body", "Why."][..],
        &["--subject", " (#12)"][..],
    ] {
        let output = run_merge(&root, &merge_with(extra));
        assert_eq!(code(&output), 1, "{extra:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{extra:?}");
        let text = stderr(&output);
        assert!(text.contains(MERGE_SUBJECT_RULE), "{text}");
        assert!(
            text.contains("Nothing was published. Fix the text"),
            "{text}"
        );
    }
}

#[test]
fn a_merge_given_an_empty_subject_a_written_one_or_none_runs() {
    let root = merge_workspace();
    for extra in [
        // Exactly empty: `gh` sends no headline for it (cli/cli v2.102.0,
        // pkg/cmd/pr/merge/http.go:68), so the forge writes the pull request's
        // title, as if the flag were absent, and the shim reads that instead.
        &["--subject", ""][..],
        &["--subject="][..],
        // Written.
        &["--subject", "Fix the parser", "--body", "Why it was wrong."][..],
        // Absent: the forge writes the subject, which is the pull request's
        // title, and the body.
        &[][..],
        // An empty body is not judged. It is how the list of the branch's
        // commits is kept out of a squash commit.
        &["-t", "Fix the parser", "--body", ""][..],
        &["-t", "Fix the parser", "-b", " "][..],
    ] {
        let output = run_merge(&root, &merge_with(extra));
        assert_eq!(code(&output), 0, "{extra:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran: pr merge 1"), "{extra:?}");
    }
    std::fs::write(root.join("empty.md"), "").unwrap();
    let output = run_merge(
        &root,
        &merge_with(&["-t", "Fix the parser", "-F", "empty.md"]),
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_merge_through_the_api_with_an_empty_or_blank_title_is_refused_in_every_field_form() {
    // The API sends what it is handed, so here an exactly empty title is an
    // empty subject too -- the realistic road to ` (#N)`.
    let root = merge_workspace();
    std::fs::write(root.join("empty.txt"), "").unwrap();
    std::fs::write(
        root.join("body.json"),
        r#"{"commit_title":"","merge_method":"squash"}"#,
    )
    .unwrap();
    for endpoint in MERGE_ENDPOINTS {
        for fields in [
            &["-f", "commit_title="][..],
            &["--raw-field", "commit_title= "][..],
            &["-F", "commit_title="][..],
            &["--field", "commit_title=@empty.txt"][..],
            &["--input", "body.json"][..],
        ] {
            let mut args = vec!["gh", "api", "-X", "PUT", endpoint];
            args.extend(fields);
            let output = shim(&root, &args);
            assert_eq!(code(&output), 1, "{args:?}: {}", stderr(&output));
            assert!(!stdout(&output).contains("gh ran:"), "{args:?}");
            assert!(
                stderr(&output).contains(MERGE_SUBJECT_RULE),
                "{}",
                stderr(&output)
            );
        }
    }
}

#[test]
fn a_merge_through_the_api_with_a_title_or_none_runs_whatever_its_body() {
    let root = merge_workspace();
    std::fs::write(
        root.join("body.json"),
        r#"{"commit_title":"Fix the parser","commit_message":""}"#,
    )
    .unwrap();
    for endpoint in MERGE_ENDPOINTS {
        for fields in [
            &[
                "-f",
                "commit_title=Fix the parser",
                "-f",
                "commit_message=Why.",
            ][..],
            &["-F", "commit_title=Fix the parser"][..],
            &["--input", "body.json"][..],
            // An empty body is not judged.
            &["-f", "commit_title=Fix the parser", "-f", "commit_message="][..],
            // No title: the forge composes one.
            &["-f", "merge_method=squash", "-f", "commit_message="][..],
        ] {
            let mut args = vec!["gh", "api", "-X", "PUT", endpoint];
            args.extend(fields);
            let output = shim(&root, &args);
            assert_eq!(code(&output), 0, "{args:?}: {}", stderr(&output));
            assert!(stdout(&output).contains("gh ran: api"), "{args:?}");
        }
    }
}

#[test]
fn a_graphql_merge_with_a_blank_headline_is_refused_as_a_literal_or_a_variable() {
    let root = merge_workspace();
    let literal = |headline: &str| {
        format!(
            "query=mutation {{ mergePullRequest(input: {{pullRequestId: \"PR_1\", \
             mergeMethod: SQUASH, commitHeadline: {headline}}}) {{ clientMutationId }} }}"
        )
    };
    let variable = "query=mutation($id: ID!, $headline: String) { mergePullRequest(input: \
                    {pullRequestId: $id, commitHeadline: $headline}) { clientMutationId } }";
    std::fs::write(
        root.join("graphql.json"),
        serde_json::json!({
            "query": variable.trim_start_matches("query="),
            "variables": {"id": "PR_1", "headline": " "},
        })
        .to_string(),
    )
    .unwrap();
    for (fields, expected) in [
        (vec![literal("\"\"")], 1),
        (vec![literal("\" \\n \"")], 1),
        (vec![literal("\"\\u0020\"")], 1),
        (vec![literal("\"\"\"  \"\"\"")], 1),
        (vec![literal("\" (#12)\"")], 1),
        (vec![literal("\"Fix the parser\"")], 0),
        (vec![variable.to_owned(), String::from("headline=")], 1),
        (vec![String::from("headline= "), variable.to_owned()], 1),
        (
            vec![variable.to_owned(), String::from("headline=Fix the parser")],
            0,
        ),
        // A variable nobody gave is no headline, and the forge composes one.
        (vec![variable.to_owned()], 0),
    ] {
        let mut args = vec!["gh", "api", "graphql"];
        for field in &fields {
            args.extend(["-f", field.as_str()]);
        }
        let output = shim(&root, &args);
        assert_eq!(code(&output), expected, "{fields:?}: {}", stderr(&output));
        if expected == 1 {
            assert!(
                stderr(&output).contains(MERGE_SUBJECT_RULE),
                "{}",
                stderr(&output)
            );
        }
    }
    let output = shim(&root, &["gh", "api", "graphql", "--input", "graphql.json"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

#[test]
fn uphold_allow_stands_the_merge_subject_rule_down_for_one_invocation() {
    let root = merge_workspace();
    let output = shim_with(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "PUT",
            "repos/example-user/widget/pulls/1/merge",
            "-f",
            "commit_title=",
        ],
        &[("UPHOLD_ALLOW", MERGE_SUBJECT_RULE)],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"));
}

// ── a ruling's citations ─────────────────────────────────────────────

const RULING_POLICY: &str = r#"
[[shim]]
command = "faux"
match = ["issue:*"]
text_flags = ["-b", "--body"]
scope = "always"

[rule.ruling-citations-resolve]
builtin = "ruling-citations-resolve"

[rule.ruling-citations-resolve.command]
before = ["faux"]
"#;

/// A workspace pinning uphold at `rev`.
fn ruling_workspace(rev: Option<&str>) -> PathBuf {
    let root = workspace(RULING_POLICY);
    if let Some(rev) = rev {
        std::fs::write(
            root.join(".pre-commit-config.yaml"),
            format!(
                "repos:\n  - repo: https://github.com/HackingGate/uphold\n    rev: {rev}\n    \
                 hooks:\n      - id: uphold-scan\n"
            ),
        )
        .unwrap();
    }
    root
}

fn carried() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

/// An issue body answering one question with one citation of `id`, quoting
/// `quote`, linked by `link` (the record link with no revision when `None`).
fn ruling(id: &str, quote: &str) -> String {
    cites(
        &format!("https://github.com/HackingGate/uphold/blob/HEAD/principles/{id}.toml"),
        id,
        quote,
    )
}

fn cites(link: &str, id: &str, quote: &str) -> String {
    format!(
        "## Questions for the ruling\n\n### Q1. Which?\n\nAnswered: (a). [{id} claim]({link}) \"{quote}\"\n"
    )
}

fn filed(root: &Path, body: &str) -> Output {
    shim(root, &["faux", "issue", "edit", "1", "--body", body])
}

#[test]
fn a_citation_that_resolves_at_the_pin_reaches_the_command() {
    let root = ruling_workspace(Some(&carried()));
    let output = filed(&root, &ruling("fail-fast", "fail-fast"));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_body_with_no_answer_reads_no_pin_and_reaches_the_command() {
    let root = ruling_workspace(None);
    let output = filed(&root, "An issue with nothing answered in it.");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn each_citation_that_does_not_resolve_is_refused_and_nothing_runs() {
    let rev = carried();
    for (body, says) in [
        (
            cites(
                &format!(
                    "https://github.com/HackingGate/uphold/blob/{rev}/principles/fail-fast.toml#L1"
                ),
                "fail-fast",
                "fail-fast",
            ),
            "a copy of the pin",
        ),
        (
            ruling("no-such-record", "x"),
            "has no record \"no-such-record\"",
        ),
        (
            ruling("fail-fast", "not in any item"),
            "\"Q1. Which?\": https://github.com/HackingGate/uphold/blob/HEAD/principles/fail-fast.toml: \
             no item of principles/fail-fast.toml",
        ),
        (
            ruling("fail-fast", "fail-fast").replace(" \"fail-fast\"", ""),
            "carries no quote",
        ),
        (
            ruling("fail-fast", "fail-fast")
                .replace("HackingGate/uphold/blob", "someone/fork/blob"),
            "not a link to",
        ),
    ] {
        let root = ruling_workspace(Some(&rev));
        let output = filed(&root, &body);
        assert_eq!(code(&output), 1, "{body}\n{}", stderr(&output));
        assert!(
            stderr(&output).contains(says),
            "{body}\n{}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
    }
}

#[test]
fn a_madr_record_is_read_from_its_options_through_its_outcome() {
    let root = ruling_workspace(Some(&carried()));
    let record = |quote: &str| {
        format!(
            "## Context and Problem Statement\n\nx\n\n## Considered Options\n\n\
             Standard: none -- ours\n\n- (a) one\n- (b) two\n\n## Decision Outcome\n\n\
             Answered: (a). [fail-fast claim](https://github.com/HackingGate/uphold/blob/HEAD/principles/fail-fast.toml) \"{quote}\"\n\n\
             ### Confirmation\n\n- [ ] a test\n"
        )
    };
    let output = filed(&root, &record("not in any item"));
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("\"Decision Outcome\": "),
        "{}",
        stderr(&output)
    );
    let output = filed(&root, &record("fail-fast"));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_pin_whose_catalog_this_binary_does_not_carry_is_exit_two() {
    let root = ruling_workspace(Some("v0.0.1"));
    let output = filed(&root, &ruling("fail-fast", "fail-fast"));
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("run the uphold the repository pins"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_citation_where_nothing_pins_uphold_is_exit_two() {
    let root = ruling_workspace(None);
    let output = filed(&root, &ruling("fail-fast", "fail-fast"));
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no hook configuration here pins"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn the_gh_seam_refuses_an_issue_body_whose_citation_does_not_resolve() {
    let root = ruling_workspace(Some(&carried()));
    let policy = RULING_POLICY.replace("\"faux\"", "\"gh\"");
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();
    std::os::unix::fs::symlink(root.join("bin/faux"), root.join("bin/gh")).unwrap();
    let body = ruling("fail-fast", "not in any item");
    let output = shim(
        &root,
        &["gh", "issue", "create", "--title", "t", "--body", &body],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("re-rule that question"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
    let body = ruling("fail-fast", "fail-fast");
    let output = shim(
        &root,
        &["gh", "issue", "create", "--title", "t", "--body", &body],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

// ── a design question names its standard ────────────────────────────

const FRAMING_POLICY: &str = r#"
[[shim]]
command = "faux"
match = ["issue:*"]
text_flags = ["-b", "--body"]
scope = "always"

[rule.questions-name-a-standard]
builtin = "questions-name-a-standard"

[rule.questions-name-a-standard.command]
before = ["faux"]
"#;

const FRAMING_RULE: &str = "questions-name-a-standard";

/// A design body with two questions, each followed by `first` and `second`.
fn framed(first: &str, second: &str) -> String {
    format!(
        "## Goal\n\nOne grant per row?\n\n## Questions\n\n### Q1. Grants\n\n{first}\n\n\
         - (a) Keep several grants.\n- (b) One row per principal.\n\n### Q2. Expiry\n\n\
         {second}\n\n- (a) Per grant.\n- (b) Per principal.\n\n## Done when\n\n- [ ] Held.\n"
    )
}

const RBAC: &str = "Standard: role-based access control, \
                    [ANSI/INCITS 359-2012](https://csrc.nist.gov/projects/role-based-access-control)";

fn edited(body: &str, env: &[(&str, &str)]) -> Output {
    let root = workspace(FRAMING_POLICY);
    shim_with(&root, &["faux", "issue", "edit", "1", "--body", body], env)
}

#[test]
fn a_body_whose_every_question_names_a_standard_reaches_the_command() {
    for second in [
        RBAC,
        "Standard: none -- how long a grant lasts is this product's choice",
    ] {
        let output = edited(&framed(RBAC, second), &[]);
        assert_eq!(code(&output), 0, "{second}\n{}", stderr(&output));
        assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
    }
}

#[test]
fn each_question_that_names_no_standard_is_refused_and_nothing_runs() {
    for (first, second, says) in [
        (
            "",
            "",
            ["line 7, \"### Q1. Grants\"", "line 14, \"### Q2. Expiry\""].as_slice(),
        ),
        (
            RBAC,
            "",
            ["line 14, \"### Q2. Expiry\": has no `Standard:` line"].as_slice(),
        ),
        (
            RBAC,
            "Standard: ANSI/INCITS 359-2012",
            ["has a `Standard:` line with no link"].as_slice(),
        ),
        (
            RBAC,
            "Standard: none",
            ["has a `Standard:` line with no link"].as_slice(),
        ),
        (
            RBAC,
            "Standard: none -- ",
            ["has a `Standard:` line with no link"].as_slice(),
        ),
        (
            RBAC,
            &format!("```text\n{RBAC}\n```"),
            ["line 14"].as_slice(),
        ),
    ] {
        let body = framed(first, second);
        let output = edited(&body, &[]);
        assert_eq!(code(&output), 1, "{body}\n{}", stderr(&output));
        for said in says {
            assert!(
                stderr(&output).contains(said),
                "{body}\n{}",
                stderr(&output)
            );
        }
        assert!(stderr(&output).contains("Standard: none -- <why none fits>"));
        assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
    }
}

#[test]
fn a_body_with_no_questions_heading_reaches_the_command() {
    let output = edited("## Goal\n\n1. Which?\n\nQ1. Which?\n", &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

#[test]
fn a_questions_section_with_no_question_in_it_runs_and_says_it_was_not_checked() {
    let output = edited("## Open questions\n\nWhether the cache is shared.\n", &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("this rule judged nothing in them"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn uphold_allow_stands_the_framing_rule_down_for_one_invocation() {
    let output = edited(&framed("", ""), &[("UPHOLD_ALLOW", FRAMING_RULE)]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));
}

// ── citations link to what they cite ────────────────────────────────

const CITATIONS_POLICY: &str = r#"
[[shim]]
command = "faux"
match = ["pr:*"]
text_flags = ["-b", "--body"]
scope = "always"

[rule.citations-linked]
builtin = "citations-linked"

[rule.citations-linked.command]
before = ["faux"]
"#;

fn cited(body: &str) -> Output {
    let root = workspace(CITATIONS_POLICY);
    shim(&root, &["faux", "pr", "create", "--body", body])
}

/// Per family: a citation, a correct link, and links that must be refused --
/// to another document of the family and, for a Section row, to another
/// section. An unlinked citation is refused for every row.
const CITATION_ROWS: &[(&str, &str, &[&str])] = &[
    (
        "RFC 9110 §10.2.3",
        "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3",
        &[
            "https://www.rfc-editor.org/rfc/rfc9111.html#section-10.2.3",
            "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4",
            "https://www.rfc-editor.org/rfc/rfc9110.html",
            "https://www.rfc-editor.org/rfc/rfc9110",
            "https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3",
        ],
    ),
    (
        "RFC 9110 §10.2.3",
        "https://datatracker.ietf.org/doc/html/rfc9110#section-10.2.3",
        &["https://datatracker.ietf.org/doc/html/rfc9111#section-10.2.3"],
    ),
    (
        "RFC 9110 Appendix A",
        "https://www.rfc-editor.org/rfc/rfc9110.html#appendix-A",
        &["https://www.rfc-editor.org/rfc/rfc9110.html#appendix-B"],
    ),
    (
        "RFC 9110",
        "https://www.rfc-editor.org/rfc/rfc9110.html",
        &["https://www.rfc-editor.org/rfc/rfc9111.html"],
    ),
    (
        "draft-ietf-httpbis-cache-groups-04 §2",
        "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cache-groups-04#section-2",
        &[
            "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cache-groups-03#section-2",
            "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-cache-groups-04#section-3",
        ],
    ),
    (
        "BCP 14",
        "https://www.rfc-editor.org/info/bcp14",
        &["https://www.rfc-editor.org/info/bcp15"],
    ),
    (
        "STD 66",
        "https://www.rfc-editor.org/info/std66",
        &["https://www.rfc-editor.org/info/std67"],
    ),
    (
        "CVE-2024-3094",
        "https://www.cve.org/CVERecord?id=CVE-2024-3094",
        &["https://www.cve.org/CVERecord?id=CVE-2024-3095"],
    ),
    (
        "CVE-2024-3094",
        "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
        &["https://nvd.nist.gov/vuln/detail/CVE-2023-3094"],
    ),
    (
        "CWE-79",
        "https://cwe.mitre.org/data/definitions/79.html",
        &["https://cwe.mitre.org/data/definitions/89.html"],
    ),
    (
        "GHSA-jfh8-c2jp-5v3q",
        "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        &["https://github.com/advisories/GHSA-aaaa-bbbb-cccc"],
    ),
    (
        "GHSA-jfh8-c2jp-5v3q",
        "https://github.com/apache/logging-log4j2/security/advisories/GHSA-jfh8-c2jp-5v3q",
        &["https://github.com/apache/security/advisories/GHSA-jfh8-c2jp-5v3q"],
    ),
    (
        "doi:10.1145/361598.361623",
        "https://doi.org/10.1145/361598.361623",
        &["https://doi.org/10.1145/361598.361624"],
    ),
    (
        "doi:10.1002/SPE.4380120706",
        "https://doi.org/10.1002/spe.4380120706",
        &["https://doi.org/10.1002/spe.4380120707"],
    ),
    (
        "ISO 8601-1:2019",
        "https://www.iso.org/standard/70907.html",
        &["https://www.iso.org/obp/ui/#iso:std:iso:8601:-1:ed-1:v1:en"],
    ),
    (
        "ISO/IEC 27001",
        "https://www.iso.org/standard/27001",
        &["https://en.wikipedia.org/wiki/ISO/IEC_27001"],
    ),
    (
        "IEEE 754-2019",
        "https://standards.ieee.org/ieee/754/6210/",
        &["https://en.wikipedia.org/wiki/IEEE_754"],
    ),
    (
        "IEEE Std 802.11ax-2021",
        "https://standards.ieee.org/ieee/802.11ax/7180/",
        &["https://en.wikipedia.org/wiki/IEEE_802.11ax"],
    ),
    (
        "IEEE Std 802.3",
        "https://ieeexplore.ieee.org/document/9844436",
        &["https://ieeexplore.ieee.org/xpl/conhome/1000/all-proceedings"],
    ),
    (
        "arXiv:1706.03762",
        "https://arxiv.org/abs/1706.03762v7",
        &["https://arxiv.org/abs/1706.03763"],
    ),
    (
        "WCAG 2.2 SC 1.4.3",
        "https://www.w3.org/TR/WCAG22/#x1-4-3-contrast-minimum",
        &[
            "https://www.w3.org/TR/WCAG21/#x1-4-3-contrast-minimum",
            "https://www.w3.org/TR/WCAG22/#x1-4-4-resize-text",
            "https://www.w3.org/TR/WCAG22/",
        ],
    ),
    (
        "WCAG 2.2 SC 1.4.3",
        "https://www.w3.org/TR/2023/REC-WCAG22-20231005/#x1-4-3-contrast-minimum",
        &["https://www.w3.org/TR/2018/REC-WCAG21-20180605/#x1-4-3-contrast-minimum"],
    ),
    (
        "WCAG 2.1 success criterion 2.4.7",
        "https://www.w3.org/TR/WCAG21/#x2-4-7-focus-visible",
        &["https://www.w3.org/TR/WCAG22/#x2-4-7-focus-visible"],
    ),
    (
        "PEP 8",
        "https://peps.python.org/pep-0008/",
        &[
            "https://peps.python.org/pep-0080/",
            "https://peps.python.org/pep-8/",
        ],
    ),
    (
        "PEP 440 §Version",
        "https://peps.python.org/pep-0440/#version-specifiers",
        &[
            "https://peps.python.org/pep-0440/",
            "https://peps.python.org/pep-0441/#version-specifiers",
        ],
    ),
    (
        "UAX #9",
        "https://www.unicode.org/reports/tr9/",
        &["https://www.unicode.org/reports/tr39/"],
    ),
    (
        "UTS #39 Section 5",
        "https://www.unicode.org/reports/tr39/tr39-30.html#Mixed_Script_Detection",
        &[
            "https://www.unicode.org/reports/tr39/",
            "https://www.unicode.org/reports/tr9/#Mixed_Script_Detection",
        ],
    ),
    (
        "arXiv:1706.03762v7",
        "https://arxiv.org/pdf/1706.03762v7",
        &["https://arxiv.org/abs/1706.03762v6"],
    ),
];

#[test]
fn each_family_passes_its_own_link_and_refuses_the_wrong_one() {
    for (citation, good, bad) in CITATION_ROWS {
        let body = format!("Per [{citation}]({good}), this holds.");
        let output = cited(&body);
        assert_eq!(code(&output), 0, "{body}\n{}", stderr(&output));
        assert!(stdout(&output).contains("faux ran"), "{}", stdout(&output));

        for body in std::iter::once(format!("Per {citation}, this holds.")).chain(
            bad.iter()
                .map(|link| format!("Per [{citation}]({link}), this holds.")),
        ) {
            let output = cited(&body);
            assert_eq!(code(&output), 1, "{body}\n{}", stderr(&output));
            assert!(
                stderr(&output).contains("a citation does not link to what it cites"),
                "{body}\n{}",
                stderr(&output)
            );
            assert!(!stdout(&output).contains("faux ran"), "{}", stdout(&output));
        }
    }
}

#[test]
fn a_bare_url_after_the_citation_is_its_link() {
    let output = cited(
        "RFC 9110 §10.2.3 (https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3) says so.",
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_reference_link_is_resolved_through_its_definition() {
    let output = cited(
        "See [RFC 9110 §10.2.3][retry].\n\n\
         [retry]: https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3\n",
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let output = cited(
        "See [RFC 9110 §10.2.3][retry].\n\n\
         [retry]: https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4\n",
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

#[test]
fn a_citation_in_code_passes_unlinked() {
    for body in [
        "Run `grep 'RFC 9110 §10.2.3'` here.",
        "```text\nRFC 9110 §10.2.3\nCVE-2024-3094\n```\n",
        "    RFC 9110 §10.2.3, indented code\n",
    ] {
        let output = cited(body);
        assert_eq!(code(&output), 0, "{body}\n{}", stderr(&output));
    }
}

#[test]
fn the_refusal_names_the_citation_and_the_link_it_wants() {
    let output = cited("Retry-After is in RFC 9110 §10.2.3.");
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("RFC 9110 §10.2.3: no link"), "{text}");
    assert!(
        text.contains("https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3 or"),
        "{text}"
    );
}

#[test]
/// `rules --effective --json` tells the two `--text` commands apart: a text
/// guard runs at `guard --text` and not at `scan --text`, and the report says
/// so rather than listing both under `text`. The commands agree with it.
fn a_text_guard_is_listed_at_guard_text_and_not_at_scan_text() {
    let root = workspace(CITATIONS_POLICY);
    let listed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["rules", "--effective", "--json"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let rules: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let rule = rules
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["id"] == "citations-linked")
        .unwrap();
    assert_eq!(
        rule["seams"],
        serde_json::json!(["shim", "hook", "guard-text"]),
        "{rule}"
    );

    let body = "Retry-After is in RFC 9110 §10.2.3.";
    for (args, expected) in [(["scan", "--text", "-"], 0), (["guard", "--text", "-"], 1)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
            .args(args)
            .current_dir(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), body.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(code(&output), expected, "{args:?}: {}", stderr(&output));
    }
}

// ── the head commit's statuses, read on a merge ──────────────────────

/// What a consuming repository writes to refuse a merge whose head commit's
/// gate did not pass: the contexts on its `gh` table, and an ordinary rule
/// saying which states may merge.
const HEAD_STATUS_POLICY: &str = r#"
[rule.merge-needs-passing-gate]
message = "Merge only a head commit whose gate passed."
require_regexp = '^success$'
subjects = ["status"]
command.before = ["gh pr merge", "gh api"]
command.scope = "always"

[[shim]]
command = "gh"
match = ["pr:merge", "api:*"]
title_flags = ["-t", "--subject"]
text_flags = ["-b", "--body"]
collect = "head-status"
contexts = ["gate/{repository}"]
"#;

/// A stub `gh` that is also the forge: it answers a pull request's head
/// commit (`pr view --json headRefOid,url`, or the REST pull request), the
/// statuses on that commit page by page out of `statuses-<page>.json`, and the
/// merge message a squash composes. Each question is logged to `asked.log`;
/// `forge-down` makes every one fail and `forge-garbage` makes every one
/// answer something that is not JSON. Anything else -- the merge itself, the
/// REST `PUT` included -- is the real command running.
const GH_STATUS_STUB: &str = r#"#!/bin/sh
here="$(dirname "$0")/.."
case "$*" in
  "pr view"*|"api graphql"*|"api "*"/pulls/5"|"api "*"/status?"*)
    echo "$*" >> "$here/asked.log"
    if [ -f "$here/forge-down" ]; then
      echo "error connecting to api.github.com" >&2
      exit 1
    fi
    if [ -f "$here/forge-garbage" ]; then
      echo "<html>not json</html>"
      exit 0
    fi
    case "$*" in
      *headRefOid*) echo '{"headRefOid":"c0ffee","url":"https://github.com/acme/widget/pull/5"}' ;;
      *"/status?"*) cat "$here/statuses-$(echo "$*" | sed 's/.*page=//').json" 2>/dev/null ||
           echo '{"state":"pending","total_count":0,"statuses":[]}' ;;
      "pr view"*) echo '{"id":"PR_stub"}' ;;
      "api graphql"*) echo '{"data":{"node":{"viewerMergeHeadlineText":"Fix the cache (#5)","viewerMergeBodyText":""}}}' ;;
      *) echo '{"head":{"sha":"d00d"},"base":{"repo":{"full_name":"acme/widget"}}}' ;;
    esac
    exit 0 ;;
esac
echo "gh ran: $*"
"#;

fn head_status_workspace(policy: &str) -> PathBuf {
    let root = workspace(policy);
    stub(&root, "gh", GH_STATUS_STUB);
    root
}

/// The statuses [`GH_STATUS_STUB`] lists on one page, under a count of
/// `total` across every page.
fn posts_page(root: &Path, page: usize, total: usize, statuses: &[(&str, &str)]) {
    let listed: Vec<serde_json::Value> = statuses
        .iter()
        .map(|(context, state)| serde_json::json!({"context": context, "state": state}))
        .collect();
    let answer = serde_json::json!({"state": "pending", "total_count": total, "statuses": listed});
    std::fs::write(
        root.join(format!("statuses-{page}.json")),
        answer.to_string(),
    )
    .unwrap();
}

/// The statuses on the head commit, all on one page.
fn posts(root: &Path, statuses: &[(&str, &str)]) {
    posts_page(root, 1, statuses.len(), statuses);
}

const PR_MERGE: &[&str] = &["gh", "pr", "merge", "5", "--merge", "-t", "Fix", "-b", "ok"];

#[test]
fn a_pull_request_merge_runs_only_when_the_named_status_on_its_head_commit_is_success() {
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    posts(
        &root,
        &[("lint", "failure"), ("gate/acme/widget", "success")],
    );
    let output = shim(&root, PR_MERGE);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("gh ran: pr merge 5"),
        "{}",
        stdout(&output)
    );
    // The head commit is the one the forge named, in the repository the pull
    // request belongs to, and `{repository}` is that repository.
    assert!(
        asked(&root).contains("pr view 5 --json headRefOid,url"),
        "{}",
        asked(&root)
    );
    assert!(
        asked(&root).contains(
            "api --hostname github.com repos/acme/widget/commits/c0ffee/status?per_page=100&page=1"
        ),
        "{}",
        asked(&root)
    );
    assert!(
        stderr(&output).contains("carries \"gate/acme/widget\" as success"),
        "{}",
        stderr(&output)
    );

    // Every other state, and no status at all, is refused by the policy's own
    // rule, naming the state, and the merge never runs.
    for (posted, state) in [
        (None, "missing"),
        (Some("pending"), "pending"),
        (Some("failure"), "failure"),
        (Some("error"), "error"),
    ] {
        match posted {
            Some(posted) => posts(&root, &[("gate/acme/widget", posted)]),
            None => posts(&root, &[("gate/acme/other", "success")]),
        }
        let output = shim(&root, PR_MERGE);
        assert_eq!(code(&output), 1, "{state}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{state}");
        assert!(
            stderr(&output).contains(&format!(
                "merge-needs-passing-gate: the status subject \"{state}\" does not satisfy"
            )),
            "{state}: {}",
            stderr(&output)
        );
        // The way out is the gate, not the text of the merge.
        assert!(
            stderr(&output).contains("Fix the head commit's status,"),
            "{state}: {}",
            stderr(&output)
        );
    }

    // `--auto` and a squash whose message the forge composes merge all the
    // same, so they are held to the same status.
    posts(&root, &[("gate/acme/widget", "failure")]);
    for form in [
        vec!["gh", "pr", "merge", "5", "--auto", "--squash"],
        vec!["gh", "pr", "merge", "5", "--squash"],
        vec![
            "gh",
            "pr",
            "merge",
            "-R",
            "acme/widget",
            "5",
            "--admin",
            "--merge",
        ],
    ] {
        let output = shim(&root, &form);
        assert_eq!(code(&output), 1, "{form:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{form:?}");
    }
    assert!(
        asked(&root).contains("pr view 5 -R acme/widget --json headRefOid,url"),
        "{}",
        asked(&root)
    );
}

#[test]
fn a_rest_merge_call_is_held_to_the_same_status_as_gh_pr_merge() {
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    for endpoint in [
        "repos/acme/widget/pulls/5/merge",
        "repos/{owner}/{repo}/pulls/5/merge",
    ] {
        let merge = [
            "gh",
            "api",
            "-X",
            "PUT",
            endpoint,
            "-f",
            "merge_method=squash",
        ];
        for (posted, state) in [
            (None, "missing"),
            (Some("pending"), "pending"),
            (Some("failure"), "failure"),
            (Some("error"), "error"),
        ] {
            let _ = std::fs::remove_file(root.join("asked.log"));
            match posted {
                Some(posted) => posts(&root, &[("gate/acme/widget", posted)]),
                None => posts(&root, &[]),
            }
            let output = shim(&root, &merge);
            assert_eq!(code(&output), 1, "{endpoint} {state}: {}", stderr(&output));
            assert!(!stdout(&output).contains("gh ran:"), "{endpoint} {state}");
            assert!(
                stderr(&output)
                    .contains(&format!("the status subject \"{state}\" does not satisfy")),
                "{endpoint} {state}: {}",
                stderr(&output)
            );
        }
        // The pull request is asked for through the same endpoint, placeholders
        // and all, so `gh` fills them as it fills the merge's.
        let pull = endpoint.trim_end_matches("/merge");
        assert!(
            asked(&root).contains(&format!("api {pull}\n")),
            "{endpoint}: {}",
            asked(&root)
        );
        assert!(
            asked(&root).contains("api repos/acme/widget/commits/d00d/status?"),
            "{endpoint}: {}",
            asked(&root)
        );

        posts(&root, &[("gate/acme/widget", "success")]);
        let output = shim(&root, &merge);
        assert_eq!(code(&output), 0, "{endpoint}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran: api -X PUT"), "{endpoint}");
    }

    // A call that merges nothing reads no status: a GET of the merge endpoint
    // asks whether the pull request was merged, and a PATCH of the pull request
    // edits it.
    let _ = std::fs::remove_file(root.join("asked.log"));
    posts(&root, &[("gate/acme/widget", "failure")]);
    for call in [
        vec!["gh", "api", "repos/acme/widget/pulls/5/merge"],
        // An explicit GET sends its fields as a query, and reads.
        vec![
            "gh",
            "api",
            "-X",
            "GET",
            "repos/acme/widget/pulls/5/merge",
            "-f",
            "probe=1",
        ],
        // Fields with no method are a POST, which the merge endpoint does
        // not merge on.
        vec![
            "gh",
            "api",
            "repos/acme/widget/pulls/5/merge",
            "-f",
            "merge_method=squash",
        ],
        vec![
            "gh",
            "api",
            "-X",
            "PATCH",
            "repos/acme/widget/pulls/5",
            "-f",
            "body=ok",
        ],
    ] {
        let output = shim(&root, &call);
        assert_eq!(code(&output), 0, "{call:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{call:?}");
    }
    assert!(!asked(&root).contains("/status?"), "{}", asked(&root));
}

#[test]
fn a_graphql_merge_is_refused_where_a_status_is_required() {
    // A third door: `mergePullRequest` names its pull request by node id, so
    // there is no head commit to read without a second query, and the merge
    // went through with no status read at all. Refused rather than read, and
    // the refusal names the two doors that are.
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    posts(&root, &[("gate/acme/widget", "success")]);
    let mutation = "mutation{mergePullRequest(input:{pullRequestId:\"PR_x\"}){clientMutationId}}";
    let auto =
        "mutation{enablePullRequestAutoMerge(input:{pullRequestId:\"PR_x\"}){clientMutationId}}";
    std::fs::write(
        root.join("merge.json"),
        serde_json::json!({ "query": mutation }).to_string(),
    )
    .unwrap();
    let query = format!("query={mutation}");
    let auto_query = format!("query={auto}");
    for call in [
        vec!["gh", "api", "graphql", "-f", query.as_str()],
        vec!["gh", "api", "graphql", "-f", auto_query.as_str()],
        vec!["gh", "api", "/graphql", "-f", query.as_str()],
        vec![
            "gh",
            "api",
            "https://api.github.com/graphql",
            "-f",
            query.as_str(),
        ],
        vec!["gh", "api", "graphql", "--input", "merge.json"],
    ] {
        let output = shim(&root, &call);
        assert_eq!(code(&output), 2, "{call:?}: {}", stderr(&output));
        assert!(!stdout(&output).contains("gh ran:"), "{call:?}");
        assert!(
            stderr(&output).contains("gh pr merge"),
            "{call:?}: {}",
            stderr(&output)
        );
    }

    // A query that merges nothing is not this door.
    let output = shim(
        &root,
        &["gh", "api", "graphql", "-f", "query={viewer{login}}"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_policy_that_names_no_context_runs_every_merge_unchanged() {
    // The collector with no contexts, and the table with no collector: neither
    // asks the forge about a status, and a failed gate stops neither.
    let without_contexts = HEAD_STATUS_POLICY.replace("contexts = [\"gate/{repository}\"]\n", "");
    let without_collector = without_contexts.replace("collect = \"head-status\"\n", "");
    for policy in [without_contexts, without_collector] {
        let root = head_status_workspace(&policy);
        posts(&root, &[("gate/acme/widget", "failure")]);
        for merge in [
            PR_MERGE.to_vec(),
            vec!["gh", "api", "-X", "PUT", "repos/acme/widget/pulls/5/merge"],
        ] {
            let output = shim(&root, &merge);
            assert_eq!(code(&output), 0, "{merge:?}: {}", stderr(&output));
            assert!(stdout(&output).contains("gh ran:"), "{merge:?}");
        }
        assert!(asked(&root).is_empty(), "{policy}: {}", asked(&root));
    }
}

#[test]
fn a_status_that_could_not_be_read_is_exit_two_and_the_merge_never_runs() {
    let rest = ["gh", "api", "-X", "PUT", "repos/acme/widget/pulls/5/merge"];
    for (file, said) in [
        ("forge-down", "error connecting to api.github.com"),
        ("forge-garbage", "printed no JSON"),
    ] {
        let root = head_status_workspace(HEAD_STATUS_POLICY);
        posts(&root, &[("gate/acme/widget", "success")]);
        std::fs::write(root.join(file), "").unwrap();
        for merge in [PR_MERGE, &rest] {
            let output = shim(&root, merge);
            assert_eq!(code(&output), 2, "{file} {merge:?}: {}", stderr(&output));
            assert!(!stdout(&output).contains("gh ran:"), "{file} {merge:?}");
            assert!(
                stderr(&output).contains("could not read the head commit"),
                "{file} {merge:?}: {}",
                stderr(&output)
            );
            assert!(
                stderr(&output).contains(said),
                "{file}: {}",
                stderr(&output)
            );
        }
    }

    // A state outside the four the forge defines is not read as any of them,
    // and a count the pages do not reach is not read as a context missing.
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    posts(&root, &[("gate/acme/widget", "skipped")]);
    let output = shim(&root, PR_MERGE);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("\"skipped\""),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"));

    posts_page(&root, 1, 2, &[("lint", "success")]);
    let output = shim(&root, PR_MERGE);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("counted 2 statuses and listed 1"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"));
}

#[test]
fn a_context_past_the_first_page_of_statuses_is_read_and_not_taken_for_missing() {
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    let names: Vec<String> = (0..100).map(|index| format!("check/{index}")).collect();
    let first: Vec<(&str, &str)> = names
        .iter()
        .map(|name| (name.as_str(), "success"))
        .collect();
    posts_page(&root, 1, 101, &first);
    posts_page(&root, 2, 101, &[("gate/acme/widget", "success")]);
    let output = shim(&root, PR_MERGE);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(asked(&root).contains("page=2"), "{}", asked(&root));
}

#[test]
fn a_contexts_list_nothing_reads_is_refused_at_load() {
    for (policy, said) in [
        (
            HEAD_STATUS_POLICY.replace("collect = \"head-status\"\n", ""),
            "its `collect` is not \"head-status\"",
        ),
        (
            HEAD_STATUS_POLICY.replace("gate/{repository}", "gate/{repo}"),
            "carries a placeholder other than `{repository}`, `{owner}`, `{name}`",
        ),
        (
            HEAD_STATUS_POLICY.replace("gate/{repository}", " "),
            "which is blank",
        ),
        (
            HEAD_STATUS_POLICY.replace(
                "match = [\"pr:merge\", \"api:*\"]",
                "match = [\"pr:create\"]",
            ),
            "names neither `pr:merge` nor `api:*`",
        ),
        (
            format!(
                "{HEAD_STATUS_POLICY}\n[[shim]]\ncommand = \"git\"\nmatch = [\"push:*\"]\n\
                 collect = \"head-status\"\n"
            ),
            "reads a pull request's head commit through `gh`",
        ),
    ] {
        let root = head_status_workspace(&policy);
        let output = shim(&root, PR_MERGE);
        assert_eq!(code(&output), 2, "{said}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(said),
            "{said}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{said}");
    }
}

#[test]
fn the_bundled_status_rule_arrives_from_published_text() {
    // The same refusal with no rule of the repository's own: the set ships
    // `merge-needs-passing-head-status`, and the table's contexts switch it on.
    let policy = r#"
owner = "acme"

[inherit]
sets = ["published-text"]

[[shim]]
command = "gh"
match = ["pr:merge", "api:*"]
title_flags = ["-t", "--subject"]
text_flags = ["-b", "--body"]
target = "git-remote"
collect = "head-status"
contexts = ["gate/{repository}"]

[[shim]]
command = "git"
match = ["push:*"]
"#;
    let root = head_status_workspace(policy);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );
    // The machine's own private-owner list is not this case's to read.
    let config = user_config(&root, None);
    let config = config.to_str().unwrap();
    let variables = [("XDG_CONFIG_HOME", config)];
    posts(&root, &[("gate/acme/widget", "pending")]);
    let output = shim_with(&root, PR_MERGE, &variables);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains(
            "merge-needs-passing-head-status: the status subject \"pending\" does not satisfy"
        ),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("gh ran:"));

    posts(&root, &[("gate/acme/widget", "success")]);
    let output = shim_with(&root, PR_MERGE, &variables);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
}

#[test]
fn the_status_is_asked_for_on_the_host_the_pull_request_is_on() {
    // `-R` names github.com while `GH_HOST` names another forge: the pull
    // request answers from github.com, and its statuses are read there too,
    // not from the ambient default host.
    let root = head_status_workspace(HEAD_STATUS_POLICY);
    posts(&root, &[("gate/acme/widget", "success")]);
    let output = shim_with(
        &root,
        &[
            "gh",
            "pr",
            "merge",
            "-R",
            "github.com/acme/widget",
            "5",
            "--merge",
            "-t",
            "Fix",
            "-b",
            "ok",
        ],
        &[("GH_HOST", "forge.example.test")],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        asked(&root).contains("api --hostname github.com repos/acme/widget/commits/c0ffee/status?"),
        "{}",
        asked(&root)
    );

    // An absolute merge endpoint names its own host, and the statuses are
    // asked for under the same prefix.
    let _ = std::fs::remove_file(root.join("asked.log"));
    let output = shim(
        &root,
        &[
            "gh",
            "api",
            "-X",
            "PUT",
            "https://forge.example.test/api/v3/repos/acme/widget/pulls/5/merge",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        asked(&root).contains(
            "api https://forge.example.test/api/v3/repos/acme/widget/commits/d00d/status?"
        ),
        "{}",
        asked(&root)
    );
}

#[test]
fn no_status_is_read_where_the_only_rule_judging_it_is_switched_off() {
    // A text rule still stands in front of the merge; the status rule is
    // switched off for this run, so nothing would judge a status and the
    // forge is not asked -- not even when it is down.
    let policy = format!(
        "{HEAD_STATUS_POLICY}\n[rule.no-wip-subject]\nmessage = \"no draft subject\"\nregexp = '^W[I]P'\n\
         subjects = [\"title\"]\ncommand.before = [\"gh pr merge\"]\ncommand.scope = \"always\"\n"
    );
    let root = head_status_workspace(&policy);
    std::fs::write(root.join("forge-down"), "").unwrap();
    let output = shim_with(
        &root,
        PR_MERGE,
        &[("UPHOLD_ALLOW", "merge-needs-passing-gate")],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("gh ran:"), "{}", stdout(&output));
    assert!(!asked(&root).contains("/status?"), "{}", asked(&root));

    // With it on, the same forge is asked and its silence is exit 2.
    let output = shim(&root, PR_MERGE);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
}

#[test]
fn a_context_names_the_repository_by_its_owner_or_its_name_alone() {
    // A gate recorder that posts `gate/<name>` is named `gate/{name}`; one
    // keyed by the owner is named with `{owner}`. Both are filled from the
    // pull request's base repository, `acme/widget` here.
    for (context, posted) in [
        ("gate/{name}", "gate/widget"),
        ("{owner}/gate", "acme/gate"),
    ] {
        let policy = HEAD_STATUS_POLICY.replace("gate/{repository}", context);
        let root = head_status_workspace(&policy);
        posts(
            &root,
            &[("gate/acme/widget", "success"), (posted, "failure")],
        );
        let output = shim(&root, PR_MERGE);
        assert_eq!(code(&output), 1, "{context}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(&format!("carries \"{posted}\" as failure")),
            "{context}: {}",
            stderr(&output)
        );
        assert!(!stdout(&output).contains("gh ran:"), "{context}");

        posts(&root, &[(posted, "success")]);
        let output = shim(&root, PR_MERGE);
        assert_eq!(code(&output), 0, "{context}: {}", stderr(&output));
        assert!(stdout(&output).contains("gh ran:"), "{context}");
    }
}
