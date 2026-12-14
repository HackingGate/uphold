//! CLI-level tests for `uphold scan --text`.
//!
//! Text mode is the one entry point whose subject never becomes a file: a
//! commit message, a pull-request body, a release note, handed in on stdin and
//! published the moment it is accepted. Every test here is driven through the
//! binary rather than through `text::check`, because what is being preserved is
//! what the CALLER sees -- the exit code, and whether a refusal was printed at
//! all. A test calling `dedent` directly cannot tell the difference between a
//! violation report and a process that died at exit 101 before printing one,
//! and that difference is the whole subject of the first test below.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A policy directory and nothing else. No `git init`: `discover` stops at a
/// repository root but does not require one, and text mode runs wherever the
/// author happens to be standing.
fn workspace(policy: &str) -> PathBuf {
    let root = support::scratch("text");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();
    root
}

/// `HOME` is set on every run, never inherited. The identity needles are read
/// from the environment the scan runs in, so a test that let the real one
/// through would assert on this machine's username and home path and mean
/// something different on the next machine.
fn scan_text(root: &Path, stdin: &[u8], home: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["scan", "--text", "-"])
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.as_mut().unwrap().write_all(stdin) {
        // The binary may answer and exit before it reads its input; that is its
        // verdict, not a failure to deliver the event.
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

// ── the report survives the message it has to print ──────────────────

/// A message no policy author is forbidden to write used to be a crash.
///
/// `report::dedent` minimised a BYTE count over the non-blank lines while
/// `trim_start` stripped UNICODE whitespace, so the minimum taken from the
/// two-space ASCII line landed inside the first U+3000 of the wide-indented
/// line and `&line[indent..]` panicked. The two whitespace-only lines are the
/// second way in -- excluded from the minimum and sliced by it anyway -- and
/// the single ASCII space is shorter than the minimum in BYTES as well, so it
/// panicked on the range rather than on the boundary. Both are in one message
/// because both reach the same function from the same field.
///
/// The consequence is why this is a CLI test and not a unit test. The panic
/// happened INSIDE the function whose only job is printing a violation, so the
/// run that found the violation exited 101 having said nothing about it -- a
/// check that looked, found, and then reported neither a pass nor a failure.
/// Only the process boundary can tell that apart from a report.
#[test]
fn a_message_indented_with_unicode_whitespace_is_printed_not_panicked() {
    let root = workspace(
        "[rule.no-example-needle]\n\
         message = \"\"\"\n  \
         ASCII indent, and a multi-byte character: caf\u{e9} \u{2014}\n\
         \u{3000}\u{3000}Wide-space indent on this line.\n\
         \u{a0}\n \n  \
         Use neutral placeholders such as example-user instead.\n\
         \"\"\"\n\
         forbidden_literals_from = \"printf 'example-needle\\n'\"\n\
         \n\
         [rule.no-example-needle.files]\n",
    );

    let output = scan_text(
        &root,
        b"deployed with example-needle today\n",
        "/srv/example",
    );

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    // Named explicitly: 101 is the abort the fix exists to remove, and it is
    // the one wrong answer that also looks like "some other failure".
    assert_ne!(code(&output), 101, "{}", stderr(&output));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));

    // The three non-blank lines arrive with the shared two-CHARACTER indent
    // gone and their characters intact. Asserting on the text and not just on
    // the exit code is what distinguishes a report from a rule that happened to
    // fire while printing nothing usable.
    let printed = stderr(&output);
    assert!(
        printed.contains("ASCII indent, and a multi-byte character: caf\u{e9} \u{2014}"),
        "{printed}"
    );
    assert!(
        printed.contains("Wide-space indent on this line."),
        "{printed}"
    );
    assert!(
        printed.contains("Use neutral placeholders such as example-user instead."),
        "{printed}"
    );
    assert!(printed.contains("no-example-needle"), "{printed}");
}

// ── the bytes that could not be read ─────────────────────────────────

/// stdin that is not UTF-8 is exit 2, and the wording is `scan`'s wording.
///
/// `tests/guard_recovered_halves.rs` pins the exit code for the same input;
/// this pins the ANSWER, because the failure being guarded against was never a
/// wrong exit code on its own -- it was "policy checks passed (text)" printed
/// over bytes `from_utf8_lossy` had already replaced. So the pass line is
/// asserted absent, and the phrase `scan` uses about a non-UTF-8 file is
/// asserted present, since two readers giving the same bytes two different
/// answers is how one of them stops being believed.
#[test]
fn non_utf8_stdin_says_unexamined_and_never_prints_the_pass_line() {
    let root = workspace(
        "[rule.no-example-needle]\n\
         message = \"do not publish the needle\"\n\
         forbidden_literals_from = \"printf 'example-needle\\n'\"\n\
         \n\
         [rule.no-example-needle.files]\n",
    );

    let output = scan_text(&root, b"caf\xe9 latin1 bytes\n", "/srv/example");

    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("not UTF-8"), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("unexamined"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("policy checks passed"),
        "{}",
        stdout(&output)
    );
}

// ── the host-identity fallback ───────────────────────────────────────

/// A distinctive home path, so that only the `home-path` needle can match and
/// the assertion does not depend on this machine's username or hostname.
const EXAMPLE_HOME: &str = "/srv/example-home-7c3e91";

/// A repository that declares a literal rule about something ELSE keeps the
/// fallback.
///
/// The test used to be for the check KIND, so any `forbidden_literals` rule at
/// all -- a repository's own literal list, a command source, a rule about the
/// default route -- silently deleted the one rule that stops the running host's
/// identity being published. Declaring a rule about the default route is not a
/// decision to stop checking identity.
///
/// The fallback's own id is asserted rather than only the exit code: the
/// declared rule is present in this policy too, and an exit of 1 alone cannot
/// say which of the two produced it.
#[test]
fn an_unrelated_literal_rule_leaves_the_identity_fallback_in_place() {
    let root = workspace(
        "[rule.no-default-route-in-text]\n\
         message = \"Do not publish this machine's default route.\"\n\
         forbidden_literals = \"running-default-route\"\n\
         files.include = [\".\"]\n",
    );

    let subject = format!("the log said {EXAMPLE_HOME}/work/output.txt\n");
    let output = scan_text(&root, subject.as_bytes(), EXAMPLE_HOME);

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-running-os-identity-metadata"),
        "{}",
        stderr(&output)
    );
}

/// A repository that declares the identity rule ITSELF is answered once.
///
/// The other half of the same test. Matching on the rule's literal source and
/// not on its check kind has to suppress the fallback exactly when the
/// repository has already said this -- otherwise the same home path is reported
/// twice under two rule names, and a reader who fixes the one they were shown
/// still has a finding open.
#[test]
fn a_declared_identity_rule_is_not_reported_twice() {
    let root = workspace(
        "[rule.house-identity-rule]\n\
         message = \"Do not publish host identity.\"\n\
         forbidden_literals = \"running-os-identity\"\n\
         files.include = [\".\"]\n",
    );

    let subject = format!("the log said {EXAMPLE_HOME}/work/output.txt\n");
    let output = scan_text(&root, subject.as_bytes(), EXAMPLE_HOME);

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("house-identity-rule"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("no-running-os-identity-metadata"),
        "{}",
        stderr(&output)
    );
}

// ── prose rules, at the seam where text never becomes a file ─────────

/// A prose rule standing in front of a command, and the shim table that rule
/// needs before the policy will load.
///
/// The `[[shim]]` is not decoration: a rule naming a command no `[[shim]]`
/// declares runs nowhere, and the loader refuses it rather than letting it read
/// as a rule that passes.
const PROSE_POLICY: &str = r#"
[rule.no-empty-hedge]
message = "state the claim, or state what is unknown about it"
prose_regexp = '(?i)\barguably\b'
files.include = ["."]
command.before = ["gh"]

[[shim]]
command = "gh"
match = ["pr:create"]
text_flags = ["-b", "--body"]
scope = "always"
"#;

/// The fixture's own `stub-bin` goes in front of PATH, as `tests/guard_cli.rs`
/// puts it, so a test that wrote a `gh` there is answered by it rather than by
/// whoever is logged in on this machine. A fixture that wrote none is answered
/// as before.
fn guard_text(root: &Path, stdin: &[u8], home: &str, allow: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .args(["guard", "--text", "-"])
        .current_dir(root)
        .env_remove("UPHOLD_JUNIT")
        .env("HOME", home)
        .env(
            "PATH",
            format!(
                "{}:{}",
                root.join("stub-bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match allow {
        Some(value) => command.env("UPHOLD_ALLOW", value),
        None => command.env_remove("UPHOLD_ALLOW"),
    };
    let mut child = command.spawn().unwrap();
    if let Err(error) = child.stdin.as_mut().unwrap().write_all(stdin) {
        // The binary may answer and exit before it reads its input; that is its
        // verdict, not a failure to deliver the event.
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

/// A commit message reaches `uphold scan --text` at commit-msg, and a
/// pull-request body reaches the same rule at the shim. One rule, one answer.
///
/// Without this the shape is refused when `gh` publishes the body announcing a
/// commit and accepted when `git commit` records the commit, which is one rule
/// with two verdicts under one id.
#[test]
fn a_prose_rule_in_front_of_a_command_is_consulted_by_scan_text() {
    let root = workspace(PROSE_POLICY);
    let output = scan_text(&root, b"Arguably the count is right.\n", EXAMPLE_HOME);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-empty-hedge"),
        "{}",
        stderr(&output)
    );

    let clean = scan_text(&root, b"The count is taken once.\n", EXAMPLE_HOME);
    assert_eq!(code(&clean), 0, "{}", stderr(&clean));
}

#[test]
fn a_prose_rule_in_front_of_a_command_is_consulted_by_guard_text() {
    let root = workspace(PROSE_POLICY);
    let output = guard_text(&root, b"Arguably the count is right.\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("guard refused: no-empty-hedge"), "{text}");
    assert!(text.contains("line 1:"), "{text}");
}

/// The waiver, and it is the reason a refusal over prose is acceptable at all:
/// the rule is wrong about one sentence, and the person standing there says so
/// where a shell history records it.
#[test]
fn upholds_allow_lets_one_piece_of_text_past_a_prose_rule() {
    let root = workspace(PROSE_POLICY);
    let output = guard_text(
        &root,
        b"Arguably the count is right.\n",
        EXAMPLE_HOME,
        Some("no-empty-hedge"),
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("bypassed by UPHOLD_ALLOW"),
        "{}",
        stderr(&output)
    );
}

/// A prose rule that is purely a content rule is not asked about a commit
/// message.
///
/// The argument this module's own docstring makes about pattern rules: a rule
/// scoped by `files.*` to particular paths says nothing about text that has no
/// path, and firing it at a commit message would be guesswork. `command.before`
/// is the field that says otherwise.
#[test]
fn a_prose_rule_with_no_command_is_left_out_of_the_text_seam() {
    let root = workspace(
        "[rule.no-empty-hedge]\n\
         message = \"state the claim\"\n\
         prose_regexp = '(?i)\\barguably\\b'\n\
         files.include = [\".\"]\n",
    );
    let output = scan_text(&root, b"Arguably the count is right.\n", EXAMPLE_HOME);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A prose rule whose `seams` leaves `text` out is not asked about a commit
/// message. The rule refuses a command through the shim and the hook, and a
/// message that only mentions the command -- a changelog line, a note about the
/// rule itself -- is not that command being run.
#[test]
fn a_prose_rule_whose_seams_leave_out_text_is_not_asked_at_the_text_seam() {
    let root = workspace(
        "[rule.no-release-by-hand]\n\
         message = \"cut a release from the workflow\"\n\
         prose_regexp = '(?i)\\bgh release create\\b'\n\
         seams = [\"shim\", \"hook\"]\n\
         command.before = [\"gh\"]\n\n\
         [[shim]]\ncommand = \"gh\"\nmatch = [\"release:create\"]\nargv_subject = true\n",
    );
    let message = b"Refuse gh release create outside the workflow.\n";
    let scanned = scan_text(&root, message, EXAMPLE_HOME);
    assert_eq!(code(&scanned), 0, "{}", stderr(&scanned));
    let guarded = guard_text(&root, message, EXAMPLE_HOME, None);
    assert_eq!(code(&guarded), 0, "{}", stderr(&guarded));
}

// ── a schema id is not a repository name ─────────────────────────────

/// The private-name guard at the text seam, with the owner declared on the rule
/// so no forge is asked: a declared owner is the operator saying so, and a test
/// that needed `gh` would be a test of this machine's credentials.
///
/// `visibility = "public"` because that is the condition the whole family fires
/// under, and the text seam is the one place it holds whatever the repository
/// itself is.
const PRIVATE_NAMES_POLICY: &str = r#"
visibility = "public"

[rule.no-private-repo-names]
builtin = "no-private-repo-names"
private_owners = ["acme"]
command.before = ["gh"]

[[shim]]
command = "gh"
match = ["pr:create"]
text_flags = ["-b", "--body"]
scope = "always"
"#;

/// The planted pair, run through the binary, one verdict each.
///
/// An organisation that publishes document formats writes its own name into
/// every id it publishes -- `acme.widget_state.v1` -- and the bare-owner search
/// read that as the organisation named on its own. The cost was measured: a
/// pull request could not say which schema it was adding, in the one repository
/// where that is the subject.
#[test]
fn a_schema_id_passes_the_text_seam_and_a_repository_name_does_not() {
    let root = workspace(PRIVATE_NAMES_POLICY);

    let id = guard_text(
        &root,
        b"This adds the contract whose id is acme.widget_state.v1.\n",
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&id), 0, "{}", stderr(&id));

    let name = guard_text(
        &root,
        b"This adds the contract, defined in acme/widget-contracts.\n",
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&name), 1, "{}", stderr(&name));
    let report = stderr(&name);
    assert!(report.contains("acme/widget-contracts"), "{report}");

    // And the organisation in a sentence, which is the shape the exemption must
    // not reach: no id follows the name, so there is nothing to tell it from.
    let alone = guard_text(
        &root,
        b"This was hit while working on something at acme.\n",
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&alone), 1, "{}", stderr(&alone));
    assert!(
        stderr(&alone).contains("named on its own"),
        "{}",
        stderr(&alone)
    );
}

/// A repository under a declared owner names itself, and the owner half of that
/// name is not the organisation named on its own. The owner in a sentence of
/// its own, in the same repository, still is.
#[test]
fn a_checkout_under_a_declared_owner_names_itself_and_not_its_owner() {
    let root = workspace(&PRIVATE_NAMES_POLICY.replace(
        "private_owners = [\"acme\"]",
        "private_owners = [\"example-org\"]",
    ));
    support::git(&root, &["init", "-q", "-b", "main"]);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/private-repo.git",
        ],
    );

    let ours = guard_text(
        &root,
        b"Clone example-org/private-repo to build it.\n",
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&ours), 0, "{}", stderr(&ours));

    let alone = guard_text(&root, b"Built at example-org.\n", EXAMPLE_HOME, None);
    assert_eq!(code(&alone), 1, "{}", stderr(&alone));
    assert!(
        stderr(&alone).contains("example-org is a private organisation, named on its own"),
        "{}",
        stderr(&alone)
    );
}

/// One name under a declared owner is one finding. Its owner half used to be
/// a second, "named on its own", which sent the writer looking for an
/// occurrence of the owner that was not there.
///
/// The `gh` here calls the name public. A declared owner's names are refused
/// without asking, which is what makes it safe for the owner half to yield to
/// the name: a guard that started asking would pass this text with no finding.
#[test]
fn a_name_under_a_declared_owner_is_reported_once() {
    let root = workspace(&PRIVATE_NAMES_POLICY.replace(
        "private_owners = [\"acme\"]",
        "private_owners = [\"example-org\"]",
    ));
    support::git(&root, &["init", "-q", "-b", "main"]);
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api repos/example-org/other-repo '*) printf 'public\\texample-org/other-repo\\n' ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );

    let findings = |text: &[u8]| {
        let output = guard_text(&root, text, EXAMPLE_HOME, None);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        stderr(&output)
            .lines()
            .filter(|line| line.starts_with("-: "))
            .map(str::to_owned)
            .collect::<Vec<String>>()
    };
    assert_eq!(
        findings(b"Clone example-org/other-repo to build it.\n"),
        ["-: example-org/other-repo is private"]
    );

    // Spelt in another case than the declaration, inside a URL: the URL and the
    // declared owner's matcher both read it, and it is still one name.
    assert_eq!(
        findings(b"see https://github.com/Example-Org/other-repo\n"),
        ["-: Example-Org/other-repo is private"]
    );
}

// ── the forms GitHub itself names a repository or an App in ──────────

/// A `gh` that knows one private repository and five App slugs: one owned by
/// the declared-private `acme`, one by an owner nothing declared, one the forge
/// will not show, one it will not show to an installation token -- the 403 a
/// CI runner's `GITHUB_TOKEN` gets for a private App -- and one it could not be
/// asked about.
///
/// The first two are real Apps' slugs, answered here with owners of this
/// test's choosing, so this repository's own guard -- which reads its tests
/// against the real forge -- resolves them too rather than noting them.
const GH_KNOWS_APPS: &str = "case \"$*\" in\n\
                             'api repos/hidden/thing '*) printf 'private\\thidden/thing\\n' ;;\n\
                             'api apps/renovate --jq .owner.login') echo acme ;;\n\
                             'api apps/dependabot --jq .owner.login') echo octo ;;\n\
                             'api apps/gone-app '*) echo 'gh: Not Found (HTTP 404)' >&2; exit 1 ;;\n\
                             'api apps/hidden-app '*) echo 'gh: Resource not accessible by integration (HTTP 403)' >&2; exit 1 ;;\n\
                             'api apps/down-app '*) echo 'gh: Bad Gateway (HTTP 502)' >&2; exit 1 ;;\n\
                             *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
                             esac\n";

/// Put a `gh` this test wrote where [`guard_text`] will find it first.
fn gh_says(root: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = root.join("stub-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let gh = bin.join("gh");
    std::fs::write(&gh, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// `owner/repo#N` reaches the forge whoever the owner is. `hidden` is declared
/// nowhere, so before the cross-reference was a form of its own this text named
/// nothing the guard looked at.
#[test]
fn a_cross_reference_into_an_undeclared_private_repository_is_refused() {
    let root = workspace(PRIVATE_NAMES_POLICY);
    gh_says(&root, GH_KNOWS_APPS);

    let output = guard_text(&root, b"Refs hidden/thing#4\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("hidden/thing is private"),
        "{}",
        stderr(&output)
    );
}

/// A bot identity names the account that owns the App, and that account is
/// judged as a bare owner: refused where declared private, passed otherwise.
#[test]
fn a_bot_identity_is_judged_by_the_owner_of_its_app() {
    let root = workspace(PRIVATE_NAMES_POLICY);
    gh_says(&root, GH_KNOWS_APPS);

    let private = guard_text(
        &root,
        b"Committed as renovate[bot] <1+renovate[bot]@users.noreply.github.com>\n",
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&private), 1, "{}", stderr(&private));
    assert!(
        stderr(&private).contains("renovate[bot] is a GitHub App owned by acme"),
        "{}",
        stderr(&private)
    );

    let public = guard_text(&root, b"Committed as dependabot[bot]\n", EXAMPLE_HOME, None);
    assert_eq!(code(&public), 0, "{}", stderr(&public));
}

/// An App the forge will not show is an unresolved name, as an unknown
/// repository is: noted on the way past, and refused only where the rule sets
/// `refuse_unknown`. Deleted, private and invented all look like this.
#[test]
fn a_bot_identity_whose_app_is_not_found_is_unresolved() {
    let root = workspace(PRIVATE_NAMES_POLICY);
    gh_says(&root, GH_KNOWS_APPS);

    let output = guard_text(&root, b"Committed as gone-app[bot]\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("gone-app[bot] could not be resolved"),
        "{}",
        stderr(&output)
    );

    let strict = workspace(&PRIVATE_NAMES_POLICY.replace(
        "private_owners = [\"acme\"]",
        "private_owners = [\"acme\"]\nrefuse_unknown = true",
    ));
    gh_says(&strict, GH_KNOWS_APPS);
    let refused = guard_text(&strict, b"Committed as gone-app[bot]\n", EXAMPLE_HOME, None);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("gone-app[bot] could not be resolved"),
        "{}",
        stderr(&refused)
    );
}

/// The CI condition this repository's own gate first met: a runner's
/// installation token is answered 403 for a private App where any other
/// caller gets the 404. Same App, same answer, wherever it is asked.
#[test]
fn a_private_app_hidden_from_an_installation_token_is_unresolved() {
    let root = workspace(PRIVATE_NAMES_POLICY);
    gh_says(&root, GH_KNOWS_APPS);

    let output = guard_text(&root, b"Committed as hidden-app[bot]\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("hidden-app[bot] could not be resolved"),
        "{}",
        stderr(&output)
    );
}

/// A `gh` that failed for any reason other than a 404 did not answer at all,
/// and that is could-not-look, exit 2, like an unreachable host.
#[test]
fn a_bot_identity_whose_app_cannot_be_read_is_could_not_look() {
    let root = workspace(PRIVATE_NAMES_POLICY);
    gh_says(&root, GH_KNOWS_APPS);

    let output = guard_text(&root, b"Committed as down-app[bot]\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("down-app[bot] (a GitHub App whose owner could not be looked up)"),
        "{}",
        stderr(&output)
    );
}

// ── the message guard at the text seam: prose, invisible-only ────────

/// The message guard as a consumer declares it, allowance and all.
///
/// The text seam is prose -- a pull-request body, a release note, a body piped
/// in by hand -- so the guard asks it only for characters that draw nothing,
/// and no allowance can admit one of those. The allowance still loads here,
/// and still refuses an invisible at load (below).
const MESSAGE_ALLOWANCE_POLICY: &str = r#"
[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"
allow = ["U+0430"]

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#;

const MESSAGE_POLICY: &str = r#"
[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#;

const ZERO_WIDTH_BODY: &[u8] = "Ship\u{200B} it\n".as_bytes();

/// The two observed failures, in one body: an accented city name, a degree
/// sign in a longitude and a greater-or-equal sign in a quota were refused
/// as paste artefacts and retyped as `deg` and `>=` to satisfy the tool.
#[test]
fn accented_text_a_degree_sign_and_a_comparison_sign_pass_guard_text() {
    let root = workspace(MESSAGE_POLICY);
    let body = "The S\u{00E3}o Paulo office sits at 46\u{00B0}W.\n\nKeep the quota \u{2265} 3.\n";
    let output = guard_text(&root, body.as_bytes(), EXAMPLE_HOME, None);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_zero_width_joiner_in_a_body_is_refused_by_guard_text() {
    let root = workspace(MESSAGE_POLICY);
    let output = guard_text(&root, "pa\u{200D}rser\n".as_bytes(), EXAMPLE_HOME, None);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("prevent-unusual-unicode"), "{report}");
    assert!(report.contains("U+200D"), "{report}");
}

/// A Latin word with a Cyrillic letter in it is a lookalike, and a lookalike
/// is a hazard where somebody searches by substring -- a commit subject, a
/// path. A body is read, not searched, so the message guard passes it here.
/// The same text as a commit subject at `commit-msg` is refused
/// (`tests/guard_cli.rs`).
#[test]
fn a_lookalike_in_a_body_is_not_refused_by_the_message_guard() {
    let root = workspace(MESSAGE_POLICY);
    let output = guard_text(
        &root,
        "Fix the c\u{0430}che\n".as_bytes(),
        EXAMPLE_HOME,
        None,
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// What the allowance cannot open. The exec-line workaround switched the
/// guard off for zero-width and bidirectional characters too; a list admits
/// what it names and nothing that draws nothing.
#[test]
fn a_zero_width_space_is_refused_with_or_without_an_allowance() {
    for policy in [MESSAGE_ALLOWANCE_POLICY, MESSAGE_POLICY] {
        let root = workspace(policy);
        let output = guard_text(&root, ZERO_WIDTH_BODY, EXAMPLE_HOME, None);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
    }
}

/// And listing one is refused where the policy is read, naming it, so the
/// allowance cannot be widened into the hole by writing the codepoint down.
#[test]
fn an_invisible_on_the_allow_list_is_refused_at_load() {
    let root = workspace(
        "[rule.prevent-unusual-unicode]\n\
         builtin = \"prevent-unusual-unicode\"\n\
         allow = [\"U+200B\"]\n\n\
         [rule.prevent-unusual-unicode.git]\n\
         hooks = [\"commit-msg\"]\n",
    );
    let output = guard_text(&root, b"Ship it\n", EXAMPLE_HOME, None);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("U+200B"), "{report}");
    assert!(report.contains("draws nothing"), "{report}");
}

// ── what `guard --text` decided, as one JUnit document ───────────────

/// [`PROSE_POLICY`] with a text guard beside the prose rule, and a built-in
/// that judges no text, which is not asked and so not recorded.
const RECORDED_POLICY: &str = r#"
[rule.prevent-ai-author]
builtin = "prevent-ai-author"
git.hooks = ["commit-msg"]

[rule.no-merge-commit]
builtin = "no-merge-commit"
git.hooks = ["pre-commit"]
"#;

/// `uphold guard --text -` with `extra` after it and `UPHOLD_JUNIT` set to
/// `junit` when given.
fn guard_text_recorded(root: &Path, extra: &[&str], stdin: &[u8], junit: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .args(["guard", "--text", "-"])
        .args(extra)
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_JUNIT")
        .env("HOME", EXAMPLE_HOME)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(junit) = junit {
        command.env("UPHOLD_JUNIT", junit);
    }
    let mut child = command.spawn().unwrap();
    if let Err(error) = child.stdin.as_mut().unwrap().write_all(stdin) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

/// `--text` with `--junit FILE` writes the document a stage writes: one
/// testcase per rule it consulted, the report on stderr unchanged, and none of
/// the text it judged in the file. It used to refuse to run, because it could
/// name what refused and not what passed; it can name both now.
#[test]
fn guard_text_with_a_file_writes_one_testcase_per_rule_consulted() {
    let root = workspace(&format!("{RECORDED_POLICY}{PROSE_POLICY}"));
    let body = b"Arguably the count is right.\n\nGenerated with Claude Code\n";
    let output = guard_text_recorded(&root, &["--junit", "text.xml"], body, None);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("guard refused: prevent-ai-author"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("guard refused: no-empty-hedge"),
        "{}",
        stderr(&output)
    );

    let (suite, text) = support::junit::suite(&root.join("text.xml"));
    assert_eq!(suite.name.as_str(), "uphold guard --text");
    assert_eq!(support::junit::package(&suite), Some("uphold"));
    assert_eq!((suite.tests, suite.failures), (2, 2), "{suite:?}");
    let ai = support::junit::case(&suite, "prevent-ai-author");
    assert_eq!(
        support::junit::state(ai),
        ("failure", Some("prevent-ai-author refused"))
    );
    assert_eq!(
        support::junit::property(ai, "builtin"),
        Some("prevent-ai-author")
    );
    let hedge = support::junit::case(&suite, "no-empty-hedge");
    assert_eq!(support::junit::property(hedge, "builtin"), None);
    for case in &suite.test_cases {
        assert_eq!(support::junit::properties(case, "subject"), ["text"]);
        assert_eq!(support::junit::property(case, "seam"), Some("text"));
        assert_eq!(support::junit::property(case, "stage"), None);
    }
    assert!(!text.contains("Arguably"), "{text}");
    assert!(!text.contains("Generated"), "{text}");
    assert!(!text.contains("no-merge-commit"), "{text}");

    // A file is replaced, as a stage's is: a clean run leaves its own suite.
    let again = guard_text_recorded(&root, &["--junit", "text.xml"], b"Plain.\n", None);
    assert_eq!(code(&again), 0, "{}", stderr(&again));
    let (replaced, _) = support::junit::suite(&root.join("text.xml"));
    assert_eq!((replaced.tests, replaced.failures), (2, 0), "{replaced:?}");
}

/// The variable naming a directory is one file per run inside it.
#[test]
fn guard_text_with_a_directory_writes_a_file_per_run() {
    let root = workspace(RECORDED_POLICY);
    let evidence = root.join("evidence");
    std::fs::create_dir_all(&evidence).unwrap();
    for _ in 0..2 {
        let output = guard_text_recorded(&root, &[], b"Plain.\n", Some(&evidence));
        assert_eq!(code(&output), 0, "{}", stderr(&output));
    }
    let files = support::junit::files_in(&evidence);
    assert_eq!(files.len(), 2, "{files:?}");
    for path in &files {
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("uphold-guard-text-"), "{name}");
    }
}

#[test]
fn redaction_withholds_a_command_literal_in_the_text_report_title() {
    let root = workspace(
        r#"
        redact_matches = true
        [rule.no-host]
        message = "omit the hostname"
        forbidden_literals_from = "printf example-needle"
        files.include = ["."]
    "#,
    );
    let output = scan_text(&root, b"example-needle\n", "/srv/example");
    let text = stderr(&output);
    assert_eq!(code(&output), 1, "{text}");
    assert!(text.contains("line 1: [REDACTED_MATCH]"), "{text}");
    assert!(!text.contains("example-needle"), "{text}");
}
