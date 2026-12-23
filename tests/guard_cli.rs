//! CLI-level tests for `uphold guard`.
//!
//! Each builds a real repository and drives the binary the way a hook runner
//! does, because the artifact a guard reads is decided by the stage it is told
//! it is at -- and a test that called the function directly would be choosing
//! that artifact itself, which is the one thing under test.

#![expect(
    clippy::let_underscore_must_use,
    clippy::shadow_unrelated,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use quick_junit::{NonSuccessKind, Report, TestCase, TestCaseStatus, TestSuite, XmlString};

fn repository(policy: &str) -> PathBuf {
    let root = support::scratch("guard");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();

    // Git first, policy second, and the order is load-bearing on any machine
    // where this binary is installed in front of `git`. Several fixtures here
    // carry a policy that is MEANT to be refused at load, and the shim reads
    // the policy of the directory the command was typed in before it knows
    // whether anything stands in front of that command -- so writing the file
    // first made `git init` exit 2 inside the fixture, and the failure looked
    // like the test's own subject rather than like its setup.
    support::git(&root, &["init", "-q", "-b", "main"]);
    support::git(&root, &["config", "user.name", "Test"]);
    support::git(&root, &["config", "user.email", "test@example.test"]);

    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();
    root
}

fn write(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
}

fn guard(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("guard")
        .args(args)
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const AI_AUTHOR: &str = r#"
[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]
"#;

#[test]
fn a_noreply_coauthor_trailer_is_refused() {
    let root = repository(AI_AUTHOR);
    write(
        &root,
        "msg.txt",
        "Fix the thing\n\nCo-Authored-By: A <noreply@example.test>\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("prevent-ai-author"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_ordinary_message_passes() {
    let root = repository(AI_AUTHOR);
    write(
        &root,
        "msg.txt",
        "Fix the thing\n\nCo-Authored-By: A <a@example.test>\n",
    );
    assert_eq!(
        code(&guard(
            &root,
            &["--stage", "commit-msg", "--message", "msg.txt"]
        )),
        0
    );
}

#[test]
fn the_bypass_names_the_guard_it_switched_off() {
    // Five differently-named variables became one. What was switched off is
    // legible in a shell history because the id is in it.
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    assert_eq!(
        code(&guard(
            &root,
            &["--stage", "commit-msg", "--message", "msg.txt"]
        )),
        1
    );
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "commit-msg", "--message", "msg.txt"])
        .current_dir(&root)
        .env("UPHOLD_ALLOW", "prevent-ai-author")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stderr(&output).contains("bypassed"), "{}", stderr(&output));
}

#[test]
fn a_bypass_for_one_guard_does_not_release_another() {
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "commit-msg", "--message", "msg.txt"])
        .current_dir(&root)
        .env("UPHOLD_ALLOW", "no-merge-commit")
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

/// Under `git commit -v` the hook's file carries the staged diff below the
/// scissors line, and git records none of it. A diff that adds a marker to a
/// fixture is no marker in the message, so it is not refused; the same line
/// above the scissors is, and so is one below a scissors line with no diff.
#[test]
fn a_marker_in_the_commit_v_diff_below_the_scissors_is_not_read() {
    let root = repository(AI_AUTHOR);
    let diff = "# ------------------------ >8 ------------------------\n\
                # Do not modify or remove the line above.\n\
                diff --git a/fixture.txt b/fixture.txt\n\
                +Generated with Claude Code\n";
    write(&root, "msg.txt", &format!("Add the fixture\n\n{diff}"));
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    write(
        &root,
        "msg.txt",
        &format!("Add the fixture\n\nCo-Authored-By: A <noreply@example.test>\n{diff}"),
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));

    // A scissors line with no diff below it is kept by
    // `git commit --cleanup=whitespace -F`, so the marker under it is read.
    write(
        &root,
        "msg.txt",
        "Add the fixture\n\n# ------------------------ >8 ------------------------\n\
         Generated with Claude Code\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

const AI_AUTHOR_AND_ASCII_SUBJECT: &str = r#"
[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg"]

[rule.ascii-only-commit-subject]
builtin = "ascii-only-commit-subject"

[rule.ascii-only-commit-subject.git]
hooks = ["commit-msg"]
"#;

// --- UPHOLD_JUNIT: what a run decided, as one JUnit document ----------------

/// `uphold guard` at commit-msg over `msg.txt`, with `UPHOLD_JUNIT` set to
/// `junit` and `UPHOLD_ALLOW` to `allow` when given.
fn guard_with_junit(root: &Path, junit: &OsStr, allow: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .args(["guard", "--stage", "commit-msg", "--message", "msg.txt"])
        .current_dir(root)
        .env("UPHOLD_JUNIT", junit)
        .env_remove("UPHOLD_ALLOW");
    if let Some(allow) = allow {
        command.env("UPHOLD_ALLOW", allow);
    }
    command.output().unwrap()
}

/// The file read back by the library that wrote it, holding exactly one suite.
fn the_suite(path: &Path) -> TestSuite {
    let text = std::fs::read_to_string(path).unwrap();
    let mut report = Report::deserialize_from_str(&text).unwrap();
    assert_eq!(report.test_suites.len(), 1, "{text}");
    report.test_suites.remove(0)
}

fn the_case<'s>(suite: &'s TestSuite, id: &str) -> &'s TestCase {
    let mut found = suite
        .test_cases
        .iter()
        .filter(|case| case.name.as_str() == id);
    let case = found.next().unwrap();
    assert!(found.next().is_none(), "{id} twice in {suite:?}");
    case
}

fn property<'c>(case: &'c TestCase, name: &str) -> Option<&'c str> {
    case.properties
        .iter()
        .find(|property| property.name.as_str() == name)
        .map(|property| property.value.as_str())
}

/// The message a `failure`, `error` or `skipped` carries, and which of the
/// four states the testcase is in.
fn state(case: &TestCase) -> (&'static str, Option<&str>) {
    match &case.status {
        TestCaseStatus::Success { .. } => ("pass", None),
        TestCaseStatus::NonSuccess {
            kind: NonSuccessKind::Failure,
            message,
            ..
        } => ("failure", message.as_ref().map(XmlString::as_str)),
        TestCaseStatus::NonSuccess {
            kind: NonSuccessKind::Error,
            message,
            ..
        } => ("error", message.as_ref().map(XmlString::as_str)),
        TestCaseStatus::Skipped { message, .. } => {
            ("skipped", message.as_ref().map(XmlString::as_str))
        }
    }
}

#[test]
fn each_rules_answer_is_a_testcase_and_the_subject_is_not_in_the_file() {
    let root = repository(AI_AUTHOR_AND_ASCII_SUBJECT);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    let junit = root.join("commit-msg.xml");

    let output = guard_with_junit(&root, junit.as_os_str(), None);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    // The report a reader acts on is still on stderr, unchanged.
    assert!(
        stderr(&output).contains("guard refused: prevent-ai-author"),
        "{}",
        stderr(&output)
    );

    let suite = the_suite(&junit);
    assert_eq!(suite.name.as_str(), "uphold guard commit-msg");
    assert_eq!(
        suite.extra.get("package").map(XmlString::as_str),
        Some("uphold")
    );
    assert_eq!(
        (suite.tests, suite.failures, suite.errors, suite.skipped),
        (2, 1, 0, 0)
    );
    let refused = the_case(&suite, "prevent-ai-author");
    assert_eq!(
        state(refused),
        ("failure", Some("prevent-ai-author refused"))
    );
    let passed = the_case(&suite, "ascii-only-commit-subject");
    assert_eq!(state(passed), ("pass", None));
    for case in &suite.test_cases {
        assert_eq!(
            case.classname.as_ref().map(XmlString::as_str),
            Some("local")
        );
        assert_eq!(property(case, "builtin"), Some(case.name.as_str()));
        assert_eq!(property(case, "set"), None);
        assert_eq!(property(case, "stage"), Some("commit-msg"));
        assert_eq!(property(case, "uphold"), Some(env!("CARGO_PKG_VERSION")));
        // `allowed` is a bypass's and only a bypass's.
        assert_eq!(property(case, "allowed"), None);
    }

    // No subject text, and no machine or person: the fleet's
    // `no-running-os-identity-metadata` refuses both in a published file.
    let text = std::fs::read_to_string(&junit).unwrap();
    assert!(!text.contains("Generated"), "{text}");
    assert!(!text.contains("msg.txt"), "{text}");
    assert!(!text.contains("hostname"), "{text}");
    assert!(suite.extra.get("hostname").is_none(), "{suite:?}");
    assert!(!text.contains("example.test"), "{text}");
}

/// The document a run writes, held to the rule the fleet holds a published
/// file to: the scan reads this machine's user name, home path, hostname and
/// default route and finds none of them in it. Every answer is in the file, so
/// every branch of the serializer is under the rule.
#[test]
fn the_document_carries_no_identity_of_the_machine_that_wrote_it() {
    let root = repository(&format!(
        "{AI_AUTHOR_AND_ASCII_SUBJECT}\n\
         [rule.no-running-os-identity-metadata]\n\
         message = \"Do not publish host identity.\"\n\
         forbidden_literals = \"running-os-identity\"\n\
         files.include = [\"evidence\"]\n\
         files.word = true\n"
    ));
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    std::fs::create_dir_all(root.join("evidence")).unwrap();
    for (name, allow) in [("refused.xml", None), ("bypassed.xml", Some("all"))] {
        let junit = root.join("evidence").join(name);
        let output = guard_with_junit(&root, junit.as_os_str(), allow);
        assert_ne!(code(&output), 2, "{}", stderr(&output));
        assert!(junit.exists());
    }
    support::git(&root, &["add", "-A"]);
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("scan")
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_bypass_is_skipped_and_says_whether_its_id_or_all_switched_it_off() {
    let root = repository(AI_AUTHOR_AND_ASCII_SUBJECT);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    let junit = root.join("commit-msg.xml");

    let output = guard_with_junit(&root, junit.as_os_str(), Some("prevent-ai-author"));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let suite = the_suite(&junit);
    assert_eq!((suite.tests, suite.skipped), (2, 1));
    let bypassed = the_case(&suite, "prevent-ai-author");
    assert_eq!(
        state(bypassed),
        ("skipped", Some("bypassed by UPHOLD_ALLOW"))
    );
    assert_eq!(property(bypassed, "allowed"), Some("id"));
    let passed = the_case(&suite, "ascii-only-commit-subject");
    assert_eq!(state(passed), ("pass", None));
    assert_eq!(property(passed, "allowed"), None);

    // The same file, run again: replaced, never appended, so the second
    // document is the second run's alone.
    let output = guard_with_junit(&root, junit.as_os_str(), Some("all"));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let suite = the_suite(&junit);
    assert_eq!((suite.tests, suite.skipped), (2, 2));
    for case in &suite.test_cases {
        assert_eq!(property(case, "allowed"), Some("all"), "{case:?}");
    }
}

/// A rule that could not look is an `error`, and the rules the run never
/// reached are not in the file at all: absence is not a claim.
///
/// Rules run in id order, so the passing one comes first, the one with no
/// `origin` to ask about second, and the one after it is never asked.
#[test]
fn a_rule_that_could_not_look_is_an_error_and_the_rest_are_absent() {
    let root = repository(
        "[rule.ascii-only-commit-subject]\nbuiltin = \"ascii-only-commit-subject\"\n\n\
         [rule.ascii-only-commit-subject.git]\nhooks = [\"commit-msg\"]\n\n\
         [rule.no-stale-visibility]\nbuiltin = \"no-stale-visibility\"\nvisibility = \"private\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"commit-msg\"]\n\n\
         [rule.prevent-ai-author]\nbuiltin = \"prevent-ai-author\"\n\n\
         [rule.prevent-ai-author.git]\nhooks = [\"commit-msg\"]\n",
    );
    write(&root, "msg.txt", "Fix the thing\n");
    let junit = root.join("commit-msg.xml");

    let output = guard_with_junit(&root, junit.as_os_str(), None);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("has no `origin` remote"),
        "{}",
        stderr(&output)
    );
    let suite = the_suite(&junit);
    assert_eq!((suite.tests, suite.errors), (2, 1), "{suite:?}");
    assert_eq!(
        state(the_case(&suite, "ascii-only-commit-subject")),
        ("pass", None)
    );
    assert_eq!(
        state(the_case(&suite, "no-stale-visibility")),
        ("error", Some("no-stale-visibility could not look"))
    );
    assert!(
        suite
            .test_cases
            .iter()
            .all(|case| case.name.as_str() != "prevent-ai-author"),
        "{suite:?}"
    );
}

#[test]
fn a_file_that_cannot_be_written_stops_the_run_before_it_decides() {
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    // A path under a file, and a path under a directory that does not exist:
    // neither can be created. An existing directory is not this case -- it is
    // the directory form, and gets a file of its own inside it.
    for junit in [
        root.join("msg.txt/commit-msg.xml"),
        root.join("missing/commit-msg.xml"),
    ] {
        let output = guard_with_junit(&root, junit.as_os_str(), None);
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("UPHOLD_JUNIT"),
            "{}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("guard refused"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn an_empty_or_relative_value_is_refused_naming_it() {
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    for (value, named) in [
        ("", "UPHOLD_JUNIT= is set and names no file"),
        (
            "commit-msg.xml",
            "UPHOLD_JUNIT=commit-msg.xml is a relative path",
        ),
    ] {
        let output = guard_with_junit(&root, OsStr::new(value), None);
        assert_eq!(code(&output), 2, "{value:?}: {}", stderr(&output));
        assert!(stderr(&output).contains(named), "{}", stderr(&output));
        assert!(
            !stderr(&output).contains("guard refused"),
            "{}",
            stderr(&output)
        );
    }
    assert!(!root.join("commit-msg.xml").exists());
}

/// `--junit FILE` is the spelling for a caller who owns the command line. A
/// relative value means this directory, as it does for any other command, and
/// the flag wins over a variable that names somewhere else.
#[test]
fn the_flag_names_the_file_relative_to_the_caller_and_wins_over_the_variable() {
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "plain\n");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    let elsewhere = root.join("elsewhere.xml");
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "guard",
            "--stage",
            "commit-msg",
            "--message",
            "../msg.txt",
            "--junit",
            "commit-msg.xml",
        ])
        .current_dir(root.join("sub"))
        .env("UPHOLD_JUNIT", &elsewhere)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let suite = the_suite(&root.join("sub").join("commit-msg.xml"));
    assert_eq!(suite.tests, 1, "{suite:?}");
    assert!(!elsewhere.exists(), "the variable's file was written too");

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "guard",
            "--stage",
            "commit-msg",
            "--message",
            "msg.txt",
            "--junit",
            "",
        ])
        .current_dir(&root)
        .env_remove("UPHOLD_JUNIT")
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--junit names no file"),
        "{}",
        stderr(&output)
    );
}

/// "Ran, nothing declared here" is a suite of zero tests, which is not the
/// same absence as "never ran" -- whether other stages declare rules or no
/// stage does.
#[test]
fn a_stage_no_rule_declares_writes_a_suite_with_zero_tests() {
    for policy in [AI_AUTHOR, ""] {
        let root = repository(policy);
        let junit = root.join("pre-commit.xml");
        let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
            .args(["guard", "--stage", "pre-commit"])
            .current_dir(&root)
            .env("UPHOLD_JUNIT", &junit)
            .env_remove("UPHOLD_ALLOW")
            .output()
            .unwrap();
        assert_eq!(code(&output), 0, "{policy:?}: {}", stderr(&output));
        let suite = the_suite(&junit);
        assert_eq!(suite.name.as_str(), "uphold guard pre-commit");
        assert_eq!(suite.tests, 0, "{policy:?}: {suite:?}");
    }
}

/// A run that stops before its first rule has judged nothing, so it leaves no
/// file; a policy that will not load is one.
#[test]
fn a_run_that_stops_before_its_first_rule_leaves_no_file() {
    let root = repository(
        "[rule.invent-a-guard]\nbuiltin = \"invent-a-guard\"\n\n[rule.invent-a-guard.git]\nhooks = []\n",
    );
    let junit = root.join("pre-commit.xml");
    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-commit"])
        .current_dir(&root)
        .env("UPHOLD_JUNIT", &junit)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no built-in is called"),
        "{}",
        stderr(&output)
    );
    assert!(!junit.exists());
}

/// A directory is one file per run inside it, named for the suite, so two
/// runs of one stage leave two documents and neither replaces the other.
#[test]
fn a_directory_gets_one_file_per_run() {
    let root = repository(AI_AUTHOR_AND_ASCII_SUBJECT);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    let evidence = root.join("evidence");
    std::fs::create_dir_all(&evidence).unwrap();
    for _ in 0..2 {
        let output = guard_with_junit(&root, evidence.as_os_str(), None);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
    }
    let mut written: Vec<PathBuf> = std::fs::read_dir(&evidence)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    written.sort();
    assert_eq!(written.len(), 2, "{written:?}");
    for path in &written {
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with("uphold-guard-commit-msg-")
                && path.extension().is_some_and(|extension| extension == "xml"),
            "{name}"
        );
        let suite = the_suite(path);
        assert_eq!(suite.name.as_str(), "uphold guard commit-msg");
        assert_eq!((suite.tests, suite.failures), (2, 1));
    }
}

/// The variable set on a real `git push` reaches a real pre-push hook, which
/// writes the `pre-push` suite: git passes its environment on to the hook.
#[cfg(unix)]
#[test]
fn a_real_push_writes_the_pre_push_suite() {
    let root = repository(IN_FILES);
    let remote = support::scratch("guard-remote");
    std::fs::create_dir_all(&remote).unwrap();
    support::git(&remote, &["init", "-q", "--bare"]);
    support::git(
        &root,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    write(
        &root,
        ".git/hooks/pre-push",
        &format!(
            "#!/bin/sh\nexec '{}' guard --stage pre-push --remote \"$1\" --remote-url \"$2\"\n",
            env!("CARGO_BIN_EXE_uphold")
        ),
    );
    let hook = root.join(".git/hooks/pre-push");
    let mut mode = std::fs::metadata(&hook).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o755);
    std::fs::set_permissions(&hook, mode).unwrap();

    let junit = root.join("pre-push.xml");
    let output = support::git_command(&root)
        .args([
            "-c",
            "core.hooksPath=.git/hooks",
            "push",
            "-q",
            "origin",
            "main",
        ])
        .env("UPHOLD_JUNIT", &junit)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let suite = the_suite(&junit);
    assert_eq!(suite.name.as_str(), "uphold guard pre-push");
    assert_eq!(
        state(the_case(&suite, "prevent-unusual-unicode-in-files")),
        ("pass", None)
    );
}

#[test]
fn a_guard_is_only_asked_at_a_stage_it_can_observe() {
    // Asked at a stage it cannot see, a guard has not passed -- it has not run.
    // Reporting that as a pass is the failure `explicit-unknown` names.
    let root = repository(AI_AUTHOR);
    write(&root, "msg.txt", "x\n\nGenerated with Claude Code\n");
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("0 guard(s) passed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_guard_id_that_names_no_guard_is_refused_at_load() {
    let root = repository(
        "[rule.invent-a-guard]\nbuiltin = \"invent-a-guard\"\n\n[rule.invent-a-guard.git]\nhooks = []\n",
    );
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no built-in is called"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_missing_stage_is_an_error_and_not_a_default() {
    // A guard reads a different artifact at each stage, so a default would make
    // it answer a question nobody asked, and answer it green.
    let root = repository(AI_AUTHOR);
    let output = guard(&root, &[]);
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("required arguments were not provided:\n  --stage"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn hidden_unicode_is_read_out_of_the_index_and_not_the_working_tree() {
    // A line staged and then edited away is in the commit and not on disk. A
    // guard reading the working tree judges the second and misses the first.
    let root = repository(
        "[rule.prevent-unusual-unicode-in-files]\nbuiltin = \"prevent-unusual-unicode-in-files\"\n\n[rule.prevent-unusual-unicode-in-files.git]\nhooks = [\"pre-commit\", \"pre-merge-commit\", \"pre-push\", \"manual\"]\n",
    );
    write(&root, "a.txt", "clean\u{200B}\n");
    support::git(&root, &["add", "a.txt"]);
    write(&root, "a.txt", "clean\n"); // the working tree is now innocent

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("U+200B"), "{}", stderr(&output));
}

#[test]
fn an_allowance_scoped_to_a_path_admits_the_character_only_there() {
    let root = repository(
        "[rule.prevent-unusual-unicode-in-files]\n\
         builtin = \"prevent-unusual-unicode-in-files\"\n\
         allow = [\"U+00A0:captured/**\"]\n\n[rule.prevent-unusual-unicode-in-files.git]\nhooks = [\"pre-commit\"]\n",
    );
    write(&root, "captured/page.html", "a\u{00A0}b\n");
    support::git(&root, &["add", "-A"]);
    assert_eq!(code(&guard(&root, &["--stage", "pre-commit"])), 0);

    write(&root, "src/main.rs", "let a\u{00A0}= 1;\n");
    support::git(&root, &["add", "-A"]);
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("src/main.rs"),
        "{}",
        stderr(&output)
    );
}

/// One file, one answer, at both seams.
///
/// A captured page kept byte-for-byte in the encoding its venue served is the
/// use `.gitattributes` `-text` exists for, and `uphold scan` skips one and says
/// so. This guard read the same file, failed to decode it, and refused -- so a
/// repository following the documented cure got a clean tree from one seam and
/// exit 2 from the other on every commit that touched the file.
///
/// The NUL test keeps its own job below: it is the guess about bytes nobody
/// declared, and a declaration is not a guess.
#[test]
fn a_path_declared_not_text_is_skipped_by_the_guard_that_cannot_decode_it() {
    let root = repository(
        "[rule.prevent-unusual-unicode-in-files]\nbuiltin = \"prevent-unusual-unicode-in-files\"\n\n[rule.prevent-unusual-unicode-in-files.git]\nhooks = [\"pre-commit\"]\n",
    );
    // Shift-JIS bytes: valid text in their own encoding, not UTF-8, and no NUL
    // to make the binary guess fire.
    std::fs::write(root.join("captured.html"), [0x93, 0xFA, 0x96, 0x7B, 0x0A]).unwrap();
    support::git(&root, &["add", "-A"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(
        code(&output),
        2,
        "undeclared bytes that will not decode are still a surface nobody read:\n{}",
        stderr(&output)
    );

    write(&root, ".gitattributes", "captured.html -text\n");
    support::git(&root, &["add", "-A"]);
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("skipped, declared not text"),
        "a skipped file and a clean file must not look alike:\n{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("captured.html"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_symlinks_blob_is_its_target_path() {
    // Git stores the TARGET PATH as the blob, so a link whose target carries a
    // zero-width space commits one -- while any reader that follows the link
    // scans some other file's bytes and reports on those instead.
    let root = repository(
        "[rule.prevent-unusual-unicode-in-files]\nbuiltin = \"prevent-unusual-unicode-in-files\"\n\n[rule.prevent-unusual-unicode-in-files.git]\nhooks = [\"pre-commit\", \"pre-merge-commit\", \"pre-push\", \"manual\"]\n",
    );
    write(&root, "real.txt", "clean\n");
    std::os::unix::fs::symlink("t\u{200B}gt", root.join("link")).unwrap();
    support::git(&root, &["add", "-A"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("link:"), "{}", stderr(&output));
}

// ── lookalikes: a subject and a path, never prose or content ─────────

const MESSAGE_UNICODE: &str = r#"
[rule.prevent-unusual-unicode]
builtin = "prevent-unusual-unicode"

[rule.prevent-unusual-unicode.git]
hooks = ["commit-msg"]
"#;

/// A Cyrillic `a` in a Latin word, the case UTS #39 mixed-script detection
/// exists for. The same text passes `uphold guard --text`, where it is prose
/// (`tests/text_cli.rs`); at `commit-msg` it is the subject line, which is
/// what somebody searches the log for.
#[test]
fn a_lookalike_in_a_commit_subject_is_refused_at_commit_msg() {
    let root = repository(MESSAGE_UNICODE);
    write(&root, "msg.txt", "Fix the c\u{0430}che\n");
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("CYRILLIC SMALL LETTER A"), "{report}");
    assert!(report.contains("SUBJECT LINE"), "{report}");

    // In the body it is prose, and passes.
    write(
        &root,
        "msg.txt",
        "Fix the cache\n\nThe c\u{0430}che word was pasted from a chat.\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A subject opening with `#` is still the subject: `git commit -m "#42 ..."`
/// keeps it. And an ordinary Japanese subject with a Latin token run into it
/// is not a mixed word.
#[test]
fn a_hash_subject_is_judged_and_an_east_asian_subject_passes_at_commit_msg() {
    let root = repository(MESSAGE_UNICODE);
    write(&root, "msg.txt", "#42 Fix the c\u{0430}che\n");
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));

    write(
        &root,
        "msg.txt",
        "API\u{4E00}\u{89A7}\u{3092}\u{8FFD}\u{52A0}\n\nCI\u{306E}\u{30CE}\u{30FC}\u{30C9}\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// U+3007 IDEOGRAPHIC NUMBER ZERO read with a Latin letter after it is that
/// word's `O`, so "zero GB" in a Japanese subject is refused as a lookalike:
/// the documented false positive of refusing U+3007 + `K` wherever it sits.
/// The report names the codepoint, and listing it is the way out.
#[test]
fn an_ideographic_zero_before_latin_is_refused_and_its_allowance_admits_it() {
    let subject = "\u{3007}GB\u{306E}\u{5834}\u{5408}\u{3092}\u{4FEE}\u{6B63}\n";
    let root = repository(MESSAGE_UNICODE);
    write(&root, "msg.txt", subject);
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("U+3007"), "{report}");
    assert!(report.contains("IDEOGRAPHIC NUMBER ZERO"), "{report}");

    let root = repository(&MESSAGE_UNICODE.replace(
        "builtin = \"prevent-unusual-unicode\"\n",
        "builtin = \"prevent-unusual-unicode\"\nallow = [\"U+3007\"]\n",
    ));
    write(&root, "msg.txt", subject);
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// The ordinary signs of prose, in a subject: refused by the old whitelist,
/// and none of them a lookalike or an invisible.
#[test]
fn an_accent_a_degree_sign_and_a_comparison_sign_pass_at_commit_msg() {
    let root = repository(MESSAGE_UNICODE);
    write(
        &root,
        "msg.txt",
        "Move S\u{00E3}o Paulo to 46\u{00B0}W, quota \u{2265} 3\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

const ASCII_SUBJECT: &str = r#"
[rule.ascii-only-commit-subject]
builtin = "ascii-only-commit-subject"
allow = ["U+2014"]

[rule.ascii-only-commit-subject.git]
hooks = ["commit-msg"]
"#;

/// The typographic rule, declared by name: an em dash it lists passes, a
/// curly quote it does not is refused, and the body is not its business.
#[test]
fn the_ascii_subject_rule_holds_the_subject_line_to_ascii() {
    let root = repository(ASCII_SUBJECT);
    write(
        &root,
        "msg.txt",
        "Fix \u{2014} the parser\n\nIt said \u{201C}no\u{201D}.\n",
    );
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    write(&root, "msg.txt", "Fix the \u{201C}parser\u{201D}\n");
    let output = guard(&root, &["--stage", "commit-msg", "--message", "msg.txt"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("ascii-only-commit-subject"), "{report}");
    assert!(report.contains("U+201C"), "{report}");
}

const FILES_UNICODE: &str = "[rule.prevent-unusual-unicode-in-files]\nbuiltin = \"prevent-unusual-unicode-in-files\"\n\n[rule.prevent-unusual-unicode-in-files.git]\nhooks = [\"pre-commit\"]\n";

/// A path is searched by substring, so a lookalike in one of its segments is
/// refused and named. The same word in a file's CONTENT is not: the content
/// half of this rule is the invisible ban and nothing more.
#[test]
fn a_lookalike_in_a_staged_path_is_refused_and_in_content_is_not() {
    let root = repository(FILES_UNICODE);
    write(&root, "src/c\u{0430}che.rs", "fn main() {}\n");
    support::git(&root, &["add", "-A"]);
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stderr(&output);
    assert!(report.contains("CYRILLIC SMALL LETTER A"), "{report}");
    assert!(report.contains("FILE NAME"), "{report}");

    let root = repository(FILES_UNICODE);
    write(&root, "src/cache.rs", "// the c\u{0430}che word, quoted\n");
    support::git(&root, &["add", "-A"]);
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_merge_in_progress_is_refused_at_pre_commit() {
    let root = repository(
        "[rule.no-merge-commit]\nbuiltin = \"no-merge-commit\"\n\n[rule.no-merge-commit.git]\nhooks = [\"pre-commit\"]\n",
    );
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    assert_eq!(code(&guard(&root, &["--stage", "pre-commit"])), 0);

    // A SQUASH_MSG is the squash-merge half of the same guard.
    let git_dir = root.join(".git");
    std::fs::write(git_dir.join("SQUASH_MSG"), "squashed\n").unwrap();
    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("squash"), "{}", stderr(&output));
}

#[test]
fn a_push_outside_the_allow_list_is_refused_and_says_how_to_allow_it() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\nowner = \"acme\"\n\n[rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    // The forge is asked about a destination the pin refused, so this test says
    // what it answered. Without that the run is exit 2 for want of an answer,
    // and the subject here is the answer the allow-list gave.
    gh_says(&root, GH_SAYS_NO);

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("someone-else/thing"), "{text}");
    assert!(text.contains("pinned to acme"), "{text}");
    assert!(text.contains("allowed_repos"), "{text}");
    // And the refusal says the forge was consulted too, so a reader is not left
    // looking for a mis-typed owner when the forge disagreed as well.
    assert!(text.contains("The forge was asked as well"), "{text}");
}

#[test]
fn a_push_to_the_pinned_owner_passes() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\nowner = \"acme\"\n\n[rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args([
            "guard",
            "--stage",
            "pre-push",
            "--remote-url",
            "https://github.com/acme/widget.git",
        ])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn an_unpinned_workspace_says_its_answer_came_from_origin() {
    // The fallback is the weaker mode -- repointing origin moves it, which is
    // the accident the guard exists for -- so it says so rather than passing
    // itself off as the pinned one.
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\n[rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );

    // With a forge that says no, so the subject stays which mode answered.
    gh_says(&root, GH_SAYS_NO);

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("DERIVED FROM ORIGIN"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_pin_that_names_no_tag_and_a_pin_left_behind_are_both_reported() {
    let root = repository(
        "[rule.no-stale-hook-pins]\nbuiltin = \"no-stale-hook-pins\"\n\n[rule.no-stale-hook-pins.git]\nhooks = [\"pre-push\", \"manual\"]\n",
    );

    // A local repository stands in for the upstream, so the test needs no
    // network and no forge.
    let upstream = root.join("upstream");
    std::fs::create_dir_all(&upstream).unwrap();
    support::git(&upstream, &["init", "-q", "-b", "main"]);
    support::git(&upstream, &["config", "user.name", "Test"]);
    support::git(&upstream, &["config", "user.email", "test@example.test"]);
    std::fs::write(upstream.join("a.txt"), "x\n").unwrap();
    support::git(&upstream, &["add", "-A"]);
    support::git(&upstream, &["commit", "-qm", "one", "--no-verify"]);
    support::git(&upstream, &["tag", "v1.0.0"]);
    support::git(&upstream, &["tag", "v2.0.0"]);

    // Behind is asked of a lefthook ref; a pre-commit `rev:` has
    // `prek update --check` for that.
    let url = upstream.to_string_lossy().into_owned();
    write(
        &root,
        "lefthook.yml",
        &format!(
            "remotes:\n  - git_url: {url}\n    ref: v1.0.0\n    configs:\n      - lefthook.yml\n"
        ),
    );
    let output = guard(&root, &["--stage", "manual"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("v2.0.0 is newer"),
        "{}",
        stderr(&output)
    );

    // The opposite predicate: a rev ahead of every tag has not fallen behind,
    // and the guard that asks only "behind?" reports it as a pass.
    write(
        &root,
        ".pre-commit-config.yaml",
        &format!("repos:\n  - repo: {url}\n    rev: v9.9.9\n    hooks:\n      - id: x\n"),
    );
    let output = guard(&root, &["--stage", "manual"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("names no tag"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_current_pin_passes() {
    let root = repository(
        "[rule.no-stale-hook-pins]\nbuiltin = \"no-stale-hook-pins\"\n\n[rule.no-stale-hook-pins.git]\nhooks = [\"pre-push\", \"manual\"]\n",
    );
    let upstream = root.join("upstream");
    std::fs::create_dir_all(&upstream).unwrap();
    support::git(&upstream, &["init", "-q", "-b", "main"]);
    support::git(&upstream, &["config", "user.name", "Test"]);
    support::git(&upstream, &["config", "user.email", "test@example.test"]);
    std::fs::write(upstream.join("a.txt"), "x\n").unwrap();
    support::git(&upstream, &["add", "-A"]);
    support::git(&upstream, &["commit", "-qm", "one", "--no-verify"]);
    support::git(&upstream, &["tag", "v1.0.0"]);

    let url = upstream.to_string_lossy().into_owned();
    write(
        &root,
        ".pre-commit-config.yaml",
        &format!("repos:\n  - repo: {url}\n    rev: v1.0.0\n    hooks:\n      - id: x\n"),
    );
    assert_eq!(code(&guard(&root, &["--stage", "manual"])), 0);
}

// ── what a runner tells a pre-push guard ─────────────────────────────
//
// git hands a pre-push hook its ref lines on stdin. pre-commit and prek
// consume that stdin themselves and export the same facts as environment
// variables instead, so a guard reading only stdin sees an empty push under
// the two most widely used runners -- and an empty push looked exactly like a
// push introducing nothing.

const IN_FILES: &str = r#"
[rule.prevent-unusual-unicode-in-files]
builtin = "prevent-unusual-unicode-in-files"

[rule.prevent-unusual-unicode-in-files.git]
hooks = ["pre-commit", "pre-merge-commit", "pre-push", "manual"]
"#;

const ZERO: &str = "0000000000000000000000000000000000000000";

fn head(root: &Path) -> String {
    let output = support::git_command(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// A guard that cannot see the push must say so, not scan something else.
#[test]
fn a_pre_push_told_nothing_refuses_rather_than_reading_the_working_tree() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_SOURCE")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    // 2, not 1 and not 0: this is could-not-look, which `explicit-unknown`
    // says must be a state of its own.
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("use_stdin"), "{}", stderr(&output));
}

/// The discriminating case, and the reason this is a correctness fix rather
/// than a convenience: the index holds a file the guard would refuse, and the
/// commit being pushed does not. Reading the runner's environment gives the
/// right answer; reading nothing gave a refusal about a tree nobody was
/// pushing.
#[test]
fn a_pre_push_reads_the_range_the_runner_exported_and_not_the_index() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    let pushed = head(&root);

    // Staged, never committed, and carrying a zero-width space.
    write(&root, "b.txt", "two\u{200b}\n");
    support::git(&root, &["add", "-A"]);

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env("PRE_COMMIT_REMOTE_NAME", "origin")
        .env("PRE_COMMIT_LOCAL_BRANCH", "main")
        .env("PRE_COMMIT_REMOTE_BRANCH", "refs/heads/main")
        .env("PRE_COMMIT_TO_REF", &pushed)
        .env("PRE_COMMIT_FROM_REF", ZERO)
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// pre-commit's older spellings. A repository pinned to an older pre-commit
/// exports these and nothing else, and a guard that knows only the new names
/// reads that push as empty -- the failure this whole module exists to delete,
/// reintroduced by a version number.
#[test]
fn the_older_pre_commit_variable_names_are_read_too() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    let pushed = head(&root);

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_FROM_REF")
        .env("PRE_COMMIT_SOURCE", &pushed)
        .env("PRE_COMMIT_ORIGIN", ZERO)
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// git's own channel still wins, and still parses. A flag or a ref line typed
/// by a person is a reproduction of one invocation, and a stale environment
/// variable silently replacing it is not one.
#[test]
fn ref_lines_on_stdin_are_still_read_and_still_win() {
    use std::io::Write;

    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\u{200b}\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    let pushed = head(&root);

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        // The environment names a commit with nothing wrong with it; stdin
        // names the one actually being pushed.
        .env("PRE_COMMIT_TO_REF", ZERO)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "refs/heads/main {pushed} refs/heads/main {ZERO}"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("prevent-unusual-unicode-in-files"),
        "{}",
        stderr(&output)
    );
}

/// The first push to a remote with no refs at all.
///
/// pre-commit names both branches here and exports NEITHER sha, because the
/// pair it publishes is a range and there is no ancestor on the remote to start
/// one from. Requiring the sha read that as "no push" -- so the one push that
/// introduces a repository's entire history was the one push nothing scanned.
#[test]
fn a_first_push_names_a_branch_and_no_shas_and_is_still_read() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\u{200b}\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    let output = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_SOURCE")
        .env_remove("PRE_COMMIT_FROM_REF")
        .env_remove("PRE_COMMIT_ORIGIN")
        .env("PRE_COMMIT_REMOTE_NAME", "origin")
        .env("PRE_COMMIT_LOCAL_BRANCH", "refs/heads/main")
        .env("PRE_COMMIT_REMOTE_BRANCH", "refs/heads/main")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("prevent-unusual-unicode-in-files"),
        "{}",
        stderr(&output)
    );
}

/// A remote sha this clone does not have is not an empty range.
///
/// The discriminating file is one that a pushed commit ADDS and a later pushed
/// commit DELETES: it is on the remote permanently and in no tip tree, so the
/// range half of the scope is the only thing that reads it. `^<sha>` fails on
/// an object the clone does not hold, and that failure used to be read as "this
/// push introduces nothing" -- so the guard printed `1 guard(s) passed` over a
/// zero-width space it never opened. Anyone else pushing since the last fetch
/// produces this state, as do a rewritten upstream ref and a shallow clone.
#[test]
fn a_remote_sha_this_clone_does_not_have_is_not_an_empty_push() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "clean\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "base", "--no-verify"]);
    write(&root, "bad.txt", "zero\u{200b}width\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "add", "--no-verify"]);
    support::git(&root, &["rm", "-q", "bad.txt"]);
    support::git(&root, &["commit", "-qm", "remove", "--no-verify"]);

    let local = head(&root);
    let unknown = "1111111111111111111111111111111111111111";
    let line = format!("refs/heads/main {local} refs/heads/main {unknown}\n");

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push", "--remote", "origin"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("bad.txt"), "{}", stderr(&output));
}

fn pre_push(root: &Path, remote: &str, line: &str) -> Output {
    use std::io::Write;

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push", "--remote", remote])
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(line.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// What another remote already holds is still new to the one being pushed to.
///
/// A new branch has no remote sha to anchor on, and the range used to be
/// `<tip> --not --remotes`: every remote's tracking refs subtracted. History
/// already on a private `origin` then left the range of a first push to a
/// public remote, and a file one commit added and the next deleted -- in no tip
/// tree, so the range is its only reader -- was published with the guard green.
#[test]
fn history_on_another_remote_is_still_read_for_the_remote_being_pushed_to() {
    let root = repository(IN_FILES);
    write(&root, "a.txt", "clean\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "base", "--no-verify"]);
    write(&root, "bad.txt", "zero\u{200b}width\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "add", "--no-verify"]);
    support::git(&root, &["rm", "-q", "bad.txt"]);
    support::git(&root, &["commit", "-qm", "remove", "--no-verify"]);
    let local = head(&root);
    support::git(&root, &["update-ref", "refs/remotes/origin/main", &local]);
    let line = format!("refs/heads/main {local} refs/heads/feature {ZERO}\n");

    let elsewhere = pre_push(&root, "public", &line);
    assert_eq!(code(&elsewhere), 1, "{}", stderr(&elsewhere));
    assert!(
        stderr(&elsewhere).contains("bad.txt"),
        "{}",
        stderr(&elsewhere)
    );

    // The remote that holds it is not being sent it again.
    let same = pre_push(&root, "origin", &line);
    assert_eq!(code(&same), 0, "{}", stderr(&same));
}

const AI_AUTHOR_AT_PUSH: &str = r#"
[rule.prevent-ai-author]
builtin = "prevent-ai-author"

[rule.prevent-ai-author.git]
hooks = ["commit-msg", "pre-push"]
"#;

/// An annotated tag's message is published by the push and written under no
/// hook: `git tag -a` runs none, and `git log <tag>` lists the commits the tag
/// peels to, so the tag object's own text was read by nothing.
#[test]
fn an_annotated_tags_own_message_is_read_at_pre_push() {
    let root = repository(AI_AUTHOR_AT_PUSH);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "a clean subject", "--no-verify"]);
    support::git(
        &root,
        &[
            "tag",
            "-a",
            "v1",
            "-m",
            "Release\n\nCo-Authored-By: A <noreply@example.test>",
        ],
    );
    let output = support::git_command(&root)
        .args(["rev-parse", "refs/tags/v1"])
        .output()
        .unwrap();
    let tag = String::from_utf8_lossy(&output.stdout).trim().to_owned();

    let pushed = pre_push(
        &root,
        "origin",
        &format!("refs/tags/v1 {tag} refs/tags/v1 {ZERO}\n"),
    );
    assert_eq!(code(&pushed), 1, "{}", stderr(&pushed));
    assert!(stderr(&pushed).contains("tag "), "{}", stderr(&pushed));

    // A lightweight tag has no message of its own, and the commit's is clean.
    let commit = head(&root);
    let light = pre_push(
        &root,
        "origin",
        &format!("refs/tags/v2 {commit} refs/tags/v2 {ZERO}\n"),
    );
    assert_eq!(code(&light), 0, "{}", stderr(&light));
}

/// A named message file that is not there is not "nothing was forwarded".
///
/// The fallback reads `.git/COMMIT_EDITMSG` -- the PREVIOUS commit's message,
/// which is clean -- so the guard reported a pass over a file it never opened.
/// A typo, a relative `$1` resolved from the wrong directory, or an unset
/// variable in a wrapper all produce it.
#[test]
fn a_named_message_file_that_is_missing_is_not_a_pass() {
    let root = repository(AI_AUTHOR);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "a clean subject", "--no-verify"]);

    let output = guard(
        &root,
        &["--stage", "commit-msg", "--message", "no-such-file.txt"],
    );

    // 2, not 0: could-not-look is its own state.
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no-such-file.txt"),
        "{}",
        stderr(&output)
    );
}

// --- the identity a commit is about to be stamped with ----------------------

const AUTHOR_MISMATCH: &str = r#"
[rule.prevent-author-mismatch]
builtin = "prevent-author-mismatch"

[rule.prevent-author-mismatch.git]
hooks = ["pre-commit"]
"#;

/// The guard reads the GLOBAL identity, so a test has to own one.
///
/// `GIT_CONFIG_GLOBAL` is what git itself offers for this, and it reaches the
/// binary's own `git config --global` through the environment it inherits --
/// which is the same path a developer's real `~/.gitconfig` takes. Writing the
/// fixture anywhere else would test a lookup nothing performs.
///
/// The `GIT_AUTHOR_*` and `GIT_COMMITTER_*` pairs are cleared for the same
/// reason, from the other side. `git var GIT_AUTHOR_IDENT` reads the
/// environment BEFORE the repository's config, and git sets both pairs for
/// every hook it runs -- so this suite, run from a commit hook, asked the
/// binary about whoever was committing and got their identity back instead of
/// the fixture's. It failed under the hook and passed under `cargo test`, which
/// is the shape of a test that does not own its inputs.
fn guard_under_global(root: &Path, args: &[&str], global: &str) -> Output {
    guard_under_global_as(root, args, global, &[])
}

/// The same, with an identity set in the environment after it is cleared --
/// which is how git hands a hook the identity `GIT_AUTHOR_*` and
/// `GIT_COMMITTER_*` asked for.
fn guard_under_global_as(
    root: &Path,
    args: &[&str],
    global: &str,
    identity: &[(&str, &str)],
) -> Output {
    let config = root.join("fixture.gitconfig");
    std::fs::write(&config, global).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .arg("guard")
        .args(args)
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env("GIT_CONFIG_GLOBAL", &config);
    for name in [
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
        "EMAIL",
    ] {
        command.env_remove(name);
    }
    for (name, value) in identity {
        command.env(name, value);
    }
    command.output().unwrap()
}

#[test]
fn a_repository_identity_that_is_not_the_global_one_is_refused() {
    // The case the guard exists for: a tree whose local `user.email` is not the
    // one the author publishes under, so the commit lands attributed to nobody
    // they recognise -- and a forge keys attribution on the address, so it is
    // the half that decides.
    let root = repository(AUTHOR_MISMATCH);
    let output = guard_under_global(
        &root,
        &["--stage", "pre-commit"],
        "[user]\n\tname = Real Name\n\temail = real@example.test\n",
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("does not match your global one"), "{text}");
    // Both roles are named, and the local identity is quoted back rather than
    // described -- the reader has to be able to see which of the two is wrong.
    assert!(text.contains("author: Test <test@example.test>"), "{text}");
    assert!(
        text.contains("committer: Test <test@example.test>"),
        "{text}"
    );
    // And the remedy is the command, with the expected values already in it.
    assert!(
        text.contains("git config user.email \"real@example.test\""),
        "{text}"
    );
    assert!(
        text.contains("git config user.name  \"Real Name\""),
        "{text}"
    );
}

#[test]
fn the_identity_that_matches_the_global_one_passes() {
    let root = repository(AUTHOR_MISMATCH);
    let output = guard_under_global(
        &root,
        &["--stage", "pre-commit"],
        "[user]\n\tname = Test\n\temail = test@example.test\n",
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

const AUTHOR_MISMATCH_AT_MERGE: &str = r#"
[rule.prevent-author-mismatch]
builtin = "prevent-author-mismatch"

[rule.prevent-author-mismatch.git]
hooks = ["pre-commit", "pre-merge-commit"]
"#;

/// The identity an App's bot commits under, which is what an agent holding
/// that App's token reaches for.
const BOT: [(&str, &str); 4] = [
    ("GIT_AUTHOR_NAME", "bot[bot]"),
    ("GIT_AUTHOR_EMAIL", "1+bot[bot]@users.noreply.github.com"),
    ("GIT_COMMITTER_NAME", "bot[bot]"),
    ("GIT_COMMITTER_EMAIL", "1+bot[bot]@users.noreply.github.com"),
];

#[test]
fn a_merge_commit_identity_that_is_not_the_global_one_is_refused() {
    // A merge that needs no hand records its own commit and runs
    // `pre-merge-commit`, never `pre-commit`, so this is the only moment its
    // identity can be read before it is stamped.
    let root = repository(AUTHOR_MISMATCH_AT_MERGE);
    let output = guard_under_global_as(
        &root,
        &["--stage", "pre-merge-commit"],
        "[user]\n\tname = Test\n\temail = test@example.test\n",
        &BOT,
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("does not match your global one"), "{text}");
    assert!(
        text.contains("author: bot[bot] <1+bot[bot]@users.noreply.github.com>"),
        "{text}"
    );
    assert!(
        text.contains("committer: bot[bot] <1+bot[bot]@users.noreply.github.com>"),
        "{text}"
    );
}

#[test]
fn a_merge_commit_under_the_global_identity_passes() {
    let root = repository(AUTHOR_MISMATCH_AT_MERGE);
    let output = guard_under_global(
        &root,
        &["--stage", "pre-merge-commit"],
        "[user]\n\tname = Test\n\temail = test@example.test\n",
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    // Ran and passed, not "nothing registered at this stage".
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.contains("1 guard(s) passed at pre-merge-commit"),
        "{said}"
    );
}

#[test]
fn a_global_identity_with_no_name_compares_only_the_address() {
    // Half a configured identity is enforced as half. Comparing an empty
    // expectation against whatever git resolved would refuse every commit in
    // every repository, and offer `git config user.name ""` as the remedy --
    // which git does not accept either.
    let root = repository(AUTHOR_MISMATCH);
    let matching = guard_under_global(
        &root,
        &["--stage", "pre-commit"],
        "[user]\n\temail = test@example.test\n",
    );
    assert_eq!(code(&matching), 0, "{}", stderr(&matching));

    let wrong = guard_under_global(
        &root,
        &["--stage", "pre-commit"],
        "[user]\n\temail = other@example.test\n",
    );
    assert_eq!(code(&wrong), 1, "{}", stderr(&wrong));
    let text = stderr(&wrong);
    assert!(text.contains("only the address"), "{text}");
    // The remedy names the address and nothing else, because a name was never
    // declared to hold the commit to.
    assert!(!text.contains("git config user.name"), "{text}");
}

#[test]
fn no_global_identity_at_all_says_the_guard_did_not_run() {
    // The fail-open, said out loud. A container or an agent that ran `git init`
    // has no global identity to compare against, which is the very scenario the
    // guard names -- so it reports that it declined rather than passing in a
    // way indistinguishable from a checked, matching identity.
    let root = repository(AUTHOR_MISMATCH);
    let output = guard_under_global(&root, &["--stage", "pre-commit"], "");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no global `user.email` is configured"),
        "{}",
        stderr(&output)
    );
}

// ── the staged name scan: where a finding says it is ─────────────────

/// A declared private owner needs no network and cannot be contradicted by one,
/// which is what lets these judge a real refusal without asking a forge.
const STAGED_NAMES: &str = r#"
[rule.no-private-repo-names-staged]
builtin = "no-private-repo-names-staged"
visibility = "public"
private_owners = ["acme-private"]

[rule.no-private-repo-names-staged.git]
hooks = ["pre-commit"]
"#;

#[test]
fn a_staged_finding_names_the_line_the_name_arrived_on() {
    // The file alone leaves a reader searching a file they did not write for a
    // name they have not seen -- and the sibling guard over the same text has
    // named `path:line:column` since it was written.
    let root = repository(STAGED_NAMES);
    write(
        &root,
        "docs/note.md",
        "one\ntwo\nwe hit this in acme-private/secret\nfour\n",
    );
    support::git(&root, &["add", "docs/note.md"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("docs/note.md:3"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_added_line_that_looks_like_a_diff_header_is_still_read() {
    // Every added line is spelled with ONE leading `+`, so a line whose own
    // first two characters are `++` reaches the reader as `+++...` -- exactly
    // like the `+++ b/path` header. The reader excepted `+++` to skip that
    // header and skipped the content with it, so a name written after `++` in a
    // changelog or a diff quoted in a document was never looked at, and the
    // guard exited 0 over it.
    let root = repository(STAGED_NAMES);
    write(
        &root,
        "CHANGELOG.md",
        "notes\n++ ported from acme-private/secret\n",
    );
    support::git(&root, &["add", "CHANGELOG.md"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("CHANGELOG.md:2"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_one_line_hunk_in_a_file_that_was_already_there_is_numbered() {
    // `-U0` spells a one-line change `@@ -7 +7 @@`, with no count and no comma
    // anywhere in it, and every hunk this guard reads is asked for that way. The
    // number also has to come from the hunk rather than from counting the diff:
    // the name below is on line 7 of the file and on the sixth line of the diff.
    let root = repository(STAGED_NAMES);
    write(&root, "notes.md", "a\nb\nc\nd\ne\nf\ng\nh\n");
    support::git(&root, &["add", "notes.md"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    write(
        &root,
        "notes.md",
        "a\nb\nc\nd\ne\nf\nsee acme-private/secret\nh\n",
    );
    support::git(&root, &["add", "notes.md"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("notes.md:7"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_diff_attribute_does_not_take_the_line_number_away() {
    // The second pass, which forces `--text` over a `diff` attribute, reads its
    // hunks through the same reader as the first. It used to hand back one blob
    // per file, so the half of the scan that exists FOR a suppressed diff was
    // also the half whose findings said least about where they were.
    let root = repository(STAGED_NAMES);
    write(&root, ".gitattributes", "* -diff\n");
    support::git(&root, &["add", ".gitattributes"]);
    support::git(&root, &["commit", "-qm", "attributes", "--no-verify"]);

    write(
        &root,
        "docs/note.md",
        "one\ntwo\nwe hit this in acme-private/secret\n",
    );
    support::git(&root, &["add", "docs/note.md"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("docs/note.md:3"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_personal_textconv_cannot_blind_the_listing_the_scan_starts_from() {
    // The twin of the external-diff case, one call earlier: the path listing and
    // the numstat verdict decide WHICH files the reader is ever pointed at, so a
    // diff driver that reached them would take a file out of the scan before the
    // flags on the patch call could matter.
    let root = repository(STAGED_NAMES);
    support::git(&root, &["config", "diff.external", "true"]);
    support::git(&root, &["config", "diff.render.textconv", "true"]);
    write(&root, ".gitattributes", "* diff=render\n");
    write(
        &root,
        "docs/note.md",
        "one\nwe hit this in acme-private/secret\n",
    );
    support::git(&root, &["add", "-A"]);

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("docs/note.md:2"),
        "{}",
        stderr(&output)
    );
}

/// A push that only DELETES refs carries no content, and that is an answer.
///
/// `git push origin :refs/tags/v1` sends one ref line whose local ref is the
/// literal `(delete)` and whose local sha is forty zeroes. No blob reaches the
/// remote, so there is nothing for a content rule to have an opinion about.
///
/// Until this test the emptiness was counted in BLOBS rather than in lines, so
/// a deletion was indistinguishable from stdin nobody could parse and the guard
/// exited 2 -- "could not look" -- at the one push where it could look perfectly
/// well and there was simply nothing there. With `core.hooksPath` routing git at
/// a hook that calls this binary, that made deleting a remote ref impossible:
/// no rule id in the output, so nothing for `UPHOLD_ALLOW` to name, and no way
/// through but `--no-verify` or the forge's own API.
#[test]
fn a_push_that_only_deletes_refs_has_nothing_to_scan_and_says_so() {
    use std::io::Write;

    let root = repository(IN_FILES);
    // The tree holds a zero-width space, so a guard that fell through to the
    // working tree here would refuse. Passing means it read the push instead.
    write(&root, "a.txt", "one\u{200b}\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    let deleted = head(&root);

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_SOURCE")
        .env_remove("PRE_COMMIT_FROM_REF")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "(delete) {ZERO} refs/tags/v0.1.1 {deleted}"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A deletion beside a real ref still scans the real one.
///
/// The fix counts understood lines rather than blobs, and the way to get that
/// wrong in the other direction is to let one deletion excuse the whole push.
#[test]
fn a_deletion_beside_a_real_ref_still_scans_the_real_ref() {
    use std::io::Write;

    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\u{200b}\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);
    let pushed = head(&root);

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_SOURCE")
        .env_remove("PRE_COMMIT_FROM_REF")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "(delete) {ZERO} refs/tags/v0.1.1 {pushed}\nrefs/heads/main {pushed} refs/heads/main {ZERO}"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("prevent-unusual-unicode-in-files"),
        "{}",
        stderr(&output)
    );
}

/// Stdin that nobody could parse still refuses, which is the half being kept.
///
/// The check this change rewrote exists so that a ref line in a shape this
/// binary does not understand cannot fall through to the index and be reported
/// on as though it were the push. Counting understood lines has to preserve
/// that, or the fix for the deletion case is a hole.
#[test]
fn stdin_that_parses_as_no_ref_line_at_all_still_refuses() {
    use std::io::Write;

    let root = repository(IN_FILES);
    write(&root, "a.txt", "one\u{200b}\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "pre-push"])
        .current_dir(&root)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("PRE_COMMIT_TO_REF")
        .env_remove("PRE_COMMIT_SOURCE")
        .env_remove("PRE_COMMIT_FROM_REF")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Fewer than the four fields git sends. A line WITH four is taken as a ref
    // line whatever the words are: `not a ref line` gets as far as
    // `git ls-tree a` and refuses there instead. That is still exit 2 and still
    // fail-closed, but it is a different sentence, and this test is about the
    // one the rewritten check owns.
    writeln!(child.stdin.as_mut().unwrap(), "garbage").unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no ref line could be read from stdin"),
        "{}",
        stderr(&output)
    );
}

// ── the two merge guards ─────────────────────────────────────────────
//
// `no-merge-commit` refuses the COMMIT that would finish a merge somebody
// started; `no-local-merge` refuses the merge itself, one hook earlier. They
// are two rules rather than one because git offers two moments and a repository
// may want either, and each has to be refused where it happens: a merge stopped
// at `pre-merge-commit` leaves no MERGE_HEAD for the other to find.

const MERGE_COMMIT: &str = r#"
[rule.no-merge-commit]
builtin = "no-merge-commit"

[rule.no-merge-commit.git]
hooks = ["pre-commit", "pre-merge-commit"]
"#;

const LOCAL_MERGE: &str = r#"
[rule.no-local-merge]
builtin = "no-local-merge"

[rule.no-local-merge.git]
hooks = ["pre-merge-commit"]
"#;

/// A real merge in progress, which is the half a `SQUASH_MSG` cannot stand in
/// for.
///
/// `git merge --no-commit` is the state the guard exists for: git has written
/// `MERGE_HEAD`, resolved the tree, and stopped -- so the next `git commit` is
/// the one that records a merge nobody reviewed, and `pre-commit` is the last
/// moment anything runs before it does. The two branches touch different files
/// on purpose: a conflicted merge is refused by git itself and would test git
/// rather than this guard.
#[test]
fn a_merge_git_has_prepared_but_not_recorded_is_refused_at_the_commit() {
    let root = repository(MERGE_COMMIT);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    support::git(&root, &["checkout", "-q", "-b", "topic"]);
    write(&root, "b.txt", "two\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "two", "--no-verify"]);

    support::git(&root, &["checkout", "-q", "main"]);
    write(&root, "c.txt", "three\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "three", "--no-verify"]);
    // Nothing is recorded yet, so the guard is asked at the moment a person
    // would type `git commit`.
    support::git(&root, &["merge", "-q", "--no-commit", "--no-ff", "topic"]);
    assert!(root.join(".git/MERGE_HEAD").is_file());

    let output = guard(&root, &["--stage", "pre-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("A merge is in progress"), "{text}");
    // The way out is the point: a refusal that leaves the tree half-merged and
    // says nothing about it is one somebody escapes with `--no-verify`.
    assert!(text.contains("git merge --abort"), "{text}");
}

/// The unconditional refusal, and the reason it is unconditional.
///
/// `no-local-merge` runs at `pre-merge-commit`, which git runs only when it is
/// about to record a merge commit -- so reaching this guard at all IS the
/// violation, and there is no state of the tree that makes it a pass. A version
/// that looked for something first would pass every merge whose evidence it
/// could not find.
#[test]
fn the_merge_itself_is_refused_at_pre_merge_commit_whatever_the_tree_holds() {
    let root = repository(LOCAL_MERGE);
    write(&root, "a.txt", "one\n");
    support::git(&root, &["add", "-A"]);
    support::git(&root, &["commit", "-qm", "one", "--no-verify"]);

    let output = guard(&root, &["--stage", "pre-merge-commit"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("Local merges are disabled"), "{text}");
    // Named commands, because "use your forge" is advice and `gh pr merge` is
    // the next thing typed.
    assert!(text.contains("gh pr merge"), "{text}");

    // And it is scoped to that one moment. An ordinary commit is not a merge,
    // and a guard that refused every commit would be switched off within a day.
    assert_eq!(code(&guard(&root, &["--stage", "pre-commit"])), 0);
}

// ── the falsifier with nothing to ask about ──────────────────────────
//
// `no-stale-visibility` disproves a declaration by asking the forge. Each case
// here stops before the forge is reached, and every one of them is exit 2: the
// declaration was not checked, and an unchecked claim has never been a claim
// that passed. None of these runs `gh`, which is what makes them the cases a
// suite can assert on with no network and no stub.

/// The rule's own `visibility` is a declaration, and the rule reads it.
///
/// It is the field `parameters()` lists for this built-in, so a policy can pin
/// the claim on the rule instead of at the top of the file -- and if it were
/// ignored the run would refuse for the wrong reason, saying nothing declares a
/// visibility while the rule in front of it does.
///
/// The repository has no `origin`, which is the second half: no remote is no
/// name to ask about, so the declared privacy was checked against nothing.
#[test]
fn a_visibility_declared_on_the_rule_is_read_and_a_missing_origin_is_not_a_pass() {
    let root = repository(
        "[rule.no-stale-visibility]\nbuiltin = \"no-stale-visibility\"\nvisibility = \"private\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"manual\"]\n",
    );

    let output = guard(&root, &["--stage", "manual"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("has no `origin` remote"), "{text}");
    // Quoted back, which is how a reader sees that the rule's own field was the
    // claim under test rather than a policy-level one that is not there.
    assert!(text.contains("\"private\""), "{text}");
    assert!(text.contains("UPHOLD_ALLOW=no-stale-visibility"), "{text}");
}

/// A word that is not a visibility is refused rather than read as public.
///
/// A policy-level `visibility` is held to the three spellings at load. The
/// rule's own field is not -- nothing validates it before a guard reads it --
/// so this is the only place a typo there is caught. Reading an unrecognised
/// word as "not private" would exit 0 on the sentence "there is no claim of
/// privacy to disprove", which is a check reporting a pass over a claim it did
/// not understand.
#[test]
fn a_misspelt_visibility_on_the_rule_is_refused_and_not_taken_for_public() {
    let root = repository(
        "[rule.no-stale-visibility]\nbuiltin = \"no-stale-visibility\"\n\
         visibility = \"privateish\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"manual\"]\n",
    );

    let output = guard(&root, &["--stage", "manual"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("is not a visibility"),
        "{}",
        stderr(&output)
    );
}

/// An origin that is not a forge name leaves the claim unchecked.
///
/// A filesystem remote -- `git remote add origin mirror.git`, a clone of a bare
/// repository beside this one -- has no owner and no repository in it, so there
/// is no question to put to the forge. The tempting reading is that a
/// repository with no forge name cannot be public, and it is wrong twice: the
/// remote says nothing about where else this history is published, and the
/// declaration this rule exists to falsify is untouched by it.
#[test]
fn an_origin_with_no_owner_and_repository_in_it_is_not_a_checked_claim() {
    let root = repository(
        "visibility = \"private\"\n\n[rule.no-stale-visibility]\n\
         builtin = \"no-stale-visibility\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"manual\"]\n",
    );
    support::git(&root, &["remote", "add", "origin", "mirror.git"]);

    let output = guard(&root, &["--stage", "manual"]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("mirror.git"), "{text}");
    assert!(text.contains("Could not look is not a pass"), "{text}");
}

// The two cases that DO reach a forge, through the fixture's own `gh`. Both are
// exit 2 and both leave the declaration unchecked -- the verdict was never the
// question. What is asserted here is that they do not say the same thing: for a
// while they did, and an account four minutes into a rate limit was handed a
// paragraph about what a 404 means.

/// A `gh` that is over its budget, and a `rate_limit` endpoint that says when.
///
/// The reset is built at call time because the message counts forward from now.
/// GitHub exempts `rate_limit` from the limit it reports, which is what makes
/// asking it in reply to a 403 something other than digging.
fn gh_is_rate_limited(root: &Path, resets_in_seconds: u64) {
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + resets_in_seconds;
    gh_says(
        root,
        &format!(
            "case \"$*\" in\n\
             'api rate_limit --jq .rate.reset') echo {reset} ;;\n\
             *) echo 'gh: API rate limit exceeded for user ID 1. (HTTP 403)' >&2; exit 1 ;;\n\
             esac\n"
        ),
    );
}

#[test]
fn a_rate_limited_forge_is_not_reported_as_a_repository_that_is_not_there() {
    let root = repository(
        "visibility = \"private\"\n\n[rule.no-stale-visibility]\n\
         builtin = \"no-stale-visibility\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"pre-push\"]\n",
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
    gh_is_rate_limited(&root, 15 * 60);

    let output = push_guard(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("rate-limiting this client"), "{text}");
    // Counted forward and rounded up, so the reader is told how long to wait
    // rather than left to compare two epochs.
    assert!(text.contains("resets in about 15 minutes"), "{text}");
    // The wording that used to be printed here, and the reason this test exists.
    assert!(!text.contains("A 404 is a private repository"), "{text}");
    assert!(text.contains("UPHOLD_ALLOW=no-stale-visibility"), "{text}");
}

#[test]
fn a_forge_that_will_show_no_such_repository_still_gets_the_404_reading() {
    // The other half: splitting the arms must not cost the case the original
    // wording was right for. A 404 over a repository declared private is the
    // ordinary answer to an unauthenticated request, and saying so is the whole
    // value of the paragraph.
    let root = repository(
        "visibility = \"private\"\n\n[rule.no-stale-visibility]\n\
         builtin = \"no-stale-visibility\"\n\n\
         [rule.no-stale-visibility.git]\nhooks = [\"pre-push\"]\n",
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
    gh_says(&root, "echo 'gh: Not Found (HTTP 404)' >&2\nexit 1\n");

    let output = push_guard(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("A 404 is a private repository"), "{text}");
    assert!(!text.contains("rate-limiting"), "{text}");
}

// ── where a push is allowed to go ────────────────────────────────────

/// A pre-push guard told nothing but its flags.
///
/// `runner::push` falls back to the variables pre-commit and prek export, and
/// this suite is run from a hook often enough that an inherited
/// `PRE_COMMIT_REMOTE_NAME` would answer for a fixture that deliberately says
/// nothing about its destination -- which is the one input these tests vary.
///
/// The fixture's own `stub-bin` goes in front of PATH, so a test that wrote a
/// `gh` there is answered by it. `prevent-public-push` asks the forge about a
/// destination its allow-list has already refused, and a test that let the
/// machine's own `gh` answer that would be a test whose result depends on who
/// is logged in on it.
fn push_guard(root: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_uphold"));
    command
        .args(["guard", "--stage", "pre-push"])
        .args(args)
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .env(
            "PATH",
            format!(
                "{}:{}",
                root.join("stub-bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdin(Stdio::null());
    for name in [
        "PRE_COMMIT_REMOTE_NAME",
        "PRE_COMMIT_REMOTE_URL",
        "PRE_COMMIT_LOCAL_BRANCH",
        "PRE_COMMIT_REMOTE_BRANCH",
        "PRE_COMMIT_TO_REF",
        "PRE_COMMIT_FROM_REF",
        "PRE_COMMIT_SOURCE",
        "PRE_COMMIT_ORIGIN",
    ] {
        command.env_remove(name);
    }
    command.output().unwrap()
}

/// A `gh` that answers both ownership questions with a no.
///
/// The destination guard asks the forge only about a destination the allow-list
/// has already refused, and a forge that cannot be asked is exit 2 rather than
/// a refusal. So a test whose subject is the allow-list's own answer says what
/// the forge said: a login that is not the destination's owner, and a token
/// that does not administer it.
const GH_SAYS_NO: &str = "case \"$*\" in\n\
                          'api user --jq .login') echo not-the-owner ;;\n\
                          'api repos/'*' --jq .permissions.admin') echo false ;;\n\
                          *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
                          esac\n";

/// Put a `gh` this test wrote where [`push_guard`] will find it first.
fn gh_says(root: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = root.join("stub-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let gh = bin.join("gh");
    std::fs::write(&gh, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
}

const PINNED_PUSH: &str = r#"
[rule.prevent-public-push]
builtin = "prevent-public-push"
owner = "acme"

[rule.prevent-public-push.git]
hooks = ["pre-push"]
"#;

/// A destination nobody could read is not an allowed destination.
///
/// No flag, no runner variable, no `origin`: there is no name to compare
/// against the allow-list. The fail-open reading is that an unknown destination
/// is not on the deny-list either, and it inverts the guard -- the push that
/// tells it least would be the push it permits.
#[test]
fn a_push_whose_destination_cannot_be_read_is_refused() {
    let root = repository(PINNED_PUSH);

    let output = push_guard(&root, &[]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("could not work out where this push is going"),
        "{}",
        stderr(&output)
    );
}

/// The remote NAMED is the remote resolved, and `origin` is not a synonym.
///
/// `git push upstream` hands the hook the name `upstream`, and the fork it
/// points at is exactly the public repository this guard exists to catch a push
/// to. Resolving `origin` instead reads the URL of the remote nobody is pushing
/// to, and answers about it: here that answer is the pinned owner, so the guard
/// would exit 0 over a push to somebody else's fork.
#[test]
fn the_remote_named_on_the_command_line_is_the_one_resolved() {
    let root = repository(PINNED_PUSH);
    // A forge that says no, so the refusal below is the remote that was read.
    gh_says(&root, GH_SAYS_NO);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );
    support::git(
        &root,
        &[
            "remote",
            "add",
            "upstream",
            "https://github.com/someone-else/thing.git",
        ],
    );

    let output = push_guard(&root, &["--remote", "upstream"]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("someone-else/thing"),
        "{}",
        stderr(&output)
    );

    // The other name through the same path, so that the refusal above is the
    // name being read rather than the lookup failing and refusing everything.
    let output = push_guard(&root, &["--remote", "origin"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A workspace that never said who it is refuses rather than judging nothing.
///
/// No `owner` on the rule, none in the policy, and no `origin` to derive one
/// from: the allow-list is empty, so every destination is off it. The refusal
/// says that is why, because "not on the allow-list" over an allow-list that
/// was never built sends the reader looking for a list to add themselves to.
#[test]
fn a_push_from_a_workspace_with_no_owner_anywhere_says_it_had_nothing_to_judge_against() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\n\
         [rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    gh_says(&root, GH_SAYS_NO);

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("nothing to judge against"), "{text}");
    assert!(text.contains("someone-else/thing"), "{text}");
}

/// The finer grant, and the note it deliberately does not print.
///
/// `allowed_repos` admits one repository under an owner the workspace is not,
/// which is what an owner-wide allowance cannot express. The derived-owner note
/// is scoped to `!pinned && !by_repo` on purpose: this push was decided by a
/// written list whatever `origin` says, so a warning about origin here would be
/// a line on every push to a permitted mirror, and a line on every push is a
/// line nobody reads by the time it matters.
#[test]
fn an_allowed_repo_admits_one_repository_without_the_derived_owner_note() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\
         allowed_repos = [\"someone-else/thing\"]\n\n\
         [rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    // For the sibling at the end, which the written list does not admit.
    gh_says(&root, GH_SAYS_NO);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("DERIVED FROM ORIGIN"),
        "{}",
        stderr(&output)
    );

    // The grant is that one repository and not that owner: a sibling under the
    // same owner is a different repository, and an allow-list that leaked to
    // the owner would be the blunt unit this field exists to avoid.
    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/other.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

/// A written `allowed_owners` is the list the destination is judged against.
///
/// The derived owner is the fallback for a repository that wrote nothing down,
/// so a rule that names its owners is answered from the names it wrote rather
/// than from `origin`. The discriminating half is the second push: a list that
/// admitted its one entry and everything else would be an allow-list only in
/// name.
#[test]
fn a_written_allowed_owners_admits_its_own_and_refuses_the_rest() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\
         allowed_owners = [\"friendly-org\"]\n\n\
         [rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    // For the second push, which the written list does not admit.
    gh_says(&root, GH_SAYS_NO);
    support::git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    );

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/friendly-org/thing.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("someone-else/thing"),
        "{}",
        stderr(&output)
    );
}

/// A written `allowed_owners` adds to the PINNED owner instead of replacing it.
///
/// The pin is who this repository is, and naming a fork it also pushes to does
/// not stop it being that. Replacing the pin refused `acme/widget` -- the
/// workspace's own repository -- under a refusal whose next line still read
/// "This workspace is pinned to acme": a decision and an explanation that
/// disagreed, and only one of them could be right.
///
/// All three destinations are asserted because either half alone is passed by a
/// wrong guard: the pinned owner alone is the replacing version's bug, the two
/// permitted pushes alone are also an allow-all.
#[test]
fn allowed_owners_joins_the_pinned_owner_rather_than_replacing_it() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\
         owner = \"acme\"\nallowed_owners = [\"friend\"]\n\n\
         [rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    // For the third push, which neither the pin nor the list admits.
    gh_says(&root, GH_SAYS_NO);

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/acme/widget.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/friend/thing.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/other/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("other/thing"),
        "{}",
        stderr(&output)
    );
}

/// A destination the forge says the operator owns is not an unowned one.
///
/// The pin is the right first answer and stays first. What it could not express
/// is a public repository the operator owns under another name: a bundled rule
/// takes no parameter, so the workspace had no lever short of `UPHOLD_ALLOW`,
/// which switches the guard off rather than answering it. Ownership is a fact
/// the forge holds and a repointed remote cannot move.
#[test]
fn a_destination_the_forge_says_the_operator_owns_is_allowed() {
    let root = repository(PINNED_PUSH);

    // The login IS the destination's owner, and the case differs because
    // GitHub logins are case-insensitive.
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api user --jq .login') echo Someone-Else ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );
    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    // A different login, and a token that administers the repository. An
    // organisation the operator owns is not a login, so the second question is
    // the one that answers for most of them.
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api user --jq .login') echo not-the-owner ;;\n\
         'api repos/'*' --jq .permissions.admin') echo true ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );
    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// A forge that could not be asked is exit 2, not a pass and not a refusal.
///
/// The question was never put, and a check that did not happen has never been a
/// pass anywhere in this binary. The refusal's own text is still there, because
/// the allow-list did answer and its answer is the one the reader acts on.
#[test]
fn a_forge_that_could_not_be_asked_is_the_third_answer() {
    let root = repository(PINNED_PUSH);
    gh_says(
        &root,
        "echo 'gh: To get started with GitHub CLI, please run:  gh auth login' >&2\nexit 1\n",
    );

    let output = push_guard(
        &root,
        &["--remote-url", "https://github.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("is not on the allow-list"), "{text}");
    assert!(text.contains("The forge could not be asked"), "{text}");
    assert!(text.contains("gh auth login"), "{text}");
}

/// A destination on a host no client answers for keeps the answer it had.
///
/// There is no `gh` question to ask about a GitLab remote, and inventing one
/// would be this guard reporting a check it did not make. So the allow-list is
/// the whole answer there, exactly as it was before the forge was consulted at
/// all -- and no `gh` is spawned, which is what the stub asserts by failing the
/// test if it is.
#[test]
fn a_destination_on_a_host_with_no_client_is_judged_by_the_allow_list_alone() {
    let root = repository(PINNED_PUSH);
    gh_says(
        &root,
        "echo 'gh: this should never have been run' >&2\nexit 1\n",
    );

    let output = push_guard(
        &root,
        &["--remote-url", "https://gitlab.com/someone-else/thing.git"],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("someone-else/thing"), "{text}");
    assert!(!text.contains("The forge"), "{text}");
}

/// A GitHub Enterprise remote is not asked about on github.com.
///
/// `gh api` without `--hostname` answers about github.com, so a `gh` that
/// administers `github.com/someone-else/thing` would have passed a push to
/// `github.acme.com/someone-else/thing` -- a different forge's repository. The
/// stub says yes to everything, so only a guard that never asks it refuses.
#[test]
fn an_enterprise_remote_is_not_answered_for_by_github_com() {
    let root = repository(PINNED_PUSH);
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api user --jq .login') echo someone-else ;;\n\
         'api repos/'*' --jq .permissions.admin') echo true ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );

    for url in [
        "https://github.acme.com/someone-else/thing.git",
        "git@github.acme.com:someone-else/thing.git",
    ] {
        let output = push_guard(&root, &["--remote-url", url]);
        assert_eq!(code(&output), 1, "{url}: {}", stderr(&output));
        let text = stderr(&output);
        assert!(text.contains("someone-else/thing"), "{text}");
        assert!(!text.contains("The forge"), "{text}");
    }
}

#[test]
fn an_at_sign_after_a_query_or_fragment_does_not_make_github_com_the_host() {
    // git connects to evil.com: the `@` sits in the fragment or query, not in
    // the userinfo. Reading github.com out of it let a github.com administrator
    // of acme/widget push off the list to a stranger's host.
    let root = repository(PINNED_PUSH);
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api user --jq .login') echo someone-else ;;\n\
         'api repos/'*' --jq .permissions.admin') echo true ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );

    for url in [
        "https://evil.com#@github.com/acme/widget.git",
        "https://evil.com?@github.com/acme/widget.git",
    ] {
        let output = push_guard(&root, &["--remote-url", url]);
        assert_eq!(code(&output), 1, "{url}: {}", stderr(&output));
        let text = stderr(&output);
        assert!(!text.contains("The forge"), "{text}");
    }
}

/// A push to `url`, which git sends somewhere other than github.com, is
/// refused although a stub `gh` says the pusher administers github.com's
/// acme/widget.
fn refused_though_github_com_says_yes(url: &str) {
    let root = repository(PINNED_PUSH);
    gh_says(
        &root,
        "case \"$*\" in\n\
         'api user --jq .login') echo someone-else ;;\n\
         'api repos/'*' --jq .permissions.admin') echo true ;;\n\
         *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
         esac\n",
    );
    let output = push_guard(&root, &["--remote-url", url]);
    assert_eq!(code(&output), 1, "{url}: {}", stderr(&output));
    let text = stderr(&output);
    assert!(!text.contains("The forge"), "{text}");
}

#[test]
fn a_percent_encoded_authority_does_not_make_github_com_the_host() {
    // git url-decodes the authority before splitting it, so the user ends at
    // the `/` and ssh connects to evil.com.
    refused_though_github_com_says_yes("ssh://evil.com%2F@github.com/acme/widget.git");
}

#[test]
fn a_bracketed_scp_like_host_does_not_make_github_com_the_host() {
    // git strips the brackets and ssh connects to evil.com as user x.
    refused_though_github_com_says_yes("[github.com:x@evil.com]:acme/widget.git");
}

/// A `file://` url names no host, so no forge is asked about it.
///
/// git pushes `file://github.com/...` to a local path, so github.com's answer
/// about the repository its path names is an answer about somewhere else. The
/// allow-list alone judges it: an owner not on it is refused, and the `gh`
/// that would have said yes is never run.
#[test]
fn a_file_url_does_not_make_github_com_the_host() {
    let root = repository(PINNED_PUSH);
    let asked = root.join("gh-was-asked");
    gh_says(
        &root,
        &format!(
            "touch '{}'\n\
             case \"$*\" in\n\
             'api user --jq .login') echo someone-else ;;\n\
             'api repos/'*' --jq .permissions.admin') echo true ;;\n\
             *) echo \"gh: unexpected call: $*\" >&2; exit 1 ;;\n\
             esac\n",
            asked.display()
        ),
    );
    let url = "file://github.com/someone-else/thing.git";
    let output = push_guard(&root, &["--remote-url", url]);
    assert_eq!(code(&output), 1, "{url}: {}", stderr(&output));
    assert!(!asked.exists(), "gh was asked about {url}");
}

/// A `file://` url to a bare repository is read by its path, as the same path
/// spelled plainly is, so the allow-list admits it.
#[test]
fn a_file_url_to_an_allowed_bare_repository_passes() {
    let root = repository(
        "[rule.prevent-public-push]\nbuiltin = \"prevent-public-push\"\n\
         allowed_repos = [\"x/bare\"]\n\n\
         [rule.prevent-public-push.git]\nhooks = [\"pre-push\"]\n",
    );
    gh_says(&root, GH_SAYS_NO);
    let bare = root.join("x/bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    support::git(&bare, &["init", "-q", "--bare"]);

    for url in [
        format!("file://{}", bare.display()),
        bare.display().to_string(),
    ] {
        let output = push_guard(&root, &["--remote-url", &url]);
        assert_eq!(code(&output), 0, "{url}: {}", stderr(&output));
    }
}
