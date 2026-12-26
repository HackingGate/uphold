//! CLI-level tests for the shim handing a command to the uphold a repository
//! pins.
//!
//! A link named for a command is one file for the whole machine, and each
//! repository pins its own uphold. These ask which binary judges a command
//! where the two differ, and each case plants a stand-in for the pinned one
//! that records what it was handed.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SHIM: &str = r#"
[rule.no-published-markers]
message = "remove the marker"
exec = "uphold guard --text -"

[rule.no-published-markers.command]
before = ["faux"]

[[shim]]
command = "faux"
match = ["pr:create"]
text_flags = ["--body"]
scope = "always"
"#;

fn script(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// A repository with a policy, a hook configuration pinning this repository at
/// `rev`, the link in front of `faux`, the real `faux` behind it, and an
/// `uphold` on PATH that answers `--version` with `answers` and records
/// anything else it is handed.
fn repository(name: &str, policy: &str, rev: &str, answers: &str) -> PathBuf {
    let root = support::scratch(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();
    std::fs::write(
        root.join(".pre-commit-config.yaml"),
        format!(
            "repos:\n  - repo: {}\n    rev: {rev}\n    hooks:\n      - id: x\n",
            env!("CARGO_PKG_REPOSITORY")
        ),
    )
    .unwrap();
    std::fs::create_dir_all(root.join("front")).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), root.join("front/faux")).unwrap();
    script(
        &root.join("pinned/uphold"),
        &format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'uphold {answers}'; exit 0; fi\n\
             echo \"$* marker=$UPHOLD_SHIM_PINNED\" >> {}\nexit 7\n",
            root.join("handed.log").display()
        ),
    );
    script(
        &root.join("real/faux"),
        "#!/bin/sh\necho \"real faux: $*\"\n",
    );
    support::git(&root, &["init", "-q", "-b", "main"]);
    root
}

fn run(root: &Path, program: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let path = format!(
        "{}:{}:{}:/usr/bin:/bin",
        root.join("front").display(),
        root.join("pinned").display(),
        root.join("real").display()
    );
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(root)
        .env("PATH", path)
        .env_remove("UPHOLD_ALLOW")
        .env_remove("UPHOLD_SHIM_PINNED")
        .env_remove("UPHOLD_SHIM_INNER")
        .env_remove("UPHOLD_SHIM_HANDED");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn handed(root: &Path) -> Option<String> {
    std::fs::read_to_string(root.join("handed.log")).ok()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn report(output: &Output) -> String {
    format!(
        "{}{}",
        stdout(output),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The case the hand-off exists for: the repository pins another uphold, and
/// that uphold is on PATH.
#[test]
fn a_command_goes_to_the_pinned_uphold_where_the_repository_pins_another() {
    let root = repository("pinned-other", SHIM, "v0.0.1", "0.0.1");

    let output = run(&root, &root.join("front/faux"), &["status", "-x"], &[]);

    assert_eq!(
        output.status.code().unwrap(),
        7,
        "the exit is the pinned uphold's:\n{}",
        report(&output)
    );
    assert_eq!(
        handed(&root).unwrap(),
        "shim faux status -x marker=1\n",
        "by name, with the arguments as typed and the marker set"
    );
}

/// A policy naming a built-in this binary does not carry is a policy written
/// for a newer uphold. Before the hand-off this binary refused every command
/// there; the pinned one can read it.
#[test]
fn a_policy_this_binary_cannot_read_still_reaches_the_pinned_uphold() {
    let policy = format!("{SHIM}\n[rule.later]\nbuiltin = \"a-built-in-from-a-later-release\"\n");
    let root = repository("pinned-unreadable", &policy, "v0.0.1", "0.0.1");

    let output = run(&root, &root.join("front/faux"), &["status"], &[]);

    assert_eq!(output.status.code().unwrap(), 7, "{}", report(&output));
    assert_eq!(handed(&root).unwrap(), "shim faux status marker=1\n");
}

#[test]
fn a_repository_pinning_this_version_is_judged_by_this_binary() {
    let rev = concat!("v", env!("CARGO_PKG_VERSION"));
    let root = repository("pinned-same", SHIM, rev, env!("CARGO_PKG_VERSION"));

    let output = run(&root, &root.join("front/faux"), &["status"], &[]);

    assert_eq!(
        stdout(&output),
        "real faux: status\n",
        "{}",
        report(&output)
    );
    assert_eq!(handed(&root), None);
}

/// The `uphold` on PATH is asked its version first. One that is not the
/// pinned version is not the pinned uphold, whatever else it is.
#[test]
fn an_uphold_on_path_of_a_third_version_is_not_handed_the_command() {
    let root = repository("pinned-third", SHIM, "v0.0.1", "0.0.2");

    let output = run(&root, &root.join("front/faux"), &["status"], &[]);

    assert_eq!(
        stdout(&output),
        "real faux: status\n",
        "{}",
        report(&output)
    );
    assert_eq!(handed(&root), None);
}

/// The by-name entry refuses a command no shim declares, where a link lets
/// it run. So a command this policy declares no shim for is never handed off.
#[test]
fn a_command_no_shim_declares_runs_as_it_did() {
    let other = SHIM.replace("faux", "another");
    let root = repository("pinned-undeclared", &other, "v0.0.1", "0.0.1");

    let output = run(&root, &root.join("front/faux"), &["status"], &[]);

    assert_eq!(
        stdout(&output),
        "real faux: status\n",
        "{}",
        report(&output)
    );
    assert_eq!(handed(&root), None);
}

/// A command that was already handed off is not handed on, so two binaries
/// that each answer the other's version cannot pass it between them.
#[test]
fn a_command_already_handed_off_is_not_handed_on() {
    let root = repository("pinned-marked", SHIM, "v0.0.1", "0.0.1");

    let output = run(
        &root,
        &root.join("front/faux"),
        &["status"],
        &[("UPHOLD_SHIM_PINNED", "1")],
    );

    assert_eq!(
        stdout(&output),
        "real faux: status\n",
        "{}",
        report(&output)
    );
    assert_eq!(handed(&root), None);
}

/// Asked for by name, this binary is the one that was asked.
#[test]
fn a_shim_asked_for_by_name_is_this_binary() {
    let root = repository("pinned-by-name", SHIM, "v0.0.1", "0.0.1");

    let output = run(
        &root,
        Path::new(env!("CARGO_BIN_EXE_uphold")),
        &["shim", "faux", "status"],
        &[],
    );

    assert_eq!(
        stdout(&output),
        "real faux: status\n",
        "{}",
        report(&output)
    );
    assert_eq!(handed(&root), None);
}
