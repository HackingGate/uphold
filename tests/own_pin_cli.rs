//! CLI-level tests for `no-uphold-pin-mismatch`.
//!
//! Driven through the binary, because the binary's own version is the thing
//! compared and the exit code is the part a hook reads.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const POLICY: &str = r#"
[rule.no-uphold-pin-mismatch]
builtin = "no-uphold-pin-mismatch"

[rule.no-uphold-pin-mismatch.git]
hooks = ["pre-push", "manual"]
"#;

fn repository(name: &str, hook_config: &str) -> PathBuf {
    let root = support::scratch(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::write(root.join("policy/principles.toml"), POLICY).unwrap();
    std::fs::write(root.join(".pre-commit-config.yaml"), hook_config).unwrap();
    support::git(&root, &["init", "-q", "-b", "main"]);
    support::git(&root, &["config", "user.name", "Test"]);
    support::git(&root, &["config", "user.email", "test@example.test"]);
    root
}

fn pinning(repo: &str, rev: &str) -> String {
    format!("repos:\n  - repo: {repo}\n    rev: {rev}\n    hooks:\n      - id: x\n")
}

fn guard(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["guard", "--stage", "manual"])
        .current_dir(root)
        .env_remove("UPHOLD_ALLOW")
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn the_binary_passes_a_tree_that_pins_its_own_version() {
    let rev = concat!("v", env!("CARGO_PKG_VERSION"));
    let root = repository("own-pin-same", &pinning(env!("CARGO_PKG_REPOSITORY"), rev));

    let output = guard(&root);
    assert_eq!(output.status.code().unwrap(), 0, "{}", text(&output));
}

/// The case the guard exists for: a runner would build one uphold from this
/// pin while the one on PATH, this one, is another.
#[test]
fn the_binary_refuses_a_tree_that_pins_another_version() {
    let root = repository(
        "own-pin-other",
        &pinning(env!("CARGO_PKG_REPOSITORY"), "v0.0.1"),
    );

    let output = guard(&root);
    let report = text(&output);
    assert_eq!(output.status.code().unwrap(), 1, "{report}");
    assert!(report.contains("no-uphold-pin-mismatch"), "{report}");
    assert!(report.contains(env!("CARGO_PKG_VERSION")), "{report}");
    assert!(report.contains("`v0.0.1`"), "{report}");
}

/// A tree that declares the rule and pins no uphold has nothing to compare.
/// That is not the same answer as a pin that matched.
#[test]
fn a_tree_pinning_no_uphold_is_could_not_look_and_not_a_pass() {
    let root = repository(
        "own-pin-absent",
        &pinning("https://forge.test/someone/else", "v1.0.0"),
    );

    let output = guard(&root);
    let report = text(&output);
    assert_eq!(output.status.code().unwrap(), 2, "{report}");
    assert!(report.contains("Could not look is not a pass"), "{report}");
}
