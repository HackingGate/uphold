//! CLI-level tests for `uphold hooks --install`.
//!
//! The command writes the four guard-stage hook files into a tracked directory
//! and points `core.hooksPath` at it. What is being preserved is the
//! fail-closed shape: a foreign file is refused rather than replaced, a
//! foreign `core.hooksPath` is refused rather than repointed, and the written
//! pre-push refuses a push it could not check rather than passing it.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn repository() -> PathBuf {
    let root = support::scratch("hooks-install");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::write(
        root.join("policy/principles.toml"),
        "[rule.no-shouting]\nregexp = '^SHOUTING'\nmessage = \"quiet\"\nfiles.include = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".pre-commit-config.yaml"),
        "default_install_hook_types: [pre-commit, commit-msg, pre-merge-commit, pre-push]\nrepos: []\n",
    )
    .unwrap();
    support::git(&root, &["init", "-q", "-b", "main"]);
    root
}

/// A stub runner on PATH, so detection and the delegates have something real.
fn stub_runner(name: &str) -> PathBuf {
    let directory = support::scratch("hooks-install-runner");
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    std::fs::write(&path, "#!/bin/sh\necho \"runner ran: $*\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    directory
}

fn install(root: &Path, extra: &[&str], path_extra: &Path) -> Output {
    let mut path = path_extra.as_os_str().to_owned();
    path.push(":/usr/bin:/bin");
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["hooks", "--install"])
        .args(extra)
        .env("PATH", path)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn text(output: &Output) -> String {
    let mut all = String::from_utf8_lossy(&output.stdout).into_owned();
    all.push_str(&String::from_utf8_lossy(&output.stderr));
    all
}

fn hooks_path(root: &Path) -> String {
    let output = support::git_command(root)
        .args(["config", "--get", "core.hooksPath"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

#[test]
fn the_four_files_are_written_and_core_hookspath_points_at_them() {
    let root = repository();
    let stub = stub_runner("prek");

    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 0, "{}", text(&output));
    for stage in ["pre-commit", "commit-msg", "pre-merge-commit", "pre-push"] {
        let file = root.join(".githooks").join(stage);
        assert!(file.is_file(), "{stage} was not written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111, "{stage} is not executable");
        }
    }
    assert_eq!(hooks_path(&root), ".githooks");

    // A second run is a re-install, not an error.
    let again = install(&root, &[], &stub);
    assert_eq!(code(&again), 0, "{}", text(&again));
}

#[test]
fn a_file_somebody_else_wrote_is_refused_rather_than_replaced() {
    let root = repository();
    let stub = stub_runner("prek");
    std::fs::create_dir_all(root.join(".githooks")).unwrap();
    std::fs::write(root.join(".githooks/pre-push"), "#!/bin/sh\nexit 0\n").unwrap();

    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 2, "{}", text(&output));
    assert!(
        text(&output).contains("not this command's call"),
        "{}",
        text(&output)
    );
    // And the file is untouched.
    let kept = std::fs::read_to_string(root.join(".githooks/pre-push")).unwrap();
    assert_eq!(kept, "#!/bin/sh\nexit 0\n");
}

#[test]
fn a_foreign_core_hookspath_is_refused_rather_than_repointed() {
    let root = repository();
    let stub = stub_runner("prek");
    support::git(&root, &["config", "core.hooksPath", "somewhere/else"]);

    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 2, "{}", text(&output));
    assert!(
        text(&output).contains("somewhere/else"),
        "{}",
        text(&output)
    );
}

#[test]
#[cfg(unix)]
fn active_default_hooks_are_preserved_in_repositories_and_linked_worktrees() {
    use std::os::unix::fs::PermissionsExt as _;

    for linked in [false, true] {
        let main = repository();
        support::git(&main, &["config", "user.name", "Test"]);
        support::git(&main, &["config", "user.email", "test@example.test"]);
        support::git(&main, &["add", "-A"]);
        support::git(&main, &["commit", "-qm", "fixture"]);
        let root = if linked {
            let worktree = support::scratch("hooks-install-worktree");
            support::git(
                &main,
                &[
                    "worktree",
                    "add",
                    "-qb",
                    "linked",
                    worktree.to_str().unwrap(),
                ],
            );
            assert!(worktree.join(".git").is_file());
            worktree
        } else {
            main.clone()
        };
        for stage in ["pre-commit", "post-commit"] {
            let hook = main.join(".git/hooks").join(stage);
            std::fs::write(&hook, format!("#!/bin/sh\necho ran >> {stage}-ran\n")).unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        support::git(&root, &["commit", "--allow-empty", "-qm", "before"]);

        let stub = stub_runner("prek");
        let output = install(&root, &[], &stub);
        assert_eq!(code(&output), 2, "{}", text(&output));
        let report = text(&output);
        for stage in ["pre-commit", "post-commit"] {
            assert!(
                report.contains(&main.join(".git/hooks").join(stage).display().to_string()),
                "{report}"
            );
        }
        assert!(report.contains("Migrate their behavior"), "{report}");
        assert!(report.contains("Nothing was written"), "{report}");
        assert!(!root.join(".githooks").exists());
        assert_eq!(hooks_path(&root), "");
        support::git(&root, &["commit", "--allow-empty", "-qm", "after"]);
        for stage in ["pre-commit", "post-commit"] {
            assert_eq!(
                std::fs::read_to_string(root.join(format!("{stage}-ran"))).unwrap(),
                "ran\nran\n"
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn inert_default_hooks_and_executable_samples_do_not_prevent_installation() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = repository();
    let stub = stub_runner("prek");
    let inert = root.join(".git/hooks/post-commit");
    std::fs::write(&inert, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&inert, std::fs::Permissions::from_mode(0o644)).unwrap();
    let sample = root.join(".git/hooks/pre-commit.sample");
    std::fs::write(&sample, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&sample, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 0, "{}", text(&output));
    assert_eq!(hooks_path(&root), ".githooks");
    assert_eq!(
        std::fs::read_to_string(inert).unwrap(),
        "#!/bin/sh\nexit 0\n"
    );
}

#[test]
fn a_hook_type_outside_the_four_is_refused_rather_than_switched_off() {
    let root = repository();
    std::fs::write(
        root.join(".pre-commit-config.yaml"),
        "default_install_hook_types: [pre-commit, post-checkout]\nrepos: []\n",
    )
    .unwrap();
    let stub = stub_runner("prek");

    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 2, "{}", text(&output));
    assert!(text(&output).contains("post-checkout"), "{}", text(&output));
}

#[test]
fn the_written_pre_push_refuses_when_uphold_is_not_on_path() {
    // The fail-closed half the file exists for: a hook that cannot answer must
    // not answer yes.
    let root = repository();
    let stub = stub_runner("prek");
    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 0, "{}", text(&output));

    let hook = root.join(".githooks/pre-push");
    let run = Command::new("sh")
        .arg(&hook)
        .args(["origin", "https://github.com/example/repo.git"])
        .current_dir(&root)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(run.status.code().unwrap(), 2);
    assert!(
        String::from_utf8_lossy(&run.stderr).contains("refused rather than guessed at"),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn the_written_pre_push_runs_the_guard_and_then_the_runner() {
    // Both halves of the file, driven for real: a passing guard hands the same
    // ref lines to the runner; the runner stub records that it was reached.
    let root = repository();
    let stub = stub_runner("prek");
    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 0, "{}", text(&output));

    // uphold itself on PATH beside the stub runner, under its own name.
    std::fs::write(
        root.join("policy/principles.toml"),
        "[rule.no-shouting]\nregexp = '^SHOUTING'\nmessage = \"quiet\"\nfiles.include = [\".\"]\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), stub.join("uphold")).unwrap();

    let hook = root.join(".githooks/pre-push");
    let mut path = stub.as_os_str().to_owned();
    path.push(":/usr/bin:/bin");
    let run = Command::new("sh")
        .arg(&hook)
        .args(["origin", "https://github.com/example/repo.git"])
        .current_dir(&root)
        .env("PATH", path)
        .env("UPHOLD_ALLOW", "")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code().unwrap(), 0, "{said}");
    assert!(said.contains("runner ran:"), "{said}");
}

/// Run the written pre-push with these ref lines on stdin, uphold and the
/// runner stub on PATH; what both printed, and the exit code.
fn push_with_ref_lines(root: &Path, stub: &Path, ref_lines: &str) -> (i32, String) {
    use std::io::Write as _;
    let mut path = stub.as_os_str().to_owned();
    path.push(":/usr/bin:/bin");
    let mut child = Command::new("sh")
        .arg(root.join(".githooks/pre-push"))
        .args(["origin", "https://github.com/example/repo.git"])
        .current_dir(root)
        .env("PATH", path)
        .env("UPHOLD_ALLOW", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(ref_lines.as_bytes())
        .unwrap();
    let run = child.wait_with_output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    (run.status.code().unwrap(), said)
}

#[test]
fn a_push_of_notes_alone_runs_the_guard_and_not_the_runner() {
    // A signed gate record is a note. The runner's hooks judge a checkout, so
    // a red one there refused a note it never read; the guard still judges
    // where the note goes. A push that also moves a branch reaches the runner.
    let root = repository();
    let stub = stub_runner("prek");
    let output = install(&root, &[], &stub);
    assert_eq!(code(&output), 0, "{}", text(&output));
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_uphold"), stub.join("uphold")).unwrap();

    support::git(&root, &["config", "user.name", "Test"]);
    support::git(&root, &["config", "user.email", "test@example.test"]);
    std::fs::write(root.join("a.txt"), "one\n").unwrap();
    support::git(&root, &["add", "a.txt"]);
    support::git(&root, &["commit", "-qm", "Add a", "--no-verify"]);
    support::git(&root, &["notes", "--ref=gate", "add", "-m", "pass", "HEAD"]);
    let sha = |name: &str| {
        let out = support::git_command(&root)
            .args(["rev-parse", name])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let zero = "0".repeat(40);
    let notes = format!(
        "refs/notes/gate {} refs/notes/gate {zero}\n",
        sha("refs/notes/gate")
    );
    let branch = format!("refs/heads/main {} refs/heads/main {zero}\n", sha("HEAD"));

    let (alone, said_alone) = push_with_ref_lines(&root, &stub, &notes);
    assert_eq!(alone, 0, "{said_alone}");
    assert!(!said_alone.contains("runner ran:"), "{said_alone}");

    let (mixed, said_mixed) = push_with_ref_lines(&root, &stub, &format!("{notes}{branch}"));
    assert_eq!(mixed, 0, "{said_mixed}");
    assert!(said_mixed.contains("runner ran:"), "{said_mixed}");
}

const MARKER: &str = "Written by `uphold hooks --install`";

#[test]
fn check_reports_the_directory_and_writes_nothing() {
    let root = repository();
    let stub = stub_runner("prek");
    std::fs::create_dir_all(root.join(".githooks")).unwrap();
    let theirs = "#!/bin/sh\necho somebody else's hook\n";
    std::fs::write(root.join(".githooks/pre-push"), theirs).unwrap();

    // An unmarked file, three files absent, and no core.hooksPath: not as an
    // install would leave it, and said so.
    let before = install(&root, &["--check"], &stub);
    assert_eq!(code(&before), 1, "{}", text(&before));
    let said = text(&before);
    assert!(
        said.contains("pre-push: not written by `uphold hooks --install`"),
        "{said}"
    );
    assert!(said.contains("Move it aside"), "{said}");
    assert!(said.contains("pre-commit: absent"), "{said}");
    assert!(said.contains("core.hooksPath is unset"), "{said}");
    assert!(said.contains("nothing was written"), "{said}");
    assert_eq!(
        std::fs::read_to_string(root.join(".githooks/pre-push")).unwrap(),
        theirs
    );
    assert!(!root.join(".githooks/pre-commit").exists());
    assert_eq!(hooks_path(&root), "");

    std::fs::remove_file(root.join(".githooks/pre-push")).unwrap();
    let fresh = install(&root, &[], &stub);
    assert_eq!(code(&fresh), 0, "{}", text(&fresh));
    let after = install(&root, &["--check"], &stub);
    assert_eq!(code(&after), 0, "{}", text(&after));
    assert!(
        text(&after).contains("the hooks git runs are the ones this binary writes"),
        "{}",
        text(&after)
    );
    assert!(
        std::fs::read_to_string(root.join(".githooks/pre-push"))
            .unwrap()
            .contains(MARKER)
    );

    // A marked file from an older binary, or edited since: the difference is
    // shown, and a rerun of the install is what fixes it.
    let installed = std::fs::read_to_string(root.join(".githooks/pre-push")).unwrap();
    std::fs::write(
        root.join(".githooks/pre-push"),
        installed.replace("exit 2", "exit 0"),
    )
    .unwrap();
    let drifted = install(&root, &["--check"], &stub);
    assert_eq!(code(&drifted), 1, "{}", text(&drifted));
    assert!(
        text(&drifted).contains("NOT the text this binary writes: an older install"),
        "{}",
        text(&drifted)
    );
    assert!(text(&drifted).contains("+exit 2"), "{}", text(&drifted));
}

#[test]
#[cfg(unix)]
fn check_refuses_hooks_git_ignores_without_changing_their_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = repository();
    let stub = stub_runner("prek");
    let installed = install(&root, &[], &stub);
    assert_eq!(code(&installed), 0, "{}", text(&installed));

    for stage in ["pre-commit", "commit-msg", "pre-merge-commit", "pre-push"] {
        let hook = root.join(".githooks").join(stage);
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).unwrap();
        let checked = install(&root, &["--check"], &stub);
        assert_eq!(code(&checked), 1, "{}", text(&checked));
        assert!(
            text(&checked).contains(&format!("{stage}: not executable, so git ignores it")),
            "{}",
            text(&checked)
        );
        assert_eq!(
            std::fs::metadata(&hook).unwrap().permissions().mode() & 0o111,
            0
        );

        let repaired = install(&root, &[], &stub);
        assert_eq!(code(&repaired), 0, "{}", text(&repaired));
        let restored = install(&root, &["--check"], &stub);
        assert_eq!(code(&restored), 0, "{}", text(&restored));
    }
}

#[test]
#[cfg(unix)]
fn check_uses_the_owners_execute_access_instead_of_another_permission_class() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = repository();
    let stub = stub_runner("prek");
    let installed = install(&root, &[], &stub);
    assert_eq!(code(&installed), 0, "{}", text(&installed));
    let hook = root.join(".githooks/pre-commit");
    for mode in [0o645, 0o654] {
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(mode)).unwrap();
        // Root can execute when ANY class permits it, so this fixture cannot
        // reproduce the owner's denied access there. Ordinary Unix CI users
        // exercise both permission classes against Git itself below.
        if rustix::fs::access(&hook, rustix::fs::Access::EXEC_OK).is_ok() {
            return;
        }
        let git = support::git_command(&root)
            .args(["hook", "run", "--ignore-missing", "pre-commit"])
            .env("PATH", &stub)
            .output()
            .unwrap();
        assert!(git.status.success(), "{}", text(&git));
        assert!(
            text(&git).contains("not set as executable"),
            "{}",
            text(&git)
        );
        assert!(!text(&git).contains("runner ran"), "{}", text(&git));

        let checked = install(&root, &["--check"], &stub);
        assert_eq!(code(&checked), 1, "{}", text(&checked));
        assert!(
            text(&checked).contains("pre-commit: not executable, so git ignores it"),
            "{}",
            text(&checked)
        );
        assert_eq!(
            std::fs::metadata(&hook).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
    let repaired = install(&root, &[], &stub);
    assert_eq!(code(&repaired), 0, "{}", text(&repaired));
    let checked = install(&root, &["--check"], &stub);
    assert_eq!(code(&checked), 0, "{}", text(&checked));
}
