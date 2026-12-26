//! CLI-level tests for `uphold check`.
//!
//! Ported from `tests/test_uphold_check.py`, where the reconcile lived until
//! the loader took it over. At the CLI and not the function boundary, for the
//! reason the exit-code contract IS the interface: 0 clean, 1 refused, 2 could
//! not look. A test reaching inside would pass on a change to all three.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workspace() -> PathBuf {
    let path = support::scratch("check");
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join("policy")).unwrap();
    path
}

fn write(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
}

fn check(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("check")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A consumer pinning the ids the fixtures below rely on. One id installs
/// exactly one git stage, so pinning `uphold-scan` and `uphold-guard-push` is
/// evidence about the file scan and about pre-push and about nothing else.
const PRE_COMMIT: &str = "\
repos:
  - repo: https://github.com/HackingGate/uphold
    rev: v2.0.0
    hooks:
      - id: uphold-scan
      - id: uphold-guard-commit-msg
      - id: uphold-guard-push
  - repo: local
    hooks:
      - id: my-own-check
        name: my own check
";

const SCAN_ONLY: &str = "\
repos:
  - repo: https://github.com/HackingGate/uphold
    rev: v2.0.0
    hooks:
      - id: uphold-scan
";

const GUARD_POLICY: &str = "\
[rule.prevent-public-push]
builtin = \"prevent-public-push\"
git.hooks = [\"pre-push\"]
";

/// A guard that fires at the manual stage and nowhere else -- the shape the
/// bundled `stale-pins` set installs, and the one a lefthook consumer can only
/// reach through a named group.
const MANUAL_POLICY: &str = "\
[rule.no-stale-hook-pins]
builtin = \"no-stale-hook-pins\"
git.hooks = [\"manual\"]
";

const MANUAL_CLAIM: &str = "\
[[enforce]]
principle = \"explicit-unknown\"
rule = \"no-stale-hook-pins\"
";

// ── the exit-code contract ───────────────────────────────────────────

#[test]
fn a_missing_declaration_is_two_not_zero() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("upheld.toml"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_unreadable_declaration_is_two_not_one() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]] this is not toml\n",
    );
    assert_eq!(code(&check(&root, &[])), 2);
}

#[test]
fn an_empty_declaration_is_zero() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, "policy/upheld.toml", "# nothing claimed yet\n");
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_leftover_tier_field_is_two_not_one() {
    // A declaration written for the old schema is unreadable, not false. `tier`
    // said which namespace `rule` resolved in; ignoring one silently
    // reinterprets the claim, and failing it sends the author looking for a
    // rule that is present.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\ntier = \"local\"\nrule = \"my-own-check\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("The field is gone"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_declaration_that_is_not_utf8_is_two_and_not_a_crash() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    std::fs::write(
        root.join("policy/upheld.toml"),
        b"[[enforce]]\nprinciple = \"\xff\"\n",
    )
    .unwrap();
    assert_eq!(code(&check(&root, &[])), 2);
}

#[test]
fn a_policy_file_that_is_not_utf8_is_two_and_not_a_crash() {
    let root = workspace();
    std::fs::write(
        root.join("policy/principles.toml"),
        b"[rule.prevent-public-push]\nmessage = \"\xff\"\n",
    )
    .unwrap();
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 2);
}

// ── reconciling one claim ────────────────────────────────────────────

#[test]
fn an_installed_guard_reconciles() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("fail-safe-defaults <- prevent-public-push"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_guard_claim_fails_when_the_stage_it_fires_at_is_not_installed() {
    // The whole reason the answer is per-stage and not per-repository. This
    // pins the file scan and no guard id at all, so the pre-push guard runs
    // nowhere -- and a repository-wide "uphold runs here" reconciled it green.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", SCAN_ONLY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("no seam here supplies"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_unknown_principle_is_refused() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"no-such-principle\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("unknown principle id"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_rule_the_policy_disables_is_refused() {
    // `inherit.disabled_rules` is one of the five fields that decide what runs,
    // and the reason the reconcile cannot read `[rule.*]` tables alone.
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\nsets = [\"process-residue\"]\ndisabled_rules = [\"no-task-tracker-references\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"single-authoritative-source\"\nrule = \"no-task-tracker-references\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
}

#[test]
fn a_rule_from_a_bundled_base_set_is_supplied() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\nsets = [\"process-residue\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"single-authoritative-source\"\nrule = \"no-merge-conflict-markers\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

/// Removed after a deprecation release: a consumer's claim naming one of the
/// three `credentials` rules gitleaks took over is false now, so it is refused
/// like any unsupplied claim (exit 1). The refusal names the id and says what
/// to claim instead, because the claim was true against the uphold it was
/// written for. An id that was never shipped gets no such pointer.
#[test]
fn a_claim_on_a_removed_credentials_rule_is_refused_and_points_to_gitleaks() {
    for id in [
        "no-committed-secret-material",
        "no-committed-auth-key-values",
        "no-committed-auth-key-values-in-config",
    ] {
        let root = workspace();
        write(
            &root,
            "policy/principles.toml",
            "[inherit]\nsets = [\"credentials\"]\n",
        );
        write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
        write(
            &root,
            "policy/upheld.toml",
            &format!("[[enforce]]\nprinciple = \"defense-in-depth\"\nrule = \"{id}\"\n"),
        );
        let output = check(&root, &[]);
        let err = stderr(&output);
        assert_eq!(code(&output), 1, "{id}: {err}");
        assert!(
            err.contains(&format!("claims \"{id}\", which no seam here supplies")),
            "{id}: {err}"
        );
        assert!(err.contains("gitleaks owns secret shapes"), "{id}: {err}");
        assert!(err.contains("\"uphold-supply-chain\""), "{id}: {err}");
    }

    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\nsets = [\"credentials\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"defense-in-depth\"\nrule = \"never-shipped\"\n",
    );
    let err = stderr(&check(&root, &[]));
    assert!(
        err.contains("\"never-shipped\", which no seam here supplies"),
        "{err}"
    );
    assert!(!err.contains("gitleaks"), "{err}");

    let listed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["rules", "--set", "credentials"])
        .output()
        .unwrap();
    let listed = stdout(&listed);
    assert!(!listed.contains("no-committed-"), "{listed}");
    assert!(listed.contains("no-env-secret-values"), "{listed}");
    assert!(listed.contains("no-browser-profile-artifacts"), "{listed}");
}

#[test]
fn a_rule_inherited_through_inherit_paths_is_supplied() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\npaths = [\"policy/extra.toml\"]\n",
    );
    write(
        &root,
        "policy/extra.toml",
        "[rule.from-a-path]\nmessage = \"no\"\nregexp = 'nothing-matches-this'\nfiles.include = [\".\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"single-authoritative-source\"\nrule = \"from-a-path\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn inherit_paths_naming_a_file_that_is_not_there_is_two_not_one() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\npaths = [\"policy/gone.toml\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"single-authoritative-source\"\nrule = \"no-merge-conflict-markers\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 2);
}

#[test]
fn a_rule_enforced_at_two_seams_reports_both() {
    // A rule that both searches the tree and fires at a hook is the ordinary
    // case, not an ambiguity, and every seam that supplies it is reported.
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[rule.prevent-unusual-unicode-in-files]\nbuiltin = \"prevent-unusual-unicode-in-files\"\ngit.hooks = [\"pre-push\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"prevent-unusual-unicode-in-files\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("pre-push"), "{}", stdout(&output));
}

/// A prose rule declaring both tables is supplied by the scan and by the shim
/// table it names.
///
/// `uphold check` needs no arm of its own for a new check kind, and this is the
/// test that says so: the seams come from `Rule::seams`, so a kind that reads
/// files and names a command reconciles correctly the day it exists. What would
/// be wrong is either half alone -- crediting a scan-only claim to the shim, or
/// losing the shim seam because the rule also reads files.
#[test]
fn a_prose_rule_at_both_seams_is_credited_to_the_scan_and_to_the_shim() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[[shim]]\ncommand = \"gh\"\nmatch = [\"pr:create\"]\ntext_flags = [\"-b\", \"--body\"]\n\n\
         [rule.no-empty-hedge]\nmessage = \"state the claim\"\n\
         prose_regexp = '(?i)\\barguably\\b'\nfiles.include = [\".\"]\ncommand.before = [\"gh\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", SCAN_ONLY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"no-empty-hedge\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
    assert!(
        stdout(&output).contains("uphold scan, the `gh` shim"),
        "{}",
        stdout(&output)
    );
}

/// A rule whose only seam is a shim is supplied by the `[[shim]]` table for the
/// command it names -- the same standard a pinned hook id is held to, which
/// counts without asking whether `pre-commit install` ran. It is still not
/// credited to the scan, which never consults the command.
#[test]
fn a_claim_on_a_shim_only_rule_is_credited_to_the_shim_and_not_the_scan() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[[shim]]\ncommand = \"gh\"\nmatch = [\"pr:create\"]\ntext_flags = [\"-b\", \"--body\"]\n\n\
         [rule.no-published-markers]\nmessage = \"do not publish that\"\n\
         exec = \"uphold guard --text -\"\ncommand.before = [\"gh\"]\n",
    );
    write(&root, ".pre-commit-config.yaml", SCAN_ONLY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"no-published-markers\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
    assert!(
        stdout(&output).contains("no-published-markers  enforced by the `gh` shim\n"),
        "{}",
        stdout(&output)
    );
}

/// A shim that names the rule's command and hands it nothing to read supplies
/// nothing, so a claim resting on it is refused.
///
/// The rule also runs at the hook, which is why it loads; no hook is registered
/// here, and the shim used to be credited for it.
#[test]
fn a_claim_is_not_credited_to_a_shim_that_hands_the_rule_nothing() {
    let policy = |argv: bool| {
        format!(
            "[[shim]]\ncommand = \"git\"\nmatch = [\"push:*\"]\nargv_subject = {argv}\n\n\
             [rule.no-force-push]\nmessage = \"push without rewriting\"\n\
             prose_regexp = '--force'\nsubjects = [\"argv\"]\n\
             seams = [\"shim\", \"hook\"]\ncommand.before = [\"git push\"]\n"
        )
    };
    let root = workspace();
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"no-force-push\"\n",
    );
    write(&root, "policy/principles.toml", &policy(false));
    let dead = check(&root, &[]);
    assert_eq!(code(&dead), 1, "{}{}", stdout(&dead), stderr(&dead));
    assert!(
        stderr(&dead).contains("which no seam here supplies"),
        "{}",
        stderr(&dead)
    );

    write(&root, "policy/principles.toml", &policy(true));
    let live = check(&root, &[]);
    assert_eq!(code(&live), 0, "{}{}", stdout(&live), stderr(&live));
    assert!(
        stdout(&live).contains("no-force-push  enforced by the `git` shim"),
        "{}",
        stdout(&live)
    );
}

/// The hook is credited for a command ban only where a harness sends it shell
/// calls: a matcher for one server's tools hands it no command line.
#[test]
fn a_command_ban_is_credited_to_the_hook_only_where_it_receives_shell_calls() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[[shim]]\ncommand = \"git\"\nmatch = [\"push:*\"]\nargv_subject = true\n\n\
         [rule.no-force-push]\nmessage = \"push without rewriting\"\n\
         regexp = '(^| )--force'\nsubjects = [\"argv\"]\ncommand.before = [\"git push\"]\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"no-force-push\"\n",
    );
    for (matcher, reaches) in [
        ("", true),
        ("*", true),
        ("Bash", true),
        ("Edit|Bash", true),
        ("^(Bash|WebFetch)$", true),
        ("mcp__github__.*", false),
        ("Bas", false),
        ("mcp__github", false),
    ] {
        write(
            &root,
            ".claude/settings.json",
            &format!(
                r#"{{"hooks": {{"PreToolUse": [{{"matcher": "{matcher}",
                "hooks": [{{"type": "command", "command": "uphold hook claude-code"}}]}}]}}}}"#
            ),
        );
        let output = check(&root, &[]);
        assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
        let credited = if reaches {
            "no-force-push  enforced by the `git` shim, uphold hook\n"
        } else {
            "no-force-push  enforced by the `git` shim\n"
        };
        assert!(
            stdout(&output).contains(credited),
            "{matcher}: {}",
            stdout(&output)
        );
    }
}

/// A rule scoped to the hook alone, the shape a rule takes when it must not
/// fire at `--text`.
const HOOK_ONLY_POLICY: &str = "\
[rule.no-release-by-hand]
message = \"Cut a release from the release workflow.\"
prose_regexp = '(?i)\\bgh release create\\b'
seams = [\"hook\"]
command.before = [\"gh\"]
";

const HOOK_ONLY_CLAIM: &str = "\
[[enforce]]
principle = \"complete-mediation\"
rule = \"no-release-by-hand\"
";

/// A hook-only rule is supplied where a tracked harness settings file runs
/// `uphold hook`, and refused where nothing does.
#[test]
fn a_claim_on_a_hook_only_rule_is_credited_to_a_registered_hook() {
    let root = workspace();
    write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
    write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
    let absent = check(&root, &[]);
    assert_eq!(code(&absent), 1, "{}{}", stdout(&absent), stderr(&absent));
    assert!(
        stderr(&absent).contains("which no seam here supplies"),
        "{}",
        stderr(&absent)
    );

    write(
        &root,
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": [{"matcher": "mcp__github__.*",
            "hooks": [{"type": "command", "command": "uphold hook claude-code"}]}]}}"#,
    );
    let present = check(&root, &[]);
    assert_eq!(
        code(&present),
        0,
        "{}{}",
        stdout(&present),
        stderr(&present)
    );
    assert!(
        stdout(&present).contains("no-release-by-hand  enforced by uphold hook"),
        "{}",
        stdout(&present)
    );
    assert!(
        stdout(&present).contains(".claude/settings.json runs `uphold hook`"),
        "{}",
        stdout(&present)
    );
}

/// A settings file that is not JSON is could-not-look, not an absent hook.
#[test]
fn an_unreadable_harness_settings_file_is_two() {
    let root = workspace();
    write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
    write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
    write(&root, ".claude/settings.json", "{ not json");
    let output = check(&root, &[]);
    assert_eq!(code(&output), 2, "{}{}", stdout(&output), stderr(&output));
}

#[test]
fn codex_hook_declarations_supply_the_hook_seam() {
    for (path, config) in [
        (
            ".codex/hooks.json",
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"uphold hook codex"}]}]}}"#,
        ),
        (
            ".codex/config.toml",
            r#"[[hooks.PreToolUse]]
matcher = "mcp__github__.*"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "uphold hook codex"
"#,
        ),
    ] {
        let root = workspace();
        write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
        write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
        write(&root, path, config);

        let output = check(&root, &[]);
        assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
        assert!(
            stdout(&output).contains(&format!("{path} runs `uphold hook`")),
            "{}",
            stdout(&output)
        );
    }
}

#[test]
fn valid_harness_configs_without_hook_commands_do_not_supply_the_hook_seam() {
    let root = workspace();
    write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
    write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
    write(
        &root,
        ".codex/hooks.json",
        r#"{"description":"uphold hook codex","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo ready"}]}]}}"#,
    );
    write(
        &root,
        ".codex/config.toml",
        r#"model = "uphold hook codex"
[[hooks.PreToolUse]]
[[hooks.PreToolUse.hooks]]
type = "command"
command = "echo ready"
"#,
    );

    let output = check(&root, &[]);
    assert_eq!(code(&output), 1, "{}{}", stdout(&output), stderr(&output));
    assert!(!stdout(&output).contains("runs `uphold hook`"));
}

#[test]
fn all_harness_configs_are_reported_and_later_errors_are_preserved() {
    let root = workspace();
    write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
    write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
    for (path, harness) in [
        (".claude/settings.json", "claude-code"),
        (".codex/hooks.json", "codex"),
    ] {
        let config = serde_json::json!({"hooks": {"PreToolUse": [{"hooks": [{
            "type": "command", "command": format!("uphold hook {harness}")
        }]}]}});
        write(&root, path, &config.to_string());
    }
    write(&root, ".codex/config.toml", "[hooks");

    for args in [vec![], vec!["--coverage"]] {
        let output = check(&root, &args);
        assert_eq!(code(&output), 2, "{}{}", stdout(&output), stderr(&output));
        let report = format!("{}{}", stdout(&output), stderr(&output));
        assert!(report.contains(".codex/config.toml"), "{report}");
        // Coverage reports the sources it could read alongside the error.
        if !args.is_empty() {
            for path in [".claude/settings.json", ".codex/hooks.json"] {
                assert!(
                    report.contains(&format!("{path} runs `uphold hook`")),
                    "{report}"
                );
            }
        }
    }
}

#[test]
fn malformed_codex_json_and_toml_configs_are_could_not_look() {
    let root = workspace();
    write(&root, "policy/principles.toml", HOOK_ONLY_POLICY);
    write(&root, "policy/upheld.toml", HOOK_ONLY_CLAIM);
    write(&root, ".codex/hooks.json", "{ not json");
    write(
        &root,
        ".codex/config.toml",
        "[[hooks.PreToolUse]\ncommand =",
    );

    let output = check(&root, &["--coverage"]);
    assert_eq!(code(&output), 2, "{}{}", stdout(&output), stderr(&output));
    let report = format!("{}{}", stdout(&output), stderr(&output));
    assert!(report.contains(".codex/hooks.json"), "{report}");
    assert!(report.contains(".codex/config.toml"), "{report}");
}

#[test]
fn the_seam_is_found_by_a_published_id_not_by_one_repositorys_name() {
    // Every published guard id has to make its own stage visible, and the id is
    // the whole of what is matched. The predicate this replaced was a
    // repository NAME, and a consumer does not necessarily write one a matcher
    // would recognise: `scripts/consumer_check.sh` clones this repository to a
    // temporary directory and pins it by path, so the last segment of its
    // `repo:` is `hooks`. Scoping on the url told that consumer the seam
    // supplying every guard was absent.
    for (stage, id) in [
        ("pre-commit", "uphold-guard"),
        ("commit-msg", "uphold-guard-commit-msg"),
        ("pre-merge-commit", "uphold-guard-merge"),
        ("pre-push", "uphold-guard-push"),
    ] {
        let root = workspace();
        write(
            &root,
            "policy/principles.toml",
            &format!(
                "[rule.prevent-unusual-unicode-in-files]\n\
                 builtin = \"prevent-unusual-unicode-in-files\"\n\
                 git.hooks = [\"{stage}\"]\n"
            ),
        );
        write(
            &root,
            ".pre-commit-config.yaml",
            &format!(
                "repos:\n  - repo: /tmp/some-checkout/hooks\n    rev: v1.0.0\n    hooks:\n      - id: {id}\n"
            ),
        );
        write(
            &root,
            "policy/upheld.toml",
            "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"prevent-unusual-unicode-in-files\"\n",
        );
        let output = check(&root, &[]);
        assert_eq!(code(&output), 0, "{stage}/{id}: {}", stderr(&output));
    }
}

#[test]
fn a_lefthook_consumer_reconciles_with_no_pre_commit_config() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "lefthook.yml",
        "remotes:\n  - git_url: https://github.com/HackingGate/uphold\n    ref: v1.0.0\n    configs:\n      - hooks/lefthook.yml\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_lefthook_remote_by_filesystem_path_is_still_ours() {
    // lefthook takes any git url and most carry no `owner/name`.
    // `scripts/consumer_check.sh` points its consumer at a clone by PATH, and
    // requiring the slug reported that consumer as running no seam at all.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "lefthook.yml",
        "remotes:\n  - git_url: /srv/example/uphold\n    ref: v1.0.0\n    configs:\n      - hooks/lefthook.yml\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_remote_is_only_ours_when_one_entry_says_both() {
    // Either half alone granted every stage this manifest publishes, because
    // the branch it feeds assumes the remote IS this repository's config. A
    // fork, a mirror, or an unrelated project using the same conventional
    // filename was credited with running every guard here.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "lefthook.yml",
        "remotes:\n  - git_url: https://github.com/somebody-else/thing\n    configs:\n      - hooks/lefthook.yml\n  \
         - git_url: https://github.com/HackingGate/uphold\n    configs:\n      - some/other.yml\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 1);
}

#[test]
fn a_lefthook_key_that_is_not_a_command_is_not_a_rule() {
    // `configs:` is the key README.md tells every lefthook consumer to write
    // under `remotes:`, at exactly the indent a command name sits at. A scan
    // keyed on indentation read it as a command, so a claim naming a rule
    // called `configs` reconciled green against a file defining no such thing.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "lefthook.yml",
        "remotes:\n  - git_url: https://github.com/HackingGate/uphold\n    configs:\n      - hooks/lefthook.yml\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"configs\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 1);
}

#[test]
fn a_lefthook_command_is_a_rule_a_claim_may_name() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "lefthook.yml",
        "pre-commit:\n  commands:\n    my-own-check:\n      run: ./check.sh\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"my-own-check\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_lefthook_group_driving_the_manual_stage_supplies_it() {
    // lefthook has no `manual` hook, so the sweep is a NAMED GROUP and the
    // stage is written in the command under it. Read by the enclosing key
    // alone, `manual` was a stage no lefthook consumer could ever install --
    // which made a rule that fires there a rule nothing here supplies, over a
    // file that says `--stage manual` in plain sight.
    let root = workspace();
    write(&root, "policy/principles.toml", MANUAL_POLICY);
    write(
        &root,
        "lefthook.yml",
        "uphold-manual:\n  commands:\n    guards:\n      run: uphold guard --stage manual\n",
    );
    write(&root, "policy/upheld.toml", MANUAL_CLAIM);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("uphold guard at manual"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_lefthook_file_that_drives_no_manual_stage_does_not_supply_one() {
    // The other half of the case above: what establishes the stage is the
    // argument, and a file carrying no run that names it establishes nothing.
    let root = workspace();
    write(&root, "policy/principles.toml", MANUAL_POLICY);
    write(
        &root,
        "lefthook.yml",
        "pre-commit:\n  commands:\n    guards:\n      run: uphold guard --stage pre-commit\n",
    );
    write(&root, "policy/upheld.toml", MANUAL_CLAIM);
    assert_eq!(code(&check(&root, &[])), 1);
}

#[test]
fn an_uninstalled_hook_is_refused() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"a-hook-nobody-installed\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 1);
}

// ── coverage ─────────────────────────────────────────────────────────

const COVERAGE_POLICY: &str = "\
[rule.prevent-public-push]
builtin = \"prevent-public-push\"
git.hooks = [\"pre-push\"]

[rule.prevent-ai-author]
builtin = \"prevent-ai-author\"
git.hooks = [\"commit-msg\"]
";

fn coverage_fixture() -> PathBuf {
    let root = workspace();
    write(&root, "policy/principles.toml", COVERAGE_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    root
}

#[test]
fn a_claimed_rule_is_reported_against_its_principle() {
    let root = coverage_fixture();
    let output = check(&root, &["--coverage"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("prevent-public-push -> fail-safe-defaults"),
        "{}",
        stdout(&output)
    );
    assert!(
        stdout(&output).contains("uphold: 1 of 2"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_rule_no_claim_names_is_reported_as_unclaimed() {
    let root = coverage_fixture();
    let output = check(&root, &["--coverage"]);
    assert!(
        stdout(&output).contains("unclaimed  prevent-ai-author"),
        "{}",
        stdout(&output)
    );
    assert!(
        stdout(&output).contains("my-own-check"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_false_claim_is_reported_rather_than_refused() {
    let root = workspace();
    write(&root, "policy/principles.toml", COVERAGE_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"no-such-hook\"\n",
    );
    assert_eq!(code(&check(&root, &[])), 1);

    let coverage = check(&root, &["--coverage"]);
    assert_eq!(code(&coverage), 0, "{}", stderr(&coverage));
    assert!(
        stdout(&coverage).contains("claimed but supplied by nothing here: no-such-hook"),
        "{}",
        stdout(&coverage)
    );
}

#[test]
fn an_orphan_claim_is_not_counted_in_the_number_it_was_reported_under() {
    // `records: N of M` is the one number a reader takes away, and it was
    // computed from the claims rather than from what a seam supplies -- so a
    // declaration whose only claim names a rule nothing runs reported one
    // record as claimed, two lines under the line saying it is supplied by
    // nothing.
    let root = workspace();
    write(&root, "policy/principles.toml", COVERAGE_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"no-such-hook\"\n",
    );
    let output = check(&root, &["--coverage"]);
    assert!(
        stdout(&output).contains("records: 0 of"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_seam_that_could_not_be_read_is_not_a_seam_running_nothing() {
    // The count is `?`, not 0, and the exit is 2: a hole in the denominator
    // reported as zero reads as coverage that was never measured.
    let root = workspace();
    write(&root, "policy/principles.toml", COVERAGE_POLICY);
    write(
        &root,
        ".pre-commit-config.yaml",
        "this: is not a repos list\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
    );
    let output = check(&root, &["--coverage"]);
    assert_eq!(code(&output), 2, "{}", stdout(&output));
    assert!(
        stdout(&output).contains("local: 0 of ?"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn it_counts_records_against_what_can_be_claimed() {
    let root = coverage_fixture();
    let output = check(&root, &["--coverage"]);
    assert!(
        stdout(&output).contains("claimable records are claimed by a rule here"),
        "{}",
        stdout(&output)
    );
}

// ── this repository ──────────────────────────────────────────────────

#[test]
fn this_repository_reconciles() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = check(root, &[]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
}

#[test]
fn the_starter_declaration_is_valid_and_enforces_nothing() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    let starter = Command::new("python3")
        .args([
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("uphold_check.py")
                .to_str()
                .unwrap(),
            "--init",
        ])
        .output()
        .unwrap();
    assert_eq!(starter.status.code().unwrap(), 0);
    write(&root, "policy/upheld.toml", &stdout(&starter));
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
}

#[test]
fn the_output_carries_no_record_prose() {
    // A tool holding prose has no condition on which to emit it; see the
    // `enforcement-needs-a-trigger` record. What this prints is the rule that
    // went missing and the file that says so.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = check(root, &[]);
    let mut text = stdout(&run);
    text.push_str(&stderr(&run));
    for prose in [
        "Any verification, evaluation, or measurement",
        "review_questions",
        "does not mean",
    ] {
        assert!(
            !text.contains(prose),
            "record prose reached the output: {prose}"
        );
    }
}

#[test]
fn a_remote_cloned_to_a_neutral_path_is_not_somebody_elses() {
    // The question is "is this identifiably somebody else's", not "does this
    // name us", because most git urls cannot answer the second.
    // `scripts/consumer_check.sh` clones to a neutral `$WORK/hooks` on purpose,
    // so the url a lefthook consumer writes carries neither the owner nor the
    // repository name. Demanding the slug there demanded evidence the format
    // does not carry, and answered exit 1 -- the claim is FALSE -- about a
    // repository whose only fault was cloning from a path.
    for url in [
        "/tmp/tmp.Lwu7lqsxpk/hooks",
        "/srv/example/some-checkout",
        "../a-sibling-clone",
    ] {
        let root = workspace();
        write(&root, "policy/principles.toml", GUARD_POLICY);
        write(
            &root,
            "lefthook.yml",
            &format!(
                "remotes:\n  - git_url: {url}\n    ref: v1.0.0\n    configs:\n      - hooks/lefthook.yml\n"
            ),
        );
        write(
            &root,
            "policy/upheld.toml",
            "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
        );
        let output = check(&root, &[]);
        assert_eq!(code(&output), 0, "{url}: {}", stderr(&output));
    }
}

#[test]
fn a_forge_url_under_another_owner_is_somebody_elses() {
    // The one case a url CAN answer: it spells `owner/name` and the pair is not
    // ours, in either spelling git accepts.
    for url in [
        "https://github.com/somebody-else/uphold",
        "git@github.com:somebody-else/uphold.git",
    ] {
        let root = workspace();
        write(&root, "policy/principles.toml", GUARD_POLICY);
        write(
            &root,
            "lefthook.yml",
            &format!(
                "remotes:\n  - git_url: {url}\n    ref: v1.0.0\n    configs:\n      - hooks/lefthook.yml\n"
            ),
        );
        write(
            &root,
            "policy/upheld.toml",
            "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n",
        );
        assert_eq!(code(&check(&root, &[])), 1, "{url}");
    }
}

#[test]
fn a_claim_with_a_blank_principle_or_a_blank_rule_is_unreadable() {
    // Both halves, because it takes both to say OR. A claim naming an empty
    // string names nothing, and resolving it would report a verdict about a
    // rule nobody wrote down -- which is a green tick over an assertion no
    // human made.
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"\"\n",
    );
    let output = check(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("blank"), "{}", stderr(&output));

    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"  \"\nrule = \"prevent-ai-author\"\n",
    );
    let second = check(&root, &[]);
    assert_eq!(code(&second), 2, "{}", stderr(&second));
    assert!(stderr(&second).contains("blank"), "{}", stderr(&second));
}

/// The range id pinned at a stage where no push range exists is refused at the
/// commit, naming the stage and the id the sweep is: every run there would be
/// exit 2, and a scheduled job that is red for weeks surfaces nothing.
#[test]
fn the_range_supply_chain_id_at_a_stage_with_no_range_is_refused() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, "policy/upheld.toml", "");
    let config = |stages: &str| {
        format!(
            "repos:\n  - repo: https://github.com/HackingGate/uphold\n    rev: v2.0.0\n    \
             hooks:\n      - id: uphold-supply-chain\n        stages: {stages}\n"
        )
    };
    write(&root, ".pre-commit-config.yaml", &config("[manual]"));
    let output = check(&root, &[]);
    assert_eq!(code(&output), 1, "{}{}", stdout(&output), stderr(&output));
    let said = stderr(&output);
    assert!(
        said.contains("runs `uphold-supply-chain` at manual"),
        "{said}"
    );
    assert!(said.contains("`uphold-supply-chain-all`"), "{said}");

    // At pre-push, the stage it ships at, it is where it belongs.
    write(&root, ".pre-commit-config.yaml", &config("[pre-push]"));
    let fine = check(&root, &[]);
    assert_eq!(code(&fine), 0, "{}{}", stdout(&fine), stderr(&fine));
}

/// A prose rule scoped to `text` is supplied where a hook runs `scan --text`
/// over the commit message, and not by the tree scan.
#[test]
fn a_claim_on_a_text_only_rule_is_credited_to_scan_text() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[rule.no-hedge]\nmessage = \"state it\"\nprose_regexp = '(?i)\\barguably\\b'\n\
         seams = [\"text\"]\ncommand.before = [\"gh\"]\n",
    );
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"complete-mediation\"\nrule = \"no-hedge\"\n",
    );
    write(&root, ".pre-commit-config.yaml", SCAN_ONLY);
    let absent = check(&root, &[]);
    assert_eq!(code(&absent), 1, "{}{}", stdout(&absent), stderr(&absent));

    write(
        &root,
        ".pre-commit-config.yaml",
        "repos:\n  - repo: https://github.com/HackingGate/uphold\n    rev: v2.0.0\n    \
         hooks:\n      - id: uphold-scan-text\n",
    );
    let present = check(&root, &[]);
    assert_eq!(
        code(&present),
        0,
        "{}{}",
        stdout(&present),
        stderr(&present)
    );
    assert!(
        stdout(&present).contains("no-hedge  enforced by uphold scan --text"),
        "{}",
        stdout(&present)
    );
}

#[test]
fn json_and_human_output_share_the_evaluated_claims() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"prevent-public-push\"\n\n[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"my-own-check\"\n",
    );
    let human = check(&root, &[]);
    let machine = check(&root, &["--json"]);
    assert_eq!(code(&human), 0, "{}", stderr(&human));
    assert_eq!(code(&machine), 0, "{}", stderr(&machine));
    assert!(machine.stderr.is_empty(), "{}", stderr(&machine));
    let report: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(report.pointer("/schema_version").unwrap(), 1);
    assert_eq!(report.pointer("/verdict").unwrap(), "clean");
    let claims = report.pointer("/claims").unwrap().as_array().unwrap();
    assert_eq!(claims.len(), 2);
    for claim in claims {
        assert_eq!(claim.pointer("/status").unwrap(), "reconciled");
        let principle = claim.pointer("/principle").unwrap().as_str().unwrap();
        let rule = claim.pointer("/rule").unwrap().as_str().unwrap();
        let suppliers = claim.pointer("/suppliers").unwrap().as_array().unwrap();
        let seams: Vec<&str> = suppliers
            .iter()
            .map(|by| by.pointer("/seam").unwrap().as_str().unwrap())
            .collect();
        assert!(stdout(&human).contains(&format!(
            "{principle} <- {rule}  enforced by {}",
            seams.join(", ")
        )));
    }
    assert_eq!(
        claims
            .first()
            .unwrap()
            .pointer("/suppliers/0/component")
            .unwrap(),
        "uphold"
    );
    assert_eq!(
        claims
            .last()
            .unwrap()
            .pointer("/suppliers/0/component")
            .unwrap(),
        "local"
    );
    assert_eq!(
        report.pointer("/violations").unwrap(),
        &serde_json::json!([])
    );
    assert_eq!(
        report.pointer("/unavailable").unwrap(),
        &serde_json::json!([])
    );
    for note in report.pointer("/notes").unwrap().as_array().unwrap() {
        assert!(stdout(&human).contains(note.as_str().unwrap()));
    }
}

#[test]
fn json_refusal_keeps_the_claims_that_reconciled() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"my-own-check\"\n\n[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"missing-check\"\n",
    );
    let human = check(&root, &[]);
    let machine = check(&root, &["--json"]);
    assert_eq!(code(&human), 1);
    assert_eq!(human.stdout, Vec::<u8>::new());
    assert_eq!(code(&machine), 1, "{}", stderr(&machine));
    let report: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(report.pointer("/verdict").unwrap(), "violations");
    assert_eq!(report.pointer("/claims/0/status").unwrap(), "reconciled");
    assert_eq!(report.pointer("/claims/1/status").unwrap(), "refused");
    assert_eq!(
        report.pointer("/claims/1/suppliers").unwrap(),
        &serde_json::json!([])
    );
    let failure = report.pointer("/violations/0").unwrap().as_str().unwrap();
    assert!(failure.contains("missing-check"));
    assert!(stderr(&human).contains(failure));
}

#[test]
fn json_unavailable_evidence_preserves_partial_claims_and_status_precedence() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&root, ".codex/hooks.json", "{ not json");
    let held = "[[enforce]]\nprinciple = \"explicit-unknown\"\nrule = \"my-own-check\"\n";
    // A supplied claim remains visible even when another configuration cannot be read.
    for (extra, expected, status) in [
        ("", 2, "reconciled"),
        (
            "\n[[enforce]]\nprinciple = \"fail-safe-defaults\"\nrule = \"missing-check\"\n",
            2,
            "unavailable",
        ),
        (
            "\n[[enforce]]\nprinciple = \"not-a-principle\"\nrule = \"my-own-check\"\n",
            1,
            "refused",
        ),
    ] {
        write(&root, "policy/upheld.toml", &format!("{held}{extra}"));
        let machine = check(&root, &["--json"]);
        assert_eq!(code(&machine), expected, "{}", stderr(&machine));
        assert_eq!(code(&check(&root, &[])), expected);
        let report: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
        assert_eq!(report.pointer("/claims/0/status").unwrap(), "reconciled");
        assert_eq!(
            report
                .pointer("/claims")
                .unwrap()
                .as_array()
                .unwrap()
                .last()
                .unwrap()
                .get("status")
                .unwrap(),
            status
        );
        assert!(
            report
                .pointer("/unavailable")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .any(|note| note.as_str().unwrap().contains(".codex/hooks.json"))
        );
        assert_eq!(
            report.pointer("/verdict").unwrap(),
            if expected == 1 {
                "violations"
            } else {
                "could_not_look"
            }
        );
    }
}

#[test]
fn json_pre_evaluation_failures_have_no_report() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    for declaration in [
        None,
        Some("[[enforce]] this is not TOML"),
        Some("[[enforce]]\nprinciple = \"explicit-unknown\"\n"),
    ] {
        if let Some(contents) = declaration {
            write(&root, "policy/upheld.toml", contents);
        }
        let output = check(&root, &["--json"]);
        assert_eq!(code(&output), 2);
        assert_eq!(output.stdout, Vec::<u8>::new());
        assert_ne!(output.stderr, Vec::<u8>::new());
    }
    write(&root, "policy/principles.toml", "[rule");
    let output = check(&root, &["--json"]);
    assert_eq!(code(&output), 2);
    assert_eq!(output.stdout, Vec::<u8>::new());
}

#[test]
fn json_is_a_reconciliation_format_and_not_a_coverage_format() {
    let root = workspace();
    let output = check(&root, &["--coverage", "--json"]);
    assert_eq!(code(&output), 2);
    assert_eq!(output.stdout, Vec::<u8>::new());
    assert!(stderr(&output).contains("Usage: uphold check"));
}

#[test]
fn misplaced_range_hooks_do_not_supply_partial_claim_evidence() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        "policy/upheld.toml",
        "[[enforce]]\nprinciple = 'explicit-unknown'\nrule = 'uphold-supply-chain'\n",
    );
    for (stages, other_hook, lefthook, expected_status, expected_exit) in [
        ("[manual]", "", "", "refused", 1),
        ("[pre-commit]", "", "", "refused", 1),
        ("[]", "", "", "refused", 1),
        ("[pre-push, manual]", "", "", "reconciled", 1),
        (
            "[manual]",
            "      - id: uphold-supply-chain\n        stages: [pre-push]\n",
            "",
            "reconciled",
            1,
        ),
        (
            "[manual]",
            "",
            "pre-push:\n  commands:\n    uphold-supply-chain:\n      run: ./check.sh\n",
            "reconciled",
            1,
        ),
        ("[pre-push]", "", "", "reconciled", 0),
    ] {
        let config = format!(
            "repos:\n  - repo: https://github.com/HackingGate/uphold\n    rev: v2.0.0\n    hooks:\n      - id: uphold-supply-chain\n        stages: {stages}\n{other_hook}"
        );
        write(&root, ".pre-commit-config.yaml", &config);
        write(&root, "lefthook.yml", lefthook);
        let output = check(&root, &["--json"]);
        assert_eq!(
            code(&output),
            expected_exit,
            "{}{}",
            stdout(&output),
            stderr(&output)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report.pointer("/claims/0/status").unwrap(),
            expected_status,
            "{report}"
        );
        let suppliers = report
            .pointer("/claims/0/suppliers")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            suppliers.is_empty(),
            expected_status == "refused",
            "{report}"
        );
    }
}

// ── [decide]: the records design questions are answered from ─────────

/// `economy-of-mechanism` and `defense-in-depth` name each other in
/// `conflicts_with`, and so do `unix-composability` and `defense-in-depth`;
/// `unix-composability` and `economy-of-mechanism` do not.
fn decide_fixture(decide: &str) -> PathBuf {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        &format!("{GUARD_POLICY}\n{decide}"),
    );
    write(&root, "policy/upheld.toml", "# nothing claimed yet\n");
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    root
}

const ORDERED: &str = "\
[decide]
adopt = [\"economy-of-mechanism\", \"defense-in-depth\", \"unix-composability\"]

[[decide.order]]
prefer = \"defense-in-depth\"
over = \"economy-of-mechanism\"
why = \"A second control is worth the larger mechanism here.\"

[[decide.order]]
prefer = \"unix-composability\"
over = \"defense-in-depth\"
why = \"Each layer is a separate command.\"
";

#[test]
fn an_adopted_list_with_every_conflict_ordered_is_printed_and_zero() {
    let output = check(&decide_fixture(ORDERED), &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let printed = stdout(&output);
    assert!(
        printed.contains("adopted 3 record(s) for design rulings"),
        "{printed}"
    );
    assert!(
        printed.contains("order  defense-in-depth over economy-of-mechanism: A second control"),
        "{printed}"
    );
}

#[test]
fn the_json_report_carries_the_adopted_list() {
    let output = check(&decide_fixture(ORDERED), &["--json"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report.pointer("/decide/adopt/2").unwrap(),
        "unix-composability"
    );
    assert_eq!(
        report.pointer("/decide/order/0/prefer").unwrap(),
        "defense-in-depth"
    );
}

#[test]
fn an_adopted_conflict_with_no_order_is_one() {
    let output = check(
        &decide_fixture("[decide]\nadopt = [\"economy-of-mechanism\", \"defense-in-depth\"]\n"),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output)
            .contains("defense-in-depth and economy-of-mechanism are both adopted and conflict"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_order_over_a_pair_that_does_not_conflict_is_one() {
    let output = check(
        &decide_fixture(
            "[decide]\nadopt = [\"economy-of-mechanism\", \"unix-composability\"]\n\n\
             [[decide.order]]\nprefer = \"unix-composability\"\nover = \"economy-of-mechanism\"\n\
             why = \"no conflict to settle\"\n",
        ),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("do not name each other in conflicts_with"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_order_naming_a_record_not_adopted_is_one() {
    let output = check(
        &decide_fixture(
            "[decide]\nadopt = [\"economy-of-mechanism\"]\n\n\
             [[decide.order]]\nprefer = \"defense-in-depth\"\nover = \"economy-of-mechanism\"\n\
             why = \"stale\"\n",
        ),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("orders defense-in-depth, which this repository does not adopt"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_pair_ordered_twice_is_one() {
    let output = check(
        &decide_fixture(&format!(
            "{ORDERED}\n[[decide.order]]\nprefer = \"economy-of-mechanism\"\n\
             over = \"defense-in-depth\"\nwhy = \"the other way\"\n"
        )),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("order[0] already orders this pair"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_adopted_id_the_catalog_lacks_is_one() {
    let output = check(
        &decide_fixture("[decide]\nadopt = [\"no-such-principle\"]\n"),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("unknown principle id \"no-such-principle\""),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_malformed_decide_table_is_two() {
    for (decide, says) in [
        (
            "[decide]\nadopted = [\"economy-of-mechanism\"]\n",
            "adopted",
        ),
        (
            "[decide]\nadopt = [\"economy-of-mechanism\", \"economy-of-mechanism\"]\n",
            "twice",
        ),
        (
            "[decide]\nadopt = [\"economy-of-mechanism\"]\n\n[[decide.order]]\n\
             prefer = \"economy-of-mechanism\"\nover = \"defense-in-depth\"\n",
            "why",
        ),
        (
            "[decide]\nadopt = [\"economy-of-mechanism\"]\n\n[[decide.order]]\n\
             prefer = \"economy-of-mechanism\"\nover = \"defense-in-depth\"\nwhy = \" \"\n",
            "blank `why`",
        ),
    ] {
        let output = check(&decide_fixture(decide), &[]);
        assert_eq!(code(&output), 2, "{decide}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(says),
            "{decide}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn an_undeclared_specification_is_absent_from_the_json_report() {
    let output = check(&decide_fixture(ORDERED), &["--json"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report.pointer("/decide/specification"), None, "{report}");
    assert!(!stdout(&check(&decide_fixture(ORDERED), &[])).contains("specification"));
}

#[test]
fn a_specification_in_this_repository_is_printed_and_reported() {
    let root = decide_fixture(&format!(
        "{ORDERED}\n[decide.specification]\npath = \"requirements\"\n"
    ));
    write(&root, "requirements/rulings.md", "`req~one~1`\n");
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output)
            .contains("specification for design rulings ([decide.specification]): requirements\n"),
        "{}",
        stdout(&output)
    );
    let json = check(&root, &["--json"]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(
        report.pointer("/decide/specification/path").unwrap(),
        "requirements"
    );
    assert_eq!(report.pointer("/decide/specification/repository"), None);
}

#[test]
fn a_specification_in_another_repository_names_it_and_its_latest_tag() {
    let output = check(
        &decide_fixture(&format!(
            "{ORDERED}\n[decide.specification]\nrepository = \"example-org/docs\"\n\
             path = \"requirements/\"\n"
        )),
        &["--json"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report.pointer("/decide/specification/repository").unwrap(),
        "example-org/docs"
    );
    let printed = stdout(&check(
        &decide_fixture(&format!(
            "{ORDERED}\n[decide.specification]\nrepository = \"example-org/docs\"\n\
             path = \"requirements/\"\n"
        )),
        &[],
    ));
    assert!(
        printed.contains("requirements/ in example-org/docs, at its latest tag"),
        "{printed}"
    );
}

#[test]
fn a_specification_missing_from_this_repository_is_one() {
    let output = check(
        &decide_fixture(&format!(
            "{ORDERED}\n[decide.specification]\npath = \"requirements\"\n"
        )),
        &[],
    );
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("specification: \"requirements\" does not exist"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_malformed_specification_is_two() {
    for (specification, says) in [
        ("path = \" \"\n", "blank `path`"),
        ("path = \"/etc/spec\"\n", "not relative"),
        ("path = \"../docs\"\n", "not relative"),
        (
            "path = \"spec\"\nrepository = \"docs\"\n",
            "not `owner/name`",
        ),
        (
            "path = \"spec\"\nrepository = \"a/b/c\"\n",
            "not `owner/name`",
        ),
        ("path = \"spec\"\nrev = \"v1\"\n", "rev"),
        ("repository = \"example-org/docs\"\n", "path"),
    ] {
        let decide = format!("{ORDERED}\n[decide.specification]\n{specification}");
        let output = check(&decide_fixture(&decide), &[]);
        assert_eq!(code(&output), 2, "{decide}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(says),
            "{decide}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn an_adopt_entry_with_a_why_prints_it_beside_the_id() {
    let output = check(
        &decide_fixture(
            "[decide]\nadopt = [\n    \"economy-of-mechanism\",\n    \
             { id = \"unix-composability\", why = \"every gate here is a separate command\" },\n]\n",
        ),
        &[],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let printed = stdout(&output);
    assert!(printed.contains("adopted 2 record(s)"), "{printed}");
    assert!(printed.contains("\n  economy-of-mechanism\n"), "{printed}");
    assert!(
        printed.contains("\n  unix-composability: every gate here is a separate command\n"),
        "{printed}"
    );
}

#[test]
fn the_json_report_keeps_each_adopt_entry_in_its_written_form() {
    let output = check(
        &decide_fixture(
            "[decide]\nadopt = [\"economy-of-mechanism\", \
             { id = \"unix-composability\", why = \"separate commands\" }]\n",
        ),
        &["--json"],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report.pointer("/decide/adopt/0").unwrap(),
        "economy-of-mechanism"
    );
    assert_eq!(
        report.pointer("/decide/adopt/1/why").unwrap(),
        "separate commands"
    );
}

#[test]
fn an_adopt_entry_of_the_wrong_shape_is_two_and_named() {
    for (entry, says) in [
        (
            "{ id = \"economy-of-mechanism\", why = \"  \" }",
            "\"economy-of-mechanism\" has a blank `why`",
        ),
        (
            "{ id = \"economy-of-mechanism\", because = \"small\" }",
            "unknown field `because`",
        ),
        ("1", "expected a record id, or a table `{ id, why }`"),
    ] {
        let decide = format!("[decide]\nadopt = [{entry}]\n");
        let output = check(&decide_fixture(&decide), &[]);
        assert_eq!(code(&output), 2, "{decide}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(says),
            "{decide}: {}",
            stderr(&output)
        );
    }
}

/// Whether a `why` copies the record is a question about the catalog this
/// binary carries, so `uphold check` answers it at exit 1, as it does an
/// unknown id; the policy still loads for every other command.
#[test]
fn an_adopt_why_that_copies_the_record_is_one() {
    // `economy-of-mechanism`'s own text, copied.
    let summary = "Keep a protection mechanism small and simple enough that every path through \
                   it can be inspected and tested.";
    let claim = "A mechanism whose errors stay invisible in normal use must be small and simple \
                 enough to verify completely, because its flaws surface only under the attack or \
                 accident it exists to stop.";
    for (text, field) in [(summary, "summary"), (claim, "claim")] {
        let decide =
            format!("[decide]\nadopt = [{{ id = \"economy-of-mechanism\", why = \"{text}\" }}]\n");
        let output = check(&decide_fixture(&decide), &[]);
        assert_eq!(code(&output), 1, "{decide}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(&format!(
                "adopt: \"economy-of-mechanism\" has a `why` that is the record's `{field}`"
            )),
            "{decide}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn a_decide_table_in_an_inherited_file_is_two() {
    let root = workspace();
    write(
        &root,
        "policy/principles.toml",
        "[inherit]\npaths = [\"policy/extra.toml\"]\n",
    );
    write(
        &root,
        "policy/extra.toml",
        "[decide]\nadopt = [\"economy-of-mechanism\"]\n",
    );
    write(&root, "policy/upheld.toml", "# nothing claimed yet\n");
    write(&root, ".pre-commit-config.yaml", PRE_COMMIT);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Move it to the policy of the repository it decides for"),
        "{}",
        stderr(&output)
    );
}

// ── against a base: `--base <dir>` ───────────────────────────────────

/// The checkout a change is compared against. Its own policy and hook
/// configuration, because what it enforced is established there.
fn base_with(pre_commit: &str, policy: &str, upheld: Option<&str>) -> PathBuf {
    let root = workspace();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    write(&root, "policy/principles.toml", policy);
    write(&root, ".pre-commit-config.yaml", pre_commit);
    if let Some(upheld) = upheld {
        write(&root, "policy/upheld.toml", upheld);
    }
    root
}

const LOCAL_CLAIM: &str = "\
[[enforce]]
principle = \"explicit-unknown\"
rule = \"my-own-check\"
";

const GUARD_CLAIM: &str = "\
[[enforce]]
principle = \"fail-safe-defaults\"
rule = \"prevent-public-push\"
";

fn against(head: &Path, base: &Path) -> Output {
    check(head, &["--base", base.to_str().unwrap()])
}

#[test]
fn a_renamed_hook_keeps_its_claim_in_one_change() {
    // The case `--base` exists for. Judged with the base's claims, the rename
    // needs two changes: one adding the new id and moving the claim, one
    // deleting the old hook. The claim is about the principle, and the
    // principle is still enforced, at the same seam.
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(
        &head,
        ".pre-commit-config.yaml",
        &PRE_COMMIT.replace("my-own-check", "my-renamed-check"),
    );
    write(
        &head,
        "policy/upheld.toml",
        &LOCAL_CLAIM.replace("my-own-check", "my-renamed-check"),
    );
    let output = against(&head, &base);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("still enforced here, at the same seams"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_claim_dropped_since_the_base_is_refused() {
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    // Without the base the empty declaration is clean, so the refusal below
    // is the comparison and nothing else.
    assert_eq!(code(&check(&head, &[])), 0);
    let output = against(&head, &base);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("\"explicit-unknown\" was enforced at the base")
            && stderr(&output).contains("no claim here keeps it"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_claim_moved_to_another_seam_is_refused() {
    // Still claimed, by a hook that exists -- but no longer by the pre-push
    // guard. A claim may change which rule enforces a principle; it may not
    // move the principle off a seam the base enforced it at.
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some(GUARD_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &head,
        "policy/upheld.toml",
        &GUARD_CLAIM.replace("prevent-public-push", "my-own-check"),
    );
    assert_eq!(code(&check(&head, &[])), 0);
    let output = against(&head, &base);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("and nothing here enforces it there"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_claim_the_base_could_not_reconcile_is_not_required_here() {
    // Only what the base actually enforced is kept. A claim already false at
    // the base enforced nothing there.
    let base = base_with(
        PRE_COMMIT,
        GUARD_POLICY,
        Some(&LOCAL_CLAIM.replace("my-own-check", "a-hook-nobody-installed")),
    );
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    let output = against(&head, &base);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_base_that_declares_nothing_keeps_nothing() {
    let base = base_with(PRE_COMMIT, GUARD_POLICY, None);
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    let output = against(&head, &base);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("declares no claims, so there is nothing to keep"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_base_that_cannot_be_evaluated_is_two_not_zero() {
    // "Could not read what the base enforced" must never become "the base
    // enforced nothing", which would pass every dropped claim.
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some("[[enforce]\n"));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    assert_eq!(code(&against(&head, &base)), 2);
}

#[test]
fn a_base_with_no_policy_is_two_not_zero() {
    let base = workspace();
    std::fs::create_dir_all(base.join(".git")).unwrap();
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    let output = against(&head, &base);
    assert_eq!(code(&output), 2, "{}", stdout(&output));
    assert!(stderr(&output).contains("--base"), "{}", stderr(&output));
}

#[test]
fn base_takes_a_directory_and_not_coverage() {
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, "policy/upheld.toml", "");
    assert_eq!(code(&check(&head, &["--base"])), 2);
    assert_eq!(code(&check(&head, &["--coverage", "--base", "x"])), 2);
    assert_eq!(code(&check(&head, &["--json", "--json"])), 2);
}

#[test]
fn base_and_json_together_report_the_refusal_in_the_document() {
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    let output = check(&head, &["--json", "--base", base.to_str().unwrap()]);
    assert_eq!(code(&output), 1);
    let document: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(
        document.get("verdict").and_then(serde_json::Value::as_str),
        Some("violations")
    );
    let first = document
        .get("violations")
        .and_then(|violations| violations.get(0))
        .and_then(serde_json::Value::as_str)
        .unwrap();
    assert!(first.contains("no claim here keeps it"), "{document}");
}

#[test]
fn a_base_path_without_a_policy_is_never_this_trees_own() {
    // A path under this tree that holds no policy must not be resolved upward
    // to this tree's policy: that compares the head with itself and passes.
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    std::fs::create_dir_all(head.join("nested")).unwrap();
    assert_eq!(code(&against(&head, &head.join("nested"))), 2);
    assert_eq!(code(&against(&head, &head.join("not-there"))), 2);
}

#[test]
fn a_base_declaration_that_is_a_directory_is_unreadable_not_absent() {
    let base = base_with(PRE_COMMIT, GUARD_POLICY, None);
    std::fs::create_dir_all(base.join("policy/upheld.toml")).unwrap();
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(&head, "policy/upheld.toml", "");
    assert_eq!(code(&against(&head, &base)), 2);
}

#[test]
fn an_unknown_base_is_two_even_beside_a_refused_claim() {
    // A refusal here must not outrank "the comparison could not be made":
    // read as 1, it says the comparison ran.
    let base = base_with(PRE_COMMIT, GUARD_POLICY, Some("[[enforce]\n"));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", PRE_COMMIT);
    write(
        &head,
        "policy/upheld.toml",
        &LOCAL_CLAIM.replace("my-own-check", "a-hook-nobody-installed"),
    );
    assert_eq!(code(&check(&head, &[])), 1);
    assert_eq!(code(&against(&head, &base)), 2);
}

// ── a local hook's stage ─────────────────────────────────────────────

/// `PRE_COMMIT` with the repository's own hook pinned at `stages`.
fn local_at(stages: &str) -> String {
    PRE_COMMIT.replace(
        "        name: my own check\n",
        &format!("        name: my own check\n        stages: {stages}\n"),
    )
}

#[test]
fn a_local_hook_moved_to_manual_since_the_base_is_refused() {
    // The hook still exists, so the claim still names a rule that is here.
    // It now fires only when someone runs it, which is a weaker claim than the
    // base made, and is refused like a dropped one.
    let base = base_with(&local_at("[pre-commit]"), GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", &local_at("[manual]"));
    write(&head, "policy/upheld.toml", LOCAL_CLAIM);
    assert_eq!(code(&check(&head, &[])), 0);
    let output = against(&head, &base);
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("a hook installed here at pre-commit")
            && stderr(&output).contains("and nothing here enforces it there"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_local_hook_given_another_stage_beside_its_own_is_kept() {
    let base = base_with(&local_at("[pre-commit]"), GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(
        &head,
        ".pre-commit-config.yaml",
        &local_at("[pre-commit, pre-push]"),
    );
    write(&head, "policy/upheld.toml", LOCAL_CLAIM);
    let output = against(&head, &base);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_legacy_stage_name_is_the_git_hook_it_names() {
    // pre-commit still accepts `commit` for `pre-commit`; renaming one to the
    // other moves nothing.
    let base = base_with(&local_at("[commit]"), GUARD_POLICY, Some(LOCAL_CLAIM));
    let head = workspace();
    write(&head, "policy/principles.toml", GUARD_POLICY);
    write(&head, ".pre-commit-config.yaml", &local_at("[pre-commit]"));
    write(&head, "policy/upheld.toml", LOCAL_CLAIM);
    let output = against(&head, &base);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn a_claim_on_a_local_hook_at_manual_says_where_it_runs() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(&root, ".pre-commit-config.yaml", &local_at("[manual]"));
    write(&root, "policy/upheld.toml", LOCAL_CLAIM);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("a hook installed here at manual"), "{out}");
    assert!(
        out.contains("my-own-check runs only at manual, which no git hook runs"),
        "{out}"
    );
}

#[test]
fn a_local_hook_without_a_stage_takes_the_default_stages() {
    let root = workspace();
    write(&root, "policy/principles.toml", GUARD_POLICY);
    write(
        &root,
        ".pre-commit-config.yaml",
        &format!("default_stages: [pre-push]\n{PRE_COMMIT}"),
    );
    write(&root, "policy/upheld.toml", LOCAL_CLAIM);
    let output = check(&root, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("a hook installed here at pre-push"),
        "{}",
        stdout(&output)
    );
}
