//! The commands of a shell call, asked the rules about a command line.
//!
//! A rule naming the `argv` subject is about a command, not about text, and a
//! shell call is where an agent types one. The rule is asked here about each
//! command the call would run, in the words the shim would have been handed,
//! so one ban holds at both: at the shim for every caller that starts the
//! command by name, and here for the same command spelled by its path, or
//! typed where no shim is on PATH.

use crate::config::{Policy, Rule};
use crate::error::Result;
use crate::shim::{Shim, Subject};
use crate::text::{Answer, Judgment, Verdict, asked};

/// The harness tools that run a shell command, and where in the call's input
/// the command is. Claude Code and Codex use one name and one key.
const SHELL_TOOLS: &[(&str, &str)] = &[("Bash", "/command")];

/// The command line a tool call hands a shell, if that is what the call is.
pub(super) fn line<'a>(tool: &str, input: Option<&'a serde_json::Value>) -> Option<&'a str> {
    let (_, pointer) = SHELL_TOOLS.iter().find(|(name, _)| *name == tool)?;
    input?.pointer(pointer)?.as_str()
}

/// Ask every rule about a command line about each command `script` would run.
///
/// One answer a rule, under the subject kind `argv`: a record says which rule
/// was asked, never what was typed. A rule is out of scope for a call that
/// runs nothing it stands in front of.
pub(super) fn judge(
    policy: &Policy,
    script: &str,
    ledger: &mut Vec<Judgment>,
) -> Result<Vec<Verdict>> {
    let rules: Vec<&Rule> = policy
        .rules
        .iter()
        .filter(|rule| rule.judges_shell_commands())
        .collect();
    if rules.is_empty() {
        return Ok(Vec::new());
    }
    let read = crate::shell::commands(script);
    if read.partial {
        // Said and not refused. A shell reads more than one grammar does, and
        // a hook that refuses a call it only half read is a hook somebody
        // removes; the shim still stands in front of what was not read.
        eprintln!(
            "uphold hook: part of this shell command did not parse, so a command in that part \
             was asked no rule here. That is partial coverage, not a pass."
        );
    }
    // Each command as its shim reads it, where the policy declares one, and
    // whether the shim asks its checkers about it. A command line the table's
    // `match` does not name is one the shim runs without asking anything, and
    // a rule the shim consults has the same answer here. A rule kept from the
    // shim is not behind the table, and `match` says nothing about it.
    let lines: Vec<(&str, Option<&Shim>, Vec<String>, bool)> = read
        .lines
        .iter()
        .map(|line| {
            let shim = policy.shims.iter().find(|shim| shim.command == line.name);
            let (argv, named) = shim.map_or_else(
                || (line.argv.clone(), true),
                |shim| shim.as_read(&line.argv),
            );
            (line.name.as_str(), shim, argv, named)
        })
        .collect();
    let mut verdicts = Vec::new();
    for rule in rules {
        let subject = Some(Subject::ARGV);
        if let Some(allowed) = crate::guard::allowed(&rule.id) {
            eprintln!("uphold: {} bypassed by UPHOLD_ALLOW", rule.id);
            ledger.push(Judgment::of(rule, subject, Answer::Bypass(allowed)));
            continue;
        }
        let mut consulted = false;
        let mut found: Vec<String> = Vec::new();
        let shimmed = rule.consulted_by_a_shim();
        for (name, shim, argv, named) in &lines {
            if (shimmed && !named)
                || !rule.stands_before(name, argv)
                || !crate::shim::applies_everywhere(rule, *shim)
            {
                continue;
            }
            consulted = true;
            let typed = Subject {
                kind: Subject::ARGV,
                value: argv.join(" "),
                added: None,
            };
            let finding = asked(
                ledger,
                rule,
                subject,
                crate::shim::pattern_finding(rule, &typed),
            )?;
            let finding = finding.map(|finding| {
                if policy.redact_matches {
                    format!(
                        "{}: the argv subject of `{name}`: [REDACTED_MATCH]",
                        rule.id
                    )
                } else {
                    format!("{finding} (in a `{name}` command)")
                }
            });
            if let Some(finding) = finding.filter(|finding| !found.contains(finding)) {
                found.push(finding);
            }
        }
        let answer = if !found.is_empty() {
            let verdict = Verdict::Rule(crate::report::Failure::new(
                &rule.id,
                rule.message(),
                found.join("\n"),
            ));
            verdicts.push(verdict.clone());
            Answer::Refused(verdict)
        } else if consulted {
            Answer::Pass
        } else {
            Answer::OutOfScope
        };
        ledger.push(Judgment::of(rule, subject, answer));
    }
    Ok(verdicts)
}
