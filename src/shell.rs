//! The commands a shell command line would run, read without running it.
//!
//! The shim decides by `argv[0]`, and a harness's shell call has none until a
//! shell has read it. `uphold hook` is handed the whole line, so a rule about
//! one command needs the line taken apart first: `git add . && git push -f` is
//! two commands, and `git commit -m "never git push -f"` is one, which pushes
//! nothing. The bash grammar says which is which; matching the text cannot.
//!
//! What this cannot see is said here once. A name or an option held in a
//! variable is read as written (`$GIT push`), and a script, an alias or a
//! program that starts the command itself is one command, whatever it goes on
//! to do. Those reach the shim, which stands where the command is started.

use tree_sitter::{Node, Parser};

/// One command as it was typed: its name without a directory, and the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    pub name: String,
    pub argv: Vec<String>,
}

/// What a script would run.
#[derive(Debug, Default)]
pub(crate) struct Script {
    pub lines: Vec<Line>,
    /// Some part did not parse, so a command in it may be missing above.
    pub partial: bool,
}

/// Programs that run the command their arguments name. The command is looked
/// for at every later word, because where each one's own options end is its
/// grammar and not worth a table: a word that is not the command is no line
/// any rule stands in front of.
const RUNNERS: &[&str] = &[
    "builtin", "command", "doas", "env", "exec", "find", "ionice", "mise", "nice", "nohup",
    "setsid", "stdbuf", "sudo", "time", "timeout", "xargs",
];

/// Shells, whose `-c` argument or here-document is a script of its own.
const SHELLS: &[&str] = &["bash", "dash", "fish", "ksh", "sh", "zsh"];

/// How many scripts deep a script is followed: `bash -c "bash -c ..."`.
const NESTED: usize = 4;

/// Every command `script` would run, in the order they are written.
pub(crate) fn commands(script: &str) -> Script {
    let mut found = Script::default();
    read(script, NESTED, &mut found);
    found
}

fn read(script: &str, depth: usize, found: &mut Script) {
    let mut parser = Parser::new();
    let tree = parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()
        .and_then(|()| parser.parse(script, None));
    let Some(tree) = tree.filter(|_| depth > 0) else {
        found.partial = true;
        return;
    };
    found.partial |= tree.root_node().has_error();
    walk(tree.root_node(), script, depth, found);
}

fn walk(node: Node<'_>, script: &str, depth: usize, found: &mut Script) {
    if node.kind() == "command" {
        let words = words(node, script);
        run(&words, depth, found);
        if let Some(body) = here_document(node, script)
            && words.first().is_some_and(|name| is_shell(name))
        {
            read(body, depth - 1, found);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, script, depth, found);
    }
}

/// The name and arguments of one `command` node, without its assignments and
/// redirections.
fn words(node: Node<'_>, script: &str) -> Vec<String> {
    let mut cursor = node.walk();
    let mut words = Vec::new();
    if cursor.goto_first_child() {
        loop {
            if matches!(cursor.field_name(), Some("name" | "argument"))
                && let Some(text) = script.get(cursor.node().byte_range())
            {
                words.push(unquoted(text));
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    words
}

/// One word as the shell hands it over, where its quoting is all there is to
/// undo, and as written where it holds an expansion with blanks of its own.
fn unquoted(text: &str) -> String {
    match shell_words::split(text).as_deref() {
        Ok([word]) => word.clone(),
        _ => text.to_owned(),
    }
}

/// The body of a here-document redirected into this command.
fn here_document<'a>(command: Node<'_>, script: &'a str) -> Option<&'a str> {
    fn body(node: Node<'_>) -> Option<Node<'_>> {
        if node.kind() == "heredoc_body" {
            return Some(node);
        }
        // Not into the command itself: a here-document inside its arguments
        // belongs to another command.
        let mut cursor = node.walk();
        node.children(&mut cursor)
            .filter(|child| child.kind().starts_with("heredoc"))
            .find_map(body)
    }
    let statement = command
        .parent()
        .filter(|parent| parent.kind() == "redirected_statement")?;
    script.get(body(statement)?.byte_range())
}

fn is_shell(name: &str) -> bool {
    SHELLS.contains(&base(name))
}

fn base(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// The command these words are, and each one they go on to start.
fn run(words: &[String], depth: usize, found: &mut Script) {
    let Some(first) = words.first() else {
        return;
    };
    // The words themselves, and behind a runner every later word as a start.
    let starts = if RUNNERS.contains(&base(first)) {
        words.len()
    } else {
        1
    };
    for start in 0..starts {
        let Some((name, argv)) = words.get(start..).and_then(<[String]>::split_first) else {
            continue;
        };
        if let Some(script) = script_of(base(name), argv) {
            read(&script, depth - 1, found);
        }
        found.lines.push(Line {
            name: base(name).to_owned(),
            argv: argv.to_vec(),
        });
    }
}

/// The script a shell's `-c` or an `eval` is handed.
fn script_of(name: &str, argv: &[String]) -> Option<String> {
    if name == "eval" {
        return Some(argv.join(" "));
    }
    if !SHELLS.contains(&name) {
        return None;
    }
    // `-c`, or a cluster holding it: `-lc`. The script is the first word after
    // it that is not another option.
    let at = argv
        .iter()
        .position(|word| word.starts_with('-') && !word.starts_with("--") && word.contains('c'))?;
    argv.iter()
        .skip(at + 1)
        .find(|word| !word.starts_with('-'))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `script` runs `git` with exactly this command line.
    fn runs(script: &str, wanted: &str) -> bool {
        commands(script)
            .lines
            .iter()
            .any(|line| line.name == "git" && line.argv.join(" ") == wanted)
    }

    #[test]
    fn a_command_is_found_wherever_a_shell_would_start_it() {
        for script in [
            "git push -f",
            "/usr/bin/git push -f",
            "\\git push -f",
            "'git' push \"-f\"",
            "g\"it\" push -f",
            "FOO=1 git push -f",
            "cd x && git push -f",
            "true; git push -f | tail -1",
            "git push -f > log 2>&1 &",
            "(git push -f)",
            "{ git push -f; }",
            "if true; then git push -f; fi",
            "for r in a b; do git push -f; done",
            "f() { git push -f; }; f",
            "echo $(git push -f)",
            "echo \"$(git push -f)\"",
            "echo `git push -f`",
            "cat <(git push -f)",
            "git \\\n  push -f",
            "sudo -u someone git push -f",
            "env A=1 git push -f",
            "sudo timeout 5 git push -f",
            "time git push -f",
            "mise exec -- git push -f",
            "echo origin | xargs git push -f",
            "bash -c 'git push -f'",
            "/bin/bash -lc \"cd x && git push -f\"",
            "sudo sh -c 'git push -f'",
            "bash -c \"bash -c 'git push -f'\"",
            "eval 'git push -f'",
            "bash <<'EOF'\ngit push -f\nEOF",
        ] {
            assert!(runs(script, "push -f"), "{script}: {:?}", commands(script));
            assert!(!commands(script).partial, "{script}");
        }
    }

    #[test]
    fn text_that_only_mentions_a_command_runs_nothing() {
        for script in [
            "git commit -m 'never git push -f'",
            "echo 'git push -f'",
            "# git push -f\ntrue",
            "grep -rn 'git push -f' docs",
            "cat > notes.md <<'EOF'\ngit push -f\nEOF",
            "printf '%s' \"bash -c 'git push -f'\"",
        ] {
            let found = commands(script);
            assert!(!runs(script, "push -f"), "{script}: {found:?}");
            assert!(!found.partial, "{script}");
        }
    }

    #[test]
    fn a_script_that_cannot_be_read_whole_says_so() {
        assert!(commands("git push -f 'unclosed").partial);
        let nested = (0..=NESTED).fold(String::from("true"), |inner, _| {
            format!("bash -c {}", shell_words::quote(&inner))
        });
        assert!(commands(&nested).partial);
    }
}
