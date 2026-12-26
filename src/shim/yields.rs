//! What a `[[shim]]` table can hand a rule, asked of the table alone.
//!
//! A rule behind a shim is asked once per subject the shim collects, so a rule
//! whose kinds the table never collects is asked nothing and refuses nothing,
//! while the policy reads as though it were in force. The loader refuses such a
//! rule and `uphold check` does not credit the shim for it, both from here.
//!
//! Every answer errs towards `true`. Whether an invocation carries a body is
//! known only when it is typed; what is decided here is that no invocation
//! could, and a doubt is not that.

use super::{Collect, FORGE_API_COMMANDS, Shim, VerbFlags, head_status};
use crate::config::Rule;

impl Shim {
    /// Whether this table can hand `rule` anything to judge, on some command
    /// line the rule's `command.before` names.
    pub(crate) fn feeds(&self, rule: &Rule) -> bool {
        rule.command
            .iter()
            .flat_map(|where_| where_.before.iter())
            .any(|line| {
                let mut words = line.split_whitespace();
                if words.next() != Some(self.command.as_str()) {
                    return false;
                }
                let path: Vec<&str> = words.collect();
                rule.judges_the_invocation()
                    || Rule::SUBJECT_KINDS
                        .iter()
                        .any(|kind| rule.selects_subject(kind) && self.yields(kind, &path))
            })
    }

    /// Whether some invocation under `path` can carry a subject of this kind.
    fn yields(&self, kind: &str, path: &[&str]) -> bool {
        // A forge CLI's bodies, titles and assets are read by its own grammar
        // and off `api` fields, beside whatever flags the table names.
        let forge = FORGE_API_COMMANDS.contains(&self.command.as_str());
        let flags = matches!(self.collect, Collect::Flags | Collect::HeadStatus);
        match kind {
            "argv" => self.yields_argv(path),
            "ref" => self.collect == Collect::GitRefs,
            head_status::KIND => self.collect == Collect::HeadStatus && !self.contexts.is_empty(),
            "path" => {
                self.collect == Collect::NpmPackage
                    || (flags && self.names_a_flag(&self.path_flags, |verb| &verb.path_flags))
            }
            "text" => {
                forge
                    || self.collect == Collect::NpmPackage
                    || (flags
                        && (self.editor_env.is_some()
                            || self.names_a_flag(&self.text_flags, |verb| &verb.text_flags)
                            || self.names_a_flag(&self.message_flags, |verb| &verb.message_flags)
                            || self.names_a_flag(&self.file_flags, |verb| &verb.file_flags)))
            }
            "title" => {
                forge
                    || (flags
                        && (self.editor_env.is_some()
                            || self.names_a_flag(&self.title_flags, |verb| &verb.title_flags)
                            || self.names_a_flag(&self.message_flags, |verb| &verb.message_flags)))
            }
            // `tool` is the harness hook's subject. No shim has one.
            _ => false,
        }
    }

    /// Whether the table, or any verb's own vocabulary, names a flag of one
    /// list.
    fn names_a_flag(&self, table: &[String], of: impl Fn(&VerbFlags) -> &Vec<String>) -> bool {
        !table.is_empty() || self.verbs.iter().any(|verb| !of(verb).is_empty())
    }

    /// `argv_subject` for the verbs `path` names, resolved as `for_verb` does:
    /// the first entry naming the verb decides, and the table where none does.
    fn yields_argv(&self, path: &[&str]) -> bool {
        // `api` is collected by its own grammar, which hands no `argv`.
        if path.first() == Some(&"api") && FORGE_API_COMMANDS.contains(&self.command.as_str()) {
            return false;
        }
        for entry in &self.verbs {
            if entry.match_.iter().any(|named| covers(named, path)) {
                return entry.argv_subject.unwrap_or(self.argv_subject);
            }
            if entry.argv_subject == Some(true)
                && entry.match_.iter().any(|named| meets(named, path))
            {
                return true;
            }
        }
        self.argv_subject
    }
}

/// Whether a `verb:noun` entry names every invocation under `path`.
fn covers(named: &str, path: &[&str]) -> bool {
    named.split_once(':').is_some_and(|(verb, noun)| {
        path.first() == Some(&verb) && (noun == "*" || path.get(1) == Some(&noun))
    })
}

/// Whether a `verb:noun` entry names some invocation under `path`.
///
/// A path of one word that is not the verb is a doubt: `command.before` matches
/// its words anywhere after the command, so the word may be the noun.
fn meets(named: &str, path: &[&str]) -> bool {
    named
        .split_once(':')
        .is_some_and(|(verb, noun)| match path {
            [] => true,
            [first] => *first == verb || noun == "*" || *first == noun,
            [first, second, ..] => *first == verb && (noun == "*" || *second == noun),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table for `command`, with the keys given.
    fn table(command: &str, keys: &str) -> Shim {
        toml::from_str(&format!("command = \"{command}\"\n{keys}")).unwrap()
    }

    #[test]
    fn each_kind_is_yielded_by_the_field_that_collects_it() {
        // (command, keys, the kinds some `<command> push` can carry)
        let cases: &[(&str, &str, &[&str])] = &[
            ("git", "", &[]),
            ("git", "argv_subject = true", &["argv"]),
            ("git", "collect = \"git-refs\"", &["ref"]),
            // The refs replace what the flags collected.
            (
                "git",
                "collect = \"git-refs\"\ntext_flags = [\"-m\"]",
                &["ref"],
            ),
            ("npm", "collect = \"npm-package\"", &["text", "path"]),
            ("x", "text_flags = [\"-b\"]", &["text"]),
            ("x", "file_flags = [\"-F\"]", &["text"]),
            ("x", "title_flags = [\"-t\"]", &["title"]),
            ("x", "message_flags = [\"-m\"]", &["text", "title"]),
            ("x", "path_flags = [\"-p\"]", &["path"]),
            ("x", "editor_env = \"EDITOR\"", &["text", "title"]),
            (
                "x",
                "[[verbs]]\nmatch = [\"a:b\"]\ntitle_flags = [\"-t\"]",
                &["title"],
            ),
            ("gh", "", &["text", "title"]),
            // The collector with no context to read reads nothing.
            ("gh", "collect = \"head-status\"", &["text", "title"]),
            (
                "gh",
                "collect = \"head-status\"\ncontexts = [\"gate\"]",
                &["text", "title", "status"],
            ),
        ];
        for (command, keys, expected) in cases {
            let shim = table(command, keys);
            let yielded: Vec<&str> = Rule::SUBJECT_KINDS
                .into_iter()
                .filter(|kind| shim.yields(kind, &["push"]))
                .collect();
            let mut wanted = expected.to_vec();
            wanted.sort_by_key(|kind| Rule::SUBJECT_KINDS.iter().position(|known| known == kind));
            assert_eq!(yielded, wanted, "{command}: {keys}");
        }
    }

    #[test]
    fn the_command_line_is_yielded_for_the_verbs_that_ask_for_it() {
        let on = "[[verbs]]\nmatch = [\"release:create\"]\nargv_subject = true";
        let off = "argv_subject = true\n[[verbs]]\nmatch = [\"pr:*\"]\nargv_subject = false";
        let silent = "argv_subject = true\n[[verbs]]\nmatch = [\"pr:*\"]\ntext_flags = [\"-b\"]";
        let cases: &[(&str, &[&str], bool)] = &[
            (on, &["release", "create"], true),
            (on, &["release"], true),
            (on, &["create"], true),
            (on, &[], true),
            (on, &["release", "edit"], false),
            (on, &["pr", "create"], false),
            (off, &["pr", "create"], false),
            (off, &["pr"], false),
            (off, &["issue"], true),
            (off, &[], true),
            // An entry that says nothing of `argv_subject` keeps the table's.
            (silent, &["pr", "create"], true),
            ("argv_subject = true", &["api"], false),
        ];
        for (keys, path, expected) in cases {
            assert_eq!(
                table("gh", keys).yields_argv(path),
                *expected,
                "{keys}: {path:?}"
            );
        }
        // `api` is a forge CLI's verb and nobody else's.
        assert!(table("x", "argv_subject = true").yields_argv(&["api"]));
    }
}
