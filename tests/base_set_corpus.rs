//! The corpus: lines every promoted base rule must still refuse.
//!
//! A rule that stops matching produces NO OUTPUT AT ALL. The gate goes green,
//! stays green, and nothing anywhere says the check has stopped working -- which
//! makes a narrowed regex the one edit in this repository that cannot be caught
//! by reading a report. Every other failure here is loud; this one is the
//! absence of a report.
//!
//! These rules were promoted into `policy/base/` out of dozens of hand-copies in
//! consuming repositories, and the copies are what the samples below are drawn
//! from: the forms that were actually being refused before the promotion, one
//! per alternative in each pattern. A pattern edited in a way that drops one of
//! them fails here rather than in sixty-five repositories months later.
//!
//! Two properties, and the second is the one that keeps this file honest:
//!
//! * every sample under `refuses` is refused, BY THE RULE NAMED -- not by some
//!   other rule in the same set that happens to match it too;
//! * every content rule the bundled sets ship appears here. A rule added to a
//!   set with no corpus line fails this test, so the corpus cannot quietly fall
//!   behind the sets it describes.

#![expect(
    clippy::let_underscore_must_use,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "A CLI test asserts on the outcome; a panic in the harness that builds the fixture IS the failure report, and there is no caller to hand a Result to"
)]

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// One rule's corpus: what it must refuse, and what it must not.
struct Case {
    set: &'static str,
    rule: &'static str,
    /// Where the sample has to live for the rule to select it. A rule scoped to
    /// `*.md` says nothing about a `.rs` file, and a corpus that ignored that
    /// would be testing the glob rather than the pattern.
    path: &'static str,
    refuses: &'static [&'static str],
    allows: &'static [&'static str],
}

/// The lines both tracker rules refuse: the one `process-residue` runs over
/// documentation and the one `code-residue` runs over everything else. One
/// list, because the two compile the same expression and a sample added to one
/// scope and not the other would be the drift between them nobody sees.
const TRACKER_REFUSES: &[&str] = &[
    "See github.com/acme/widget/issues/12 for the argument.\n",
    "Fixed in #451.\n",
    "# See widget#711.\n",
    "# See acme/widget#711.\n",
    "Split across two (widget#7, #225).\n",
    // A hit is one line, so the list form above cannot show that its second
    // item was read: nothing else on these lines can match, and each one is
    // refused by the separator alone.
    "Two more landed beside it, #225.\n",
    "The first half is in the estate; #8 has the rest.\n",
    "#7/#8 are the pair.\n",
    "Under the widget/#8 as well.\n",
    // The capitalised forms, which the lowercase prose-word arm reads past.
    // They were the history rule's until its record-naming arms moved here,
    // and a sample for each is what says the move lost nothing.
    "Issue #5 has the measurement.\n",
    "PR #7 landed the rest.\n",
    // A colour's digit count after a separator, where nothing a colour is
    // followed by comes next. The first item is refused by the prose-word arm
    // either way, so it is the second that holds the separator arm to it.
    "Fixed in #100, #200.\n",
    "Landed beside it, #200\n",
];

/// The near misses the tracker pattern was written to let through.
const TRACKER_ALLOWS: &[&str] = &[
    "The rule is stated here rather than in a tracker.\n",
    // The forms the bare arm stays narrow for: a heading level, a colour, a
    // unit, and a number a capitalised word introduces.
    "## Heading\n",
    "color: #fff\n",
    "border: 1px, #1px wide\n",
    "The #4 seed plays first.\n",
    // A colour written in digits after a separator, which is the arm's one
    // near miss: a closing paren, a semicolon, a comma or a percentage next.
    "color-mix(in srgb, #000 20%)\n",
    "background: linear-gradient(red, #000000);\n",
    "border-color: #fff, #111;\n",
];

/// What a set needs written beside `[inherit]` before it will load.
///
/// A set that supplies checkers but no shims is refused unless the repository
/// declares the `[[shim]]` tables a checker needs before it can run a command.
/// The corpus writes the tables a consuming repository writes. Keyed by set
/// name rather than carried on every `Case`, because it is
/// a fact about the SET: every rule in one needs the same tables, and a
/// per-case field would be the same two tables transcribed once per rule.
const PRELUDE: &[(&str, &str)] = &[(
    "prose-shapes",
    "\n[[shim]]\ncommand = \"gh\"\nmatch = [\"pr:create\"]\ntext_flags = [\"-b\", \"--body\"]\n\n\
     [[shim]]\ncommand = \"git\"\nmatch = [\"push:*\"]\nscope = \"always\"\n",
)];

const CORPUS: &[Case] = &[
    Case {
        set: "process-residue",
        rule: "no-merge-conflict-markers",
        path: "sample.txt",
        refuses: &["<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> topic\n"],
        // The whole block or nothing: a lone row of equals signs is how RST and
        // Markdown underline a heading, and refusing that would make the rule
        // unusable in the documents it is most often read in.
        allows: &["Title\n=======\n\nprose about resolving a conflict\n"],
    },
    Case {
        set: "process-residue",
        rule: "no-hardcoded-home-paths",
        path: "sample.sh",
        refuses: &[
            "cp /home/alice/keys .\n",
            "open /Users/alice/Desktop\n",
            "copy C:\\Users\\alice\\file .\n",
            // The boundary the pattern grew is a LEADING one, so the two ways a
            // real home path opens a match have to stay refused: at the start
            // of a line, and after something that is not an identifier
            // character.
            "/home/alice/keys\n",
            "PREFIX=(/home/alice)\n",
        ],
        allows: &[
            "cp \"$HOME/keys\" .\n",
            "open ~/Desktop\n",
            // What the leading boundary bought. `/home` five characters into a
            // longer token is not a home path, and each of these was a finding
            // on a file holding none: a URL whose route is called `home`, and a
            // repository-relative directory of the same name.
            "curl https://example.test/home/dashboard\n",
            "root=\"$deploy/home/config\"\n",
        ],
    },
    Case {
        set: "process-residue",
        rule: "no-dated-source-metadata",
        path: "sample.md",
        refuses: &[
            "Date: 2026-08-14\n",
            "// Last updated: 2026-08-14\n",
            "<!-- Last updated: 2026-08-14 -->\n",
        ],
        allows: &[
            "Released on the fourteenth.\n",
            "const EPOCH: &str = \"2026-08-14\";\n",
        ],
    },
    Case {
        set: "process-residue",
        rule: "no-status-source-metadata",
        path: "sample.md",
        refuses: &["Status: draft\n"],
        allows: &["The status of a record is a field in the record.\n"],
    },
    // The tracker rule, over documentation. The same lines under `code-residue`
    // below are the same pattern over every other file, and `TRACKER_REFUSES`
    // and `TRACKER_ALLOWS` are shared so the two cannot drift apart a sample at
    // a time.
    Case {
        set: "process-residue",
        rule: "no-task-tracker-references",
        path: "sample.md",
        refuses: TRACKER_REFUSES,
        allows: TRACKER_ALLOWS,
    },
    Case {
        set: "process-residue",
        rule: "no-process-history-references",
        path: "notes.rst",
        refuses: &[
            "as discussed in a thread, this is the answer\n",
            "As discussed in PR, the count is taken once.\n",
        ],
        // The record-naming forms this rule used to refuse as well are still
        // refused in this file, by the tracker rule and once; the test on a
        // single id below is where that is asserted, because an `allows` line
        // here would be asking the SET to pass them.
        allows: &["The decision and its reason are both written down here.\n"],
    },
    Case {
        set: "code-residue",
        rule: "no-task-tracker-references-in-code",
        path: "src/estate.rs",
        refuses: TRACKER_REFUSES,
        allows: TRACKER_ALLOWS,
    },
    Case {
        set: "process-residue",
        rule: "no-tracked-private-data-paths",
        path: "artifacts/run.log",
        refuses: &["a build artefact somebody committed\n"],
        allows: &[],
    },
    Case {
        set: "process-residue",
        rule: "no-source-changelog",
        path: "docs/CHANGELOG.md",
        refuses: &["Changes made to the implementation.\n"],
        allows: &[],
    },
    Case {
        set: "process-residue",
        rule: "no-committed-logs",
        path: "benchmark/results.log",
        refuses: &["Captured output of a benchmark run.\n"],
        allows: &[],
    },
    Case {
        set: "credentials",
        rule: "no-env-secret-values",
        path: ".env",
        refuses: &["API_KEY=abcdef123456\n", "SERVICE_PASSWORD=hunter2\n"],
        allows: &["LOG_LEVEL=debug\n"],
    },
    Case {
        set: "credentials",
        rule: "no-browser-profile-artifacts",
        path: "profile/cookies.sqlite",
        refuses: &["a captured browser profile\n"],
        allows: &[],
    },
    Case {
        set: "unmanaged-pins",
        rule: "no-pinned-tool-install",
        path: "install.sh",
        refuses: &[
            "go install example.com/tool@v1.2.3\n",
            "pipx install ruff==0.14.0\n",
            "npm install -g typescript@5.4\n",
            // The two forms this repository's own install instructions create,
            // and the reason the rule is wider than the copies it replaced.
            "cargo install --git https://example.com/x --tag v1.1.0 x\n",
            "    ref: v1.1.0\n",
        ],
        allows: &[
            "go install example.com/tool@latest\n",
            "npm install -g typescript\n",
        ],
    },
    Case {
        set: "unmanaged-pins",
        rule: "no-pinned-release-download",
        path: "install.sh",
        refuses: &["fetch https://example.com/x/releases/download/v1.2.3/x.tar.gz\n"],
        allows: &["fetch https://example.com/x/releases/latest/x.tar.gz\n"],
    },
    Case {
        set: "unmanaged-pins",
        rule: "no-pinned-versioned-fetch",
        path: "install.sh",
        refuses: &["curl -fsSL https://example.com/dist/1.2.3/x.tar.gz\n"],
        allows: &["curl -fsSL https://example.com/dist/latest/x.tar.gz\n"],
    },
    // The `allows` here are the two forms the header of the set argues for and
    // the one it argues against, so a narrowing edit fails rather than quietly
    // stops covering them: a version manager's own bootstrap (`| sh`), which
    // has nowhere else to live, and a fetch that is not feeding an unpacker.
    Case {
        set: "hand-rolled-toolchain",
        rule: "no-hand-rolled-tool-install",
        path: "scripts/install-zig.sh",
        refuses: &[
            "curl -fsSL \"$url\" | tar -xJ -C \"$tmp\"\n",
            "wget -qO- \"$url\" | bsdtar -xf -\n",
            // The same two commands carrying the newline a formatter inserts
            // once the line gets long. Without the continuation alternative
            // these pass, which would make the rule switchable off by pressing
            // Enter.
            "curl -fsSL \"$url\" \\\n  | tar -xJ -C \"$tmp\"\n",
            "wget -qO- \\\n  \"$url\" | unzip -\n",
        ],
        allows: &[
            "curl -fsSL https://example.com/install | sh\n",
            "curl -fsSL \"$url\" -o \"$tmp/x.tar.xz\"\n",
            // A fetch and an unpack that are two separate commands rather than
            // one pipeline. This newline is NOT continued, so the multi-line
            // alternative must not reach across it -- otherwise the rule runs
            // away down the file and matches any curl above any tar.
            "curl -fsSL \"$url\" -o x.tar.xz\necho done\ntar -xf x.tar.xz\n",
        ],
    },
    // `allows` carries the sanctioned link, and it is the whole reason this
    // rule names a bin directory rather than `~/.local` alone: a link whose
    // SOURCE is the version the resolver picked is the remedy this set
    // recommends, and a rule that refused it would leave the caller that reads
    // no shell profile with no correct move at all. The `.local/share` and
    // `.local/state` samples are the other half of the same scoping -- an XDG
    // destination is not PATH.
    Case {
        set: "hand-rolled-toolchain",
        rule: "no-hand-rolled-tool-symlink",
        path: "scripts/install-zig.sh",
        refuses: &[
            "ln -sf \"$dest/zig\" \"$HOME/.local/bin/zig\"\n",
            "ln -s ~/.local/zig/zig /usr/local/bin/zig\n",
        ],
        allows: &[
            "ln -sfn \"$(mise which zig)\" /usr/local/bin/zig\n",
            "ln -sfn \"$repo/config\" \"$HOME/.config/zig\"\n",
            "ln -sfn \"$repo/x.desktop\" \"$HOME/.local/share/applications/x.desktop\"\n",
            "ln -sfn \"$repo/unit\" \"$HOME/.local/state/unit\"\n",
        ],
    },
    Case {
        set: "captured-fixtures",
        rule: "no-non-ascii-in-fixtures",
        path: "tests/fixtures/captured.json",
        refuses: &[
            // A combining mark, a precomposed letter, a non-Latin script.
            "{\"city\": \"Ka\u{0308}ln\"}\n",
            "{\"city\": \"K\u{00f6}ln\"}\n",
            "{\"holder\": \"\u{30c8}\u{30e8}\u{30bf}\"}\n",
            // A capture stripped to its brackets and numbers: fullwidth
            // digits, fullwidth punctuation, CJK brackets.
            "{\"amount\": \"\u{ff11}\u{ff12}\u{ff13}\"}\n",
            "{\"note\": \"\u{ff08}x\u{ff09}\"}\n",
            "{\"note\": \"\u{300c}x\u{300d}\"}\n",
            // East Asian wide punctuation beyond the kana and fullwidth blocks: a vertical
            // form, a compatibility form, an enclosed ideograph.
            "{\"note\": \"x\u{fe10}\"}\n",
            "{\"note\": \"\u{fe41}x\u{fe42}\"}\n",
            "{\"note\": \"\u{3231}\"}\n",
            // Punctuation one writing system owns: an Arabic comma, a
            // Devanagari danda, an Ethiopic full stop, a Hebrew maqaf, an
            // Armenian comma.
            "{\"note\": \"a\u{060c} b\"}\n",
            "{\"note\": \"a\u{0964}\"}\n",
            "{\"note\": \"a\u{1362}\"}\n",
            "{\"note\": \"a\u{05be}b\"}\n",
            "{\"note\": \"a\u{055d} b\"}\n",
            // A non-breaking space, which a copied web page carries.
            "{\"note\": \"a\u{00a0}b\"}\n",
            // An ASCII control byte, refused before this rule was narrowed.
            "{\"note\": \"a\u{0007}b\"}\n",
        ],
        allows: &[
            "{\"city\": \"Cologne\"}\n",
            // Symbols and punctuation every script shares: a unit, a
            // comparison, a currency sign, a dash and typographic quotes.
            "{\"label\": \"20\u{00b0}C or above\"}\n",
            "{\"label\": \"\u{2264}5\"}\n",
            "{\"price\": \"\u{20ac}3\"}\n",
            "{\"note\": \"a \u{2014} \u{201c}b\u{201d}\"}\n",
            // An emoji, which East_Asian_Width also marks wide.
            "{\"note\": \"done \u{2705}\"}\n",
        ],
    },
    // The inline-table case: a Go test file, read whole, comments included.
    Case {
        set: "captured-fixtures",
        rule: "no-non-ascii-in-fixtures",
        path: "pkg/parse_test.go",
        refuses: &["var name = \"K\u{00f6}ln\"\n"],
        allows: &[
            "// Bounds are inclusive: 5 is inside \u{2264}5.\n",
            "var label = \"20\u{00b0}C or above\"\n",
        ],
    },
    // The one `require_regexp` rule in any set, so what must be REFUSED is the
    // sample carrying no match. The second refusal is why the pattern is
    // anchored: a `permissions:` key nested under a job scopes that job and
    // leaves the workflow's own token grant untouched, so an unanchored pattern
    // would read a per-job block as the top-level declaration and pass exactly
    // the file this rule exists to find.
    Case {
        set: "default-token-grant",
        rule: "workflow-declares-permissions",
        path: ".github/workflows/ci.yml",
        refuses: &[
            "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n",
            "name: ci\non: [push]\njobs:\n  test:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n",
        ],
        allows: &[
            "name: ci\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            // Legal YAML for the same key. Refusing it would be this rule
            // telling a workflow that declared its permissions that it did not.
            "name: ci\non: [push]\n\"permissions\":\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "name: ci\non: [push]\n'permissions':\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        ],
    },
    // A measurement of the author's own data, stated in a comment where nothing
    // recounts it; the remedy is to drop the number, never to spell it out in
    // words. The `allows` here are the whole argument: the three shapes that
    // put digits in a comment and mean no quantity at all -- a version, a date,
    // a citation -- plus the line that proves the opener is the scope and not
    // the file.
    Case {
        set: "comment-facts",
        rule: "no-user-data-measurement",
        path: "sample.rs",
        refuses: &[
            "# 60 s timeout\n",
            "// target/ alone is ~127 MB of rlib\n",
            "# 3 of 5 done\n",
            "-- 250 ms per query\n",
            // `line` is on the unit list deliberately: a count of a thing that
            // changes, stated where nothing recounts it.
            "# read once per 100 lines\n",
            // The percentage, and it is here because the obvious spelling of
            // the pattern cannot refuse it. `\b` is a transition between a word
            // character and a non-word one, so a `%` followed by `\b` needs a
            // word character AFTER the percent sign, which is a spelling
            // nobody writes. There is deliberately no `allows` line
            // beside this one: every percentage in a comment states a
            // proportion measured at some moment, and no counter-example was
            // found that a reader would call anything else.
            "# 100% of the time\n",
        ],
        allows: &[
            // A version is an identifier; the digits belong to a name, and
            // a version with a unit welded onto it is not a thing anyone
            // writes.
            "# since v1.14.1\n",
            "# Go 1.25 needed\n",
            // A date is a point, not an amount.
            "# reviewed 2026-09-04\n",
            // An ordinal or a citation numbers a thing rather than measuring
            // one, and neither is followed by a unit.
            "# see ADR 0005\n",
            "# closes issue 101\n",
            // A hyphen joins a number to a name, and the digits after it are
            // part of the name. Without that boundary this reads as sixteen
            // files.
            "// a UTF-16 file is decoded before it is searched\n",
            // The opener is the scope. A string literal holding the same
            // characters is code, and the rule never reads it.
            "let t = \"60 s\";\n",
        ],
    },
    // A comment that says what the next line says, in a file no grammar
    // parses. The `refuses` line is the one that opened the rule; every
    // `allows` line is a shape the check leaves alone on purpose, and each is
    // here so that a widened test cannot start refusing it without this file
    // saying which shape it was.
    Case {
        set: "comment-facts",
        rule: "no-restated-line",
        path: "release.toml",
        refuses: &[
            "# the runner is ubuntu-latest\nrunner = \"ubuntu-latest\"\n",
            "# dependencies\n[dependencies]\n",
        ],
        allows: &[
            // A reason, and a word the line does not have.
            "# ubuntu-latest, since the installer falls back to musl\nrunner = \"ubuntu-latest\"\n",
            "# the cheapest runner\nrunner = \"ubuntu-latest\"\n",
            // A link and a measurement each carry something the line does
            // not, whatever the words around them say.
            "# runner https://example.test/runner\nrunner = \"ubuntu-latest\"\n",
            "# runner 2 GiB\nrunner = \"2 GiB\"\n",
            // A run is prose, and a trailing comment is not an introduction.
            "# the runner\n# is ubuntu-latest\nrunner = \"ubuntu-latest\"\n",
            "runner = \"ubuntu-latest\" # the runner is ubuntu-latest\n",
        ],
    },
    // The prose set. Its `allows` are the near misses each pattern was written
    // to let through, and they are the half worth reading: a shape rule that
    // widened by one alternative refuses the sentence it was written to permit,
    // and nothing in a report would say which edit did it.
    Case {
        set: "prose-shapes",
        rule: "no-announcing-sentence",
        path: "notes.md",
        refuses: &[
            "The next section will explain how the count is taken.\n",
            "As we will see, the ledger disagrees with the book.\n",
            "In what follows the two clocks are separated.\n",
        ],
        allows: &[
            // A data document says what it is about; it is not announcing a
            // sentence it is about to write.
            "This document is about the ledger and the book.\n",
            // A table is a thing on the page, not a paragraph promising one.
            "The following table lists every clock.\n",
        ],
    },
    Case {
        set: "prose-shapes",
        rule: "no-restating-clause",
        path: "notes.md",
        refuses: &[
            "The ledger is empty -- in other words, nothing was written to it.\n",
            "It returns zero \u{2014} which is to say the search found nothing.\n",
            "The clock is the venue's -- i.e. not this machine's.\n",
        ],
        allows: &[
            // A pronoun clause after a dash carries the sentence forward; it
            // does not say the first half again.
            "The count is taken once -- that is how it returns 0.\n",
            // The abbreviation on its own is somebody naming an example, and
            // the dash is what makes it a restatement.
            "Every clock, i.e. each of the four, is read separately.\n",
        ],
    },
    Case {
        set: "prose-shapes",
        rule: "no-empty-hedge",
        path: "notes.md",
        refuses: &[
            "Arguably the count is the one a reader wants.\n",
            "It is worth noting that the two clocks disagree.\n",
            "Needless to say the ledger is authoritative.\n",
        ],
        allows: &[
            // Deliberately not on the list: these can carry a real doubt, and
            // a rule refusing them would refuse the sentence that honestly
            // does not know.
            "Perhaps the clock is the venue's; nobody has measured it.\n",
            "The count might be stale, and the run before it would say.\n",
            "Note that the ledger is read twice.\n",
        ],
    },
    Case {
        set: "prose-shapes",
        rule: "no-unproposed-alternative",
        path: "notes.md",
        refuses: &[
            "One might argue the count belongs to the book.\n",
            "A sceptic might say the ledger is never read.\n",
            "It could be tempting to read the clock twice.\n",
        ],
        allows: &[
            // `one could` followed by a verb that is not an objection.
            "Not one could say it held before the run.\n",
            // The alternative that was actually proposed, being discussed.
            "The alternative was measured and it lost.\n",
        ],
    },
    // The history set. Its `allows` are the near misses the set's header names,
    // one per shape it gave up: a present condition, a migration step, an
    // instrument, an adjectival "previously", a compatibility rule.
    Case {
        set: "narrated-history",
        rule: "no-narrated-history",
        path: "notes.md",
        refuses: &[
            "The flag used to be read from the environment.\n",
            "It used to exit 0 when a refusal was counted.\n",
            "The reports repository (formerly a script here) holds the store.\n",
            "The runner has since been rebuilt around a table.\n",
            "The previous approach cleared the fixture on creation.\n",
            "This section previously said nothing was live.\n",
            "The commands\nused to be environment variables.\n",
        ],
        allows: &[
            "A session that no longer exists is refused.\n",
            "Remove the tombstone of a class that was renamed.\n",
            "The key used to sign the release is listed in gate-keys.\n",
            "All previously issued tokens stop being accepted.\n",
            "The relay accepts the previous version while a machine sends it.\n",
            "Releases through v0.8.0 shipped the binary as example-cli.\n",
            "Since v0.6.0 every release carries a signature.\n",
        ],
    },
    // A decision record narrates the change it decided, so `adr` is excluded:
    // the same sentence the case above refuses passes there.
    Case {
        set: "narrated-history",
        rule: "no-narrated-history",
        path: "docs/adr/0004-three-plane-split.md",
        refuses: &[],
        allows: &["The flag used to be read from the environment.\n"],
    },
];

/// The rules this corpus does not cover, and why each is somewhere else.
///
/// Named rather than skipped silently: an uncovered rule that nobody wrote down
/// is indistinguishable from one somebody forgot, and the completeness check
/// below reads this list as the whole of the exemption.
const ELSEWHERE: &[(&str, &str)] = &[
    (
        "no-running-os-identity-metadata",
        "its literals are read off the running machine at scan time, so a committed sample \
         cannot express them -- tests/scan_cli.rs drives it with a planted identity",
    ),
    (
        "no-empty-merge-subject",
        "it reads a merge's title subjects at the shim and the hook and a message's subject \
         line at `--text`, and never a file, so a sample the scan reads judges nothing -- \
         tests/shim_cli.rs drives one table of subjects through all three seams",
    ),
    (
        "merge-needs-passing-head-status",
        "it reads the `status` subjects `collect = \"head-status\"` asks the forge for on a \
         merge, and never a file, so a sample the scan reads judges nothing -- \
         tests/shim_cli.rs drives each state through both merge doors against a stub forge",
    ),
];

fn repository(policy: &str) -> PathBuf {
    let root = support::scratch("corpus");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("policy")).unwrap();
    support::git(&root, &["init", "-q", "-b", "main"]);
    support::git(&root, &["config", "user.name", "Test"]);
    support::git(&root, &["config", "user.email", "test@example.test"]);
    std::fs::write(root.join("policy/principles.toml"), policy).unwrap();
    root
}

fn scan(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_uphold"))
        .arg("scan")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Write one sample, track it, and ask the scan about it.
///
/// Tracked deliberately: selection is `git ls-files`, because a tracked file
/// some ignore pattern also matches is still pushed and still read by everyone
/// who clones it. An untracked sample would be testing nothing.
fn verdict(case: &Case, sample: &str) -> (i32, String) {
    let prelude = PRELUDE
        .iter()
        .find(|(set, _)| *set == case.set)
        .map_or("", |(_, text)| *text);
    let root = repository(&format!("[inherit]\nsets = [\"{}\"]\n{prelude}", case.set));
    let path = root.join(case.path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, sample).unwrap();
    support::git(&root, &["add", "-A"]);
    let output = scan(&root);
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let _ = std::fs::remove_dir_all(&root);
    (output.status.code().unwrap(), text)
}

#[test]
fn every_promoted_rule_still_refuses_what_it_was_promoted_for() {
    for case in CORPUS {
        for sample in case.refuses {
            let (code, report) = verdict(case, sample);
            assert_eq!(
                code, 1,
                "{}: {sample:?} was not refused.\n{report}",
                case.rule
            );
            assert!(
                report.contains(case.rule),
                "{}: {sample:?} was refused by something else, so this rule may have stopped \
                 matching without anything saying so.\n{report}",
                case.rule
            );
        }
    }
}

#[test]
fn tracker_references_are_refused_in_configuration_and_source() {
    for path in [
        "units/lab.service",
        "src/estate.py",
        "src/estate.rs",
        "scripts/build",
    ] {
        let case = Case {
            set: "code-residue",
            rule: "no-task-tracker-references-in-code",
            path,
            refuses: &[],
            allows: &[],
        };
        for sample in [
            "Documentation=https://github.com/acme/widget/issues/711\n",
            "# The split estate (widget#711).\n",
            "// See acme/widget#711.\n",
        ] {
            let (code, report) = verdict(&case, sample);
            assert_eq!(code, 1, "{path}: {report}");
            assert!(report.contains(case.rule), "{path}: {report}");
        }
        for sample in [
            "Documentation=https://example.org/docs/networking\n",
            "// UTS #24 and UAX#29 define Unicode properties.\n",
        ] {
            let (code, report) = verdict(&case, sample);
            assert_eq!(code, 0, "{path}: {report}");
        }
    }
}

#[test]
fn a_mise_lockfile_is_not_read_by_the_release_download_rule() {
    // `mise lock` records each tool's artifact as a releases/download URL
    // beside a checksum mise verifies, so the lock is the manifest the rule
    // asks for. The script path is the control: the same line is refused
    // where nothing watches it.
    let line = "url = \"https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz\"\n";
    for (path, refused) in [
        ("install.sh", 1),
        ("mise.lock", 0),
        (".config/mise/mise.lock", 0),
        ("tools/mise.lock", 0),
    ] {
        let case = Case {
            set: "unmanaged-pins",
            rule: "no-pinned-release-download",
            path,
            refuses: &[],
            allows: &[],
        };
        let (code, report) = verdict(&case, line);
        assert_eq!(code, refused, "{path}: {report}");
    }
}

#[test]
fn a_stylesheet_is_not_read_by_the_code_tracker_rule() {
    // `solid #000` is the prose-word arm's shape, and no pattern that keeps
    // `fixed #451` refused can tell the two apart, so the scope says it. The
    // `.rs` path is the control: the same line is refused where it is read.
    for (path, refused) in [
        ("src/estate.rs", 1),
        ("web/site.css", 0),
        ("web/site.scss", 0),
        ("web/site.sass", 0),
        ("web/site.less", 0),
        ("web/site.styl", 0),
    ] {
        let case = Case {
            set: "code-residue",
            rule: "no-task-tracker-references-in-code",
            path,
            refuses: &[],
            allows: &[],
        };
        let (code, report) = verdict(&case, "a { border: 1px solid #000; }\n");
        assert_eq!(code, refused, "{path}: {report}");
    }
}

#[test]
fn a_conflict_left_in_a_test_file_is_one_finding() {
    // The rule read no test files, so a conflict resolved everywhere but a test
    // passed the scan. Each path is one of the three shapes the set used to
    // leave out, and the marker block in it is one finding.
    for path in [
        "tests/merge.rs",
        "pkg/test/fixture.txt",
        "pkg/merge_test.go",
    ] {
        let case = Case {
            set: "process-residue",
            rule: "no-merge-conflict-markers",
            path,
            refuses: &[],
            allows: &[],
        };
        let (code, report) = verdict(
            &case,
            "<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> topic\n",
        );
        assert_eq!(code, 1, "{path}: {report}");
        assert_eq!(findings_under(&report, case.rule), 1, "{path}: {report}");
    }
}

/// The lines of a report that open a finding under exactly this id.
///
/// Counted against the whole line, because one tracker id is a prefix of the
/// other: `contains` on the shorter id is satisfied by a report that names only
/// the longer one, which is the confusion this test exists to rule out.
fn findings_under(report: &str, rule: &str) -> usize {
    let opener = format!("policy check failed: {rule}");
    report.lines().filter(|line| *line == opener).count()
}

#[test]
fn a_tracker_reference_is_under_exactly_one_rule_whichever_file_holds_it() {
    // A repository that inherits both sets. The docs rule and the code rule
    // compile the same expression and exclude each other's files, so the same
    // line is reported once under the id for the file it is in -- never under
    // both, which was the doubled report that had consumers disabling one.
    for (path, refused_by, not_by) in [
        (
            "notes.md",
            "no-task-tracker-references",
            "no-task-tracker-references-in-code",
        ),
        (
            "src/estate.rs",
            "no-task-tracker-references-in-code",
            "no-task-tracker-references",
        ),
    ] {
        let root = repository("[inherit]\nsets = [\"process-residue\", \"code-residue\"]\n");
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "Fixed in #451.\n").unwrap();
        support::git(&root, &["add", "-A"]);
        let output = scan(&root);
        let report = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(output.status.code().unwrap(), 1, "{path}: {report}");
        assert_eq!(findings_under(&report, refused_by), 1, "{path}: {report}");
        assert_eq!(findings_under(&report, not_by), 0, "{path}: {report}");
    }
}

#[test]
fn a_docs_line_naming_a_record_is_reported_once_and_under_the_tracker_id() {
    // The de-duplication inside `process-residue`. Each of these was refused
    // by both rules of the set, so a reader saw the same line twice under two
    // ids; the record-naming arms now live in the tracker rule alone and the
    // history rule keeps the narrative form nothing else reads.
    for sample in [
        "issue #12 covers it\n",
        "Issue #5 is where the measurement lives\n",
        "https://github.com/acme/widget/pull/7 has the detail\n",
    ] {
        let case = Case {
            set: "process-residue",
            rule: "no-task-tracker-references",
            path: "notes.rst",
            refuses: &[],
            allows: &[],
        };
        let (code, report) = verdict(&case, sample);
        assert_eq!(code, 1, "{sample:?}: {report}");
        assert_eq!(
            findings_under(&report, case.rule),
            1,
            "{sample:?}: {report}"
        );
        assert_eq!(
            findings_under(&report, "no-process-history-references"),
            0,
            "{sample:?}: {report}"
        );
    }
}

#[test]
fn volatile_content_rules_preserve_programs_and_synthetic_fixtures() {
    for (path, sample) in [
        (
            "tests/fixtures/reference.txt",
            "https://github.com/acme/widget/issues/12\n",
        ),
        ("tests/fixtures/output.log", "Synthetic log event\n"),
        ("benchmarks/throughput.rs", "fn main() {}\n"),
        ("src/history.rs", "pub struct History;\n"),
    ] {
        let case = Case {
            set: "process-residue",
            rule: "",
            path,
            refuses: &[],
            allows: &[],
        };
        let (code, report) = verdict(&case, sample);
        assert_eq!(code, 0, "{path}: {report}");
    }
}

#[test]
fn a_project_data_directory_is_left_to_the_project() {
    // Where a project keeps data it must not commit is that project's own
    // layout, so the bundled set names no data directory; a project that keeps
    // one writes its own rule for it.
    let case = Case {
        set: "process-residue",
        rule: "",
        path: "data/private/export.csv",
        refuses: &[],
        allows: &[],
    };
    let (code, report) = verdict(&case, "date,amount\n");
    assert_eq!(code, 0, "{report}");
}

#[test]
fn the_corpus_does_not_refuse_what_the_rules_were_never_about() {
    // The other half, and it is not decoration: a rule widened until it matches
    // everything reports on every file, and a report on every file is one
    // nobody reads. These are the forms the rules were carefully written to let
    // through.
    for case in CORPUS {
        for sample in case.allows {
            let (code, report) = verdict(case, sample);
            assert_eq!(code, 0, "{}: {sample:?} was refused.\n{report}", case.rule);
        }
    }
}

#[test]
fn every_content_rule_in_every_bundled_set_is_in_the_corpus() {
    // What stops the corpus falling behind the sets. Read from the binary
    // rather than from a list kept here, because a list kept here is the drift
    // this whole tier exists to catch.
    //
    // Parsed rather than grepped, and the first version of this test is the
    // argument: it read the document line by line, mistook the close of a
    // nested `files` table for the close of the rule, found no check field, and
    // reported that every rule was covered. A completeness check that answers
    // "all covered" when it could not read the document is the exact failure
    // this repository is about.
    let listed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["rules", "--sets", "--json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert_eq!(
        listed.status.code().unwrap(),
        0,
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let sets = document.as_array().unwrap();
    assert!(!sets.is_empty(), "the binary listed no bundled sets at all");

    let mut missing: Vec<String> = Vec::new();
    let mut checked = 0_usize;
    for set in sets {
        for rule in set["rules"].as_array().unwrap() {
            // A built-in is compiled in and has its own tests; a corpus line
            // about one would be a line about this binary rather than about a
            // pattern. What is left is the patterns, and the one word-set test
            // that fails the same silent way a narrowed pattern does.
            let checks_content = [
                "regexp",
                "path_regexp",
                "require_regexp",
                "prose_regexp",
                "comment_regexp",
                "trivial_comments",
            ]
            .iter()
            .any(|field| rule.get(field).is_some());
            if !checks_content {
                continue;
            }
            checked += 1;
            let id = rule["id"].as_str().unwrap();
            if CORPUS.iter().any(|case| case.rule == id)
                || ELSEWHERE.iter().any(|(named, _)| *named == id)
            {
                continue;
            }
            missing.push(id.to_owned());
        }
    }
    assert!(
        missing.is_empty(),
        "these bundled rules check content and have no corpus line, so nothing would notice \
         if they stopped matching: {}",
        missing.join(", ")
    );
    // The count is asserted because "nothing was missing" and "nothing was
    // looked at" print the same. Counted by rule and not by case, because a
    // rule scoped by glob needs one case per path it must and must not select.
    let described: BTreeSet<&str> = CORPUS.iter().map(|case| case.rule).collect();
    assert!(
        checked >= described.len(),
        "the sets ship {checked} content rules and the corpus describes {}, so the corpus is \
         describing rules the binary no longer has",
        described.len()
    );
}

/// `ascii-only-commit-subject` is a house style, opt in, and no bundled set
/// declares it. A set that did would hand every inheriting repository the
/// typographic refusals `prevent-unusual-unicode` dropped, under a name
/// nobody in that repository wrote. And `prevent-unusual-unicode` is still
/// carried, so the check this one split from is not lost with it.
#[test]
fn no_bundled_set_declares_the_ascii_subject_rule() {
    let listed = Command::new(env!("CARGO_BIN_EXE_uphold"))
        .args(["rules", "--sets", "--json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert_eq!(
        listed.status.code().unwrap(),
        0,
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let builtins: Vec<&str> = document
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|set| set["rules"].as_array().unwrap())
        .filter_map(|rule| rule.get("builtin").and_then(serde_json::Value::as_str))
        .collect();
    assert!(
        builtins.contains(&"prevent-unusual-unicode"),
        "no bundled set carries prevent-unusual-unicode, so this read nothing: {builtins:?}"
    );
    assert!(
        !builtins.contains(&"ascii-only-commit-subject"),
        "a bundled set declares ascii-only-commit-subject, which is opt in: {builtins:?}"
    );
}
