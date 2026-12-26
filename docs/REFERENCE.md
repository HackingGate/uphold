# Configuration reference

Everything below lives in one file, `policy/principles.toml`, in one flat id
namespace — that is what lets a claim in
[`policy/upheld.toml`](../policy/upheld.toml) name a rule by id alone.

- [The command line: what a caller may rely on](#the-command-line-what-a-caller-may-rely-on)
- [Rule shape](#rule-shape)
- [`uphold scan` — the content policy](#uphold-scan--the-content-policy)
- [`uphold guard` — the guards](#uphold-guard--the-guards)
- [`uphold shim` — the shims](#uphold-shim--the-shims)
  - [The links, and what reaches them](#the-links-and-what-reaches-them)
  - [When the policy itself will not load](#when-the-policy-itself-will-not-load)
- [`uphold hook` — the caller that spawns no process](#uphold-hook--the-caller-that-spawns-no-process)
- [`uphold audit --for-publication`](#uphold-audit---for-publication)
- [`uphold supply-chain` — six scanners, one verdict](#uphold-supply-chain--four-scanners-one-check-of-its-own-one-verdict)
- [`uphold hooks --identity` — across repositories](#uphold-hooks---identity--across-repositories)
- [`uphold hooks --install` — the hooks git actually runs](#uphold-hooks---install--the-hooks-git-actually-runs)
- [`uphold probe` — can each hook refuse?](#uphold-probe--can-each-hook-refuse)
- [`uphold check --base` — a change may move a claim, not drop it](#uphold-check---base--a-change-may-move-a-claim-not-drop-it)
- [`uphold check --coverage` and `--oscal`](#uphold-check---coverage-and---oscal)
- [`uphold schema` — the policy file's JSON Schema](#uphold-schema--the-policy-files-json-schema)
- [The review tier](#the-review-tier)
  - [Controls: can a record produce a finding at all?](#controls-can-a-record-produce-a-finding-at-all)
  - [Ruling controls](#ruling-controls)
- [Design rulings: `[decide]`](#design-rulings-decide)

## The command line: what a caller may rely on

Hooks, CI jobs and scripts drive `uphold`, and some of what it prints is meant
for them and some is not.

**A contract**, changed only in a release whose notes say so:

- the exit codes: `0` passed, `1` one or more policy violations, `2` the check
  could not be made, a command line this binary could not read included;
- the `policy check error: ` lead on stderr when a command stopped before it
  could check anything: a command line it could not read, a policy that will
  not load, a source it could not reach. A check that ran and could not finish
  reports in its own words instead. `uphold scan` lists the paths it could not
  read, then exits `2` with no lead. Read exit `2` as the signal and the lead as
  which kind;
- what `--json` prints on stdout, and the `--junit` documents;
- the subcommand and flag names, and the argv a shimmed command receives.

**Not a contract**: the wording of help and of usage errors. These are written
for a person, and clap generates them. Since the release after 1.48.0, usage
errors read `Usage: uphold <command> ...` rather than `usage:`, a flag missing
its value is named by clap, `uphold <command> --help` and `uphold help
<command>` print that command's help with exit `0`, and a mistyped subcommand
is answered with the nearest one. Match on the exit code and the lead, not on
the sentence.

## Rule shape

One rule is one section, and **the id is the section header**:

```toml
[rule.no-conflict-markers]
regexp = '^<{7} '
message = "resolve the conflict"
files.glob = ["*.md"]
```

Everything about a rule lives inside its section — there is no `id` field and
no detached sub-table to drift away from its rule during an edit. Two sections
with one id are a TOML parse error. Kebab-case ids are legal bare keys; quote
anything else (`[rule."my rule"]`).

**What it checks** — one field, no discriminant beside it:

| field | fails when |
|---|---|
| `regexp` | the regex matches anywhere in the selected files |
| `comment_regexp` | the regex matches a **comment** in a selected Rust, Python or Go file, or a `#` line of a selected TOML, YAML, shell, ini or dotfile |
| `prose_regexp` | the regex matches the **prose** of a selected file — a document minus its code blocks, a source file's comments, a configuration file's `#` lines |
| `trivial_comments` | a comment contributes no word the code beneath it already names — the statements it introduces in a parsed language, the next line in a `#`-commented file |
| `path_regexp` | a tracked path matches the regex |
| `require_regexp` | a selected file does **not** contain the regex |
| `max_lines` | a selected file is longer than that, or grew past its baseline |
| `max_bytes` | a selected file is bigger than that, or grew past its baseline |
| `forbidden_literals` / `forbidden_literals_from` | a runtime literal — username, hostname, route — appears in them |
| `encoding` | a selected file does not decode cleanly under the declared charset |
| `allowed_scripts` | a letter uses a Unicode script outside the declared list |
| `builtin` | a check compiled in here says so — see [the guards](#uphold-guard--the-guards) |
| `exec` | an executable you name says so |

**Where it runs** — up to three key groups inside the rule's section, each in
the vocabulary of the thing that runs it. **Absent keys are a place the rule
does not run.**

| keys | vocabulary | runs it |
|---|---|---|
| `files.*` | ripgrep scoping — `glob`, `multiline`, `fixed_strings` — `min_selected`, the floor under what the scoping leaves, and `reach`, `"repository"` (the default) or `"pinned"` for the content the repository's submodules pin | `uphold scan` |
| `git.hooks` | githooks(5) names — `pre-commit`, `commit-msg`, `pre-merge-commit`, `pre-push`, `manual` | `uphold guard --stage <hook>` |
| `command.before` | the command line as typed — `"gh pr create"`, `"git push"` | `uphold shim <command>` |

Both halves are checked at load. A rule naming two checks is refused, because
one of them would be read by nothing while looking enforced. A rule naming no
place is refused, because it runs nowhere and that reads exactly like a rule
that passes. `command.before` is refused on a check no shim can consult — the
shim consults `exec` checkers, the three pattern checks (`regexp`,
`require_regexp` and `prose_regexp`, which mean the same thing against a title
as against a line of a file), the built-ins that can judge arbitrary text
(`prevent-ai-author`, `prevent-unusual-unicode`, `no-private-repo-names`, and
the two consultations `text-guards` and `text-literals`), and the built-in that
judges a **destination** rather than text (`prevent-unowned-target`); anything
else reads an index, an identity or a push range and has nothing to say about a
pull-request body. The destination-judging built-in is refused in the other
direction too — `git.hooks` or `files.*` beside it, where nothing hands it a
destination, would be a rule looking at nothing and reporting clean.

A pattern rule at this seam may also say **which subjects** it is asked about,
with `subjects` — a list drawn from `text`, `title`, `path`, `ref`, `argv`,
`tool`, `status` —
and the filter narrows every kind of checker the same way. Absent means every
subject, which is every rule written before the field existed; `subjects`
anywhere but beside `command.before` is refused, because nothing else hands a
rule a subject that has a kind. The worked example is the release title:

```toml
[rule.release-title-is-the-tag]
message = "Title a release by its tag -- vX.Y.Z; the prose belongs in the notes."
require_regexp = '^v[0-9]+\.[0-9]+\.[0-9]+$'
subjects = ["title"]
command.before = ["gh release create", "gh release edit"]
command.scope = "always"     # a format is a fact about the text, not the destination
```

The same shape reaches a branch- or tag-naming convention through
`subjects = ["ref"]` on `git push`. By default a `regexp` or `require_regexp`
rule runs at the shim seam only, because it was written about the subjects a
shim collects; `seams`, below, can add the hook.

### `seams` — which published-text seams run a rule

Three seams judge text a command or a tool call is about to publish: the shim
(`shim`), `uphold hook` (`hook`), and `uphold scan --text` with `uphold guard
--text` (`text`, one name for both). A pattern rule standing in front of a
command may name the ones that run it:

```toml
[rule.no-release-by-hand]
message = "Cut a release from the release workflow."
regexp = '^release create|__create_release$'
subjects = ["argv", "tool"]
seams = ["shim", "hook"]
command.before = ["gh"]
command.scope = "always"
```

Absent means where the kind runs today:

| kind | default | may name |
|---|---|---|
| `prose_regexp` | `shim`, `hook`, `text` | any of the three |
| `regexp`, `require_regexp` | `shim` | `shim`, `hook`, `text` |
| any of the three, with `argv` in `subjects` | the above, and `hook` for the commands of a shell call | any of the three |

The field needs `command.before`, which is what makes a rule a published-text
rule, and it is refused on any other kind: a guard and an `exec` checker run
where their kind runs. An empty list, and a seam the kind cannot run at, are
refused at load. A rule whose `seams` leaves out `shim` is not consulted by a
shim and needs no `[[shim]]` table for the command it names.

The case it exists for is the one above. Written as a `prose_regexp` rule so the
hook would reach it, the rule also ran at `--text`, so a commit message that
only *mentions* `gh release create` was refused. Leaving `text` out of `seams`
keeps it at the two seams that publish.

**At the text seam, a pattern rule is handed two subjects**: the text, as kind
`text`, and its first line, as kind `title` (reported as `in subject line`).
The first line as git stores it and `git log --format=%B` prints it, so a
message whose subject is blank is judged as one; a blank line before the
subject that git's cleanup would drop at `commit-msg` is not dropped here.
Guards and prose rules at that seam are unchanged: they still read the whole
text as prose.

**At the hook, a pattern rule is handed two subjects**: the call's strings, as
kind `text`, and the tool's name, as kind `tool`. The tool name is the hook's
nearest thing to a command line, and a rule that refuses a call by what it *is*
names `tool` in `subjects` so a body that only mentions the command is not
refused. Which tool names correspond to which command is written in the rule's
own pattern: a table of MCP tool names per shim verb would be missing the tool a
server added last week. A rule naming `argv` is handed the commands of a
shell call besides: see [`argv_subject`](#judging-the-command-line-itself-argv_subject).

`text-guards` and `text-literals` are the same dispatches `uphold guard
--text` and `uphold scan --text` run, as built-ins: every text-capable guard
the policy declares, and every literal rule plus the running-host fallback,
consulted in-process. They exist so a checker does not have to be written as
`exec = "uphold guard --text -"` — a subprocess that answers with whatever
`uphold` PATH happens to reach, which is not necessarily the binary that
asked. They judge text and nothing else, so `command.before` is the only
place a rule may put them; at a git hook or in a scan every rule they would
consult already runs itself, and a declaration there is refused at load.

A text-capable built-in with `command.before` and no `git.hooks` is a deliberate
shape, not an omission. `no-private-repo-names` reads the commit message at
every git hook, and a repository whose own prose cites its issues would have
every one of those citations refused — so the seam it belongs at is the command
that publishes text to a forge, and only that one.

### One command, more than one flag vocabulary

A `[[shim]]` names one `text_flags` for a whole command, and a command's flags do
not all mean one thing. On `gh`, `-c` is a **boolean** on `pr review` — "Comment
on a pull request" — and **takes a value** on `issue close` — "Leave a closing
comment". Name it once for the table and one of the two is read wrong:

* named — `gh pr review -c -b "body"` reads `-c` as consuming `-b`, and the body
  being published goes unread;
* not named — `gh issue close --comment "text"` publishes with nothing in front
  of it.

Both are false negatives in the seam that exists to prevent one. A second
`[[shim]]` for the same command is not the answer either: it is refused at load,
because two vocabularies for one command have to be merged and merging is the
same guess in a different place.

So a table may carry entries for the verbs whose grammar differs:

```toml
[[shim]]
command = "gh"
match = ["pr:review", "issue:close"]
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]

  [[shim.verbs]]
  match = ["issue:close"]
  text_flags = ["-c", "--comment"]
```

`match` takes the same `verb:noun` and `verb:*` spellings the table's own does,
and every entry must name a verb the table matches — a vocabulary for an
invocation the shim does not stand in front of classifies nothing, and is refused
at load.

**The entry's lists replace the table's** for the verbs it names, rather than
adding to them. Same rule as `allowed_scripts`, for the same reason: what is
declared beside the narrower thing is the whole truth for it. A union would mean
a vocabulary nobody wrote — here `issue close --body`, a flag the real command
does not accept — and reading a flag a command will not take is the shim
claiming to have checked a subject that was never published.

`text_flags`, `title_flags`, `message_flags`, `file_flags`, `path_flags`, `skip_flags`,
`web_flags`, `argv_subject`, `editor`, `editor_unless` and `inert_flags` may be overridden. `target_flags` may not: `-R`/`--repo` means the same thing on every
verb, and a per-verb answer to "which repository is this going to" would be a way
to publish somewhere the table did not expect. An entry that leaves
`argv_subject` or `editor` out keeps the table's value; the lists are replaced
whether given or not.

`gh pr merge` is the verb whose grammar differs most. Its `-t` is `--subject`,
the merge commit's subject, and `--subject` exists on no other verb. It opens an
editor only from its interactive prompt ("Edit commit message"), and the prompt
runs only when no merge method and no `--auto` is given and the terminal can
prompt. `--auto` only enables auto-merge, and GitHub composes the message when it
merges later. `--help` and `--disable-auto` merge nothing at all:

```toml
  [[shim.verbs]]
  match = ["pr:merge"]
  text_flags = ["-b", "--body"]
  title_flags = ["-t", "--subject"]
  file_flags = ["-F", "--body-file"]
  editor = "interactive"
  editor_unless = ["-m", "--merge", "-r", "--rebase", "-s", "--squash", "--auto"]
  inert_flags = ["-h", "--help", "--disable-auto"]
```

`editor` says when the command opens the editor `editor_env` names, as one of
three closed values:

| `editor` | An editor opens | With no body flag and no editor |
|---|---|---|
| `without-body` (default) | whenever no body flag and no `--web` was given — `pr create` | — |
| `never` | never — `pr close`, `issue reopen` | nothing is composed; nothing is said |
| `forge` | never — `glab mr merge` | the forge composes the text from its own template, and the shim says on stderr that it was not checked. On `glab mr merge`, where one message was given and not the other — `--squash` with no `--squash-message`, or no `-m` for the merge commit — it says which |
| `interactive` | only from the command's prompt: stdin and stdout are terminals, no body was read off stdin, and no flag in `editor_unless` was given. A body flag does not close it, because the prompt still offers to edit the body | the forge composes the text. On `gh pr merge --squash` and `--merge` the shim asks the forge for it and judges it (below); anywhere else it says on stderr that it was not checked |

`editor_unless` lists the flags that skip the prompt. `--squash=false` is the
flag spelt off and does not count. `inert_flags` lists the flags under which the
command publishes nothing — it prints usage, or turns a setting off — so under
any `editor` no editor opens and nothing is said about a message, because there
is none; `--disable-auto=false` is spelt off the same way. Any of the three
fields on a table with no `editor_env`, `editor_unless` beside any `editor` but
`interactive`, or `inert_flags` beside `never`, is refused at load, because
nothing would read it.

### Judging the command line itself: `argv_subject`

`text_flags` and the other lists hand the rules the values a command publishes.
A rule whose subject is the invocation, not any text the invocation carries,
such as "no release is cut by hand", has nothing to read there. `argv_subject =
true` on a `[[shim]]` adds one more subject of kind `argv`: every word after the
command's own name, joined by single spaces (`release create v1.2.0 --notes x`
for `gh release create v1.2.0 --notes x`). It is added beside the flag values,
not instead of them.

Two seams hand a rule an `argv` subject: the shim, and `uphold hook` for each
command a harness's `Bash` call would run. Any other tool call is not a command
line, and hands the tool's name as a subject of kind `tool` instead (see
[`seams`](#seams--which-published-text-seams-run-a-rule)); `--text`, the git
hooks and the scan receive text and have no `argv` to hand a rule. A rule meant
for it names the kind so the flag values are not asked the same question:

```toml
[rule.no-release-by-hand]
message = "Cut a release from the release workflow."
regexp = '^release create\b'
subjects = ["argv"]
command.before = ["gh"]
command.scope = "always"

[[shim]]
command = "gh"
match = ["pr:create", "release:create"]
text_flags = ["-b", "--body"]

  [[shim.verbs]]
  match = ["release:create"]
  text_flags = ["-n", "--notes"]
  argv_subject = true      # this verb only; the table's value is false
```

A `gh api` or `glab api` call is read with that verb's own grammar and hands no
`argv` subject, whatever the table says.

**One rule covers the shim and an agent's shell call.** A `regexp`,
`require_regexp` or `prose_regexp` rule with `argv` in `subjects` is asked at
`uphold hook` as well, without `seams` naming it. The hook parses the command
with the [bash grammar](https://github.com/tree-sitter/tree-sitter-bash) and
asks the rule about each command in it, so what the shim sees only when its
link is reached first on PATH is refused before the shell starts:

* `/usr/bin/git push --force`, `cd x && git -C . push -f | tail`;
* a command in a subshell, a loop, a function or `$( )`;
* one started by `sudo`, `env`, `xargs`, `mise exec`, `timeout` and their like;
* one inside `bash -c '…'`, `eval '…'` or a here-document fed to a shell.

A command only mentioned, in a commit message, a search pattern or a file being
written, is not one the call runs. The table's `match` and the command's
built-in verb aliases read the line as they do at the shim. A rule with
`seams = ["hook"]` is not behind the table: `match` does not limit it, and it
needs no table at all. That is the rule for a command a script may run and an
agent may not type.

What the hook leaves to the shim:

* a rule whose scope, its own `command.scope` or its table's `scope`, is not
  `always`: the destination is read when the command runs;
* a command inside a script, a user's own alias, a shell variable or another
  program: `./release.sh`, `$GIT push`, `python3 -c '…'`;
* the part of a line that does not parse, which stderr reports.

`UPHOLD_ALLOW=<rule>` typed in front of the command is read by the shim, not by
the hook, whose environment is the harness's. `seams = ["shim"]` keeps a rule
from the hook. `uphold check` credits the hook for such a rule only where a
tracked harness settings file sends `Bash` to it.

### A baseline entry may be asked to say who excused it and why

`files.baseline` names a file of repository-relative paths a rule excuses, and
an entry that no longer matches is reported as stale — an exemption that has
stopped describing the tree is the rule switched off for that path.

A baseline holds two different things and the format could only express one:

* **debt** — eight modules awaiting the same migration. One reason at the top
  of the file covers every entry, and the file's header is the right place for
  it.
* **exceptions** — the places a rule is simply wrong. `.ljust(` building a
  five-column table should take the dependency; `.ljust(` building a two-column
  key/value list is correct and a table would read worse. No pattern separates
  those, so the entry excusing the second has to carry the judgment, and an
  unsigned entry holds only the path.

So an entry may be signed:

```text
# the places this rule is wrong
src/cli/top.py | alice | a two-column key/value list; a table reads worse
```

`path | owner | reason`, with `|` as the separator — whitespace already
separates the size baseline's count and a path may hold it, and `#` at line
start already means a comment.

Set `baselines_signed = true` at the top of the policy to require it. Off by
default, which is what every existing baseline file already is; a repository
turns it on when its baselines stop being one homogeneous debt. Unsigned
entries are then reported at the same tier as stale ones, and for the same
reason: both are a baseline that has stopped recording a decision somebody made.

A signature is an addition to the record and not a way out of it. A reason says
why an entry is there; it says nothing about whether it still needs to be, so a
signed entry still goes stale.

### A baseline entry may excuse one match and keep the file checked

A path entry excuses every hit in the path, so the file stops being checked at
all: excuse `secret_hash: String`, a digest, and an `api_token: String` added
beside it next month passes unseen. A `regexp` rule's entry may instead name the
matched text, double-quoted, after the path:

```text
src/registry.rs | "secret_hash: String" | alice | a SHA-256 digest, not a credential
```

The entry excuses a hit only when every match on the hit's line is text the
baseline names for that path, so a second match in the same file, or on the
same line, still fails. It goes stale when no match in the path is that text,
and it is signed and held to `baselines_signed` like a path entry.

A literal and not a second pattern: the pattern language has no lookaround,
and an exception written as a pattern could excuse matches nobody has written
yet, where a literal excuses only the text it names. Inside the quotes `\"` and
`\\` are the only escapes, and `|` is text. A match spanning lines cannot be
named this way; excuse its path. The entry is refused on a `path_regexp` or
`require_regexp` rule, whose hits carry no matched text, and beside a path entry
for the same path, which already excuses it. Under `redact_matches` a report
prints the entry's text as `[REDACTED_MATCH]`.

### A rule may declare a floor under what it selects

`files.min_selected = N` fails the rule when its selection comes in under `N`
files, naming the floor, the count and the keys that produced the count.

Without a floor, a rule that selects nothing passes, and every check kind
reports it the same way:

| check | with zero files selected | reported |
|---|---|---|
| `regexp` | nothing to match | `policy checks passed` |
| `require_regexp` | nothing to be missing the pattern | `policy checks passed` |
| `max_lines` | nothing to be too long | `policy checks passed` |
| `prose_regexp` | nothing whose prose could be read | `policy checks passed` |

`require_regexp` is the most exposed, because its purpose is to insist that
something is there. Narrow its `glob` past the files it was written for and the
rule passes on every run: a `glob` that stops matching is not reported at all.
A missing `include` root is not this case: it refuses the run with exit 2,
naming the rule and the root that does not exist. A root that cannot be
inspected, such as one under a directory the user may not search, also exits 2,
with the I/O error in place of the claim that the root is missing.

The floor is declared, and the count is measured against it:

```toml
[rule.workflows-declare-permissions]
require_regexp = '^permissions:'
message = "declare the token scopes the job needs"
files.include = [".github/workflows"]
files.glob = ["*.yml", "*.yaml"]
files.min_selected = 1
```

```text
policy check failed: workflows-declare-permissions (selection floor)
This rule selected fewer files than it declared it must. ...
selected 0 file(s), and `files.min_selected = 1` requires at least 1.
The keys that selected them: include = [".github/workflows"], glob = ["*.yml", "*.yaml"]
```

**A number rather than a boolean**, so a repository whose selection must cover
four workflow files writes `4`. `1` states *this rule still selects something*
and is what most rules want. `0` is refused at load, because every selection
meets it, the empty one included.

**Every check whose selection the scan builds reads it.** Zero *findings* is
the goal state for a match-forbidding rule; zero *files* is the goal state for
none of them. The floor is measured at the one place every rule's selection
passes through, so a check kind added later carries it automatically.

Where it is refused is a **guard** built-in carrying `[rule.files]` —
`prevent-unusual-unicode-in-files` scoped to `docs/`, say. There the table is a
scope the guard applies to one path at a time, and the scan never dispatches the
rule, so no count is ever taken for a floor to stand under. The three built-ins
the scan does select for — `links-resolve`, `anchors-resolve`,
`commands-resolve` — accept it, and it counts *files* where `require_any_link`
counts links and `require_any_anchor` counts anchors. A `links-resolve` rule may
hold both; they fail differently, and a glob typo is caught by the one that
counts files.

### A rule may reach the content its repository pins

`files.reach` says whose tracked files a rule selects from. `"repository"` is
this repository's own, and is what an absent key means. `"pinned"` adds the
content of every submodule the index pins, selected under its mount path:

```toml
[rule.member-readmes-name-an-owner]
require_regexp = '(?m)^Owner: '
message = "every member says who owns it"
files.glob = ["/*/README.md"]
files.reach = "pinned"
files.min_selected = 1
```

The pins are the gitlinks in the index (mode `160000` in `git ls-files -s`),
and each member is asked for its own `git ls-files` inside it. A member that
pins members of its own is followed the same way, at every depth. Not
`git ls-files --recurse-submodules`: that follows git's active-submodule
filter, and a rule that claims the pinned content must not pass over part of it
without a word.

- **A pinned mount that cannot be read is exit `2`**: not checked out, or
  checked out and marked inactive by `submodule.<name>.active` or
  `submodule.active`. The message names the mount and
  `git submodule update --init <path>`, which checks it out and marks it active.
  A CI checkout without `--recurse-submodules` goes red on a pinned rule, on
  purpose. A repository that pins nothing reads the same as at
  `"repository"`.
- **Paths are mount-prefixed everywhere**: findings, path baselines and size
  baselines key on `member/sub/file`, and `files.include` may name a directory
  inside a mount. `files.min_selected` counts the prefixed files.
- **The globs are the superproject's.** `include`, `exclude` and `glob` keep
  their gitignore meaning, rooted at the superproject: `/vendor.txt` is the
  superproject's own file, and `vendor.txt` matches at any depth, inside mounts
  too.
- **A member's `.gitattributes` is asked inside the member**, so a file it
  declares `-text` is skipped and listed like the superproject's own. A member
  whose attributes cannot be asked is exit `2`, as the superproject's is.
- **A link in a member's Markdown is the member's.** A leading `/` resolves
  against the member's root, and a link leaving the member is outside the
  repository, for `links-resolve` and `anchors-resolve` alike.
- **Nothing the member declares about policy is read**: not its policy file,
  not its excludes. The rule is the superproject's, and so is the verdict.

The direction is one-way. A member never borrows upward: run in a member with
no policy of its own, uphold stops at the member's root rather than loading the
superproject's. A repository may judge, downward, the content it pins, and
reports it under the mount path.

`files.reach` is refused on a guard built-in's `[rule.files]`, for the reason
`min_selected` is: there it scopes the bytes a hook is about to record, and no
path it is handed lies inside a mount. `uphold rules --effective --json` carries
`"reach": "pinned"` on a rule that declares it, and nothing on one that does
not.

### A rule may not be about its own declaration

A policy file is a tracked file, so a rule's `regexp` and `require_regexp` are
inside the corpus that rule scans. An unanchored literal therefore matches the
line it is written on, and both fields reach the same accident from opposite
directions:

| field | must find | a self-match is |
|---|---|---|
| `regexp` | nothing | a finding that is always there, naming the rule instead of the tree |
| `require_regexp` | something | a pass that is always there, exempting the policy file forever |

**A rule that matches its own declaration *and* selects the file that
declaration is in is refused at load.** Both halves are required. Most rules
never select the policy file — an `include` of `["cmd", "internal"]` with a
`glob` of `["*.go"]` cannot reach `policy/` — and a pattern matching its own
text under such a rule is harmless, so the scope test comes first. It reads
`include` exactly as the scan does, by path component: `policy`, `./policy`
and `policy/` are one scope, and `.`, `./` and the empty string are each the
whole tree, so no spelling of an entry reaches the policy file in the scan and
misses it here.

Three cures, and the refusal names all of them:

```toml
[rule.no-yubikey-mentions]
regexp = '\bYubiKey\b'
[rule.no-yubikey-mentions.files]
include = ["."]
exclude = ["policy/**"]     # 1. exclude the policy file
```

2. narrow `files.include` to what the rule is actually about;
3. anchor the pattern, so it cannot match the key it is written under.

Check the third before reaching for the first. `^Status:` does not match
`regexp = '^Status:...'`, because that line begins with `regexp`, so an
anchored pattern needs no cure, and a one-character class written to avoid a
self-match (`^Sta[t]us:`) is unnecessary.

Own rules only. A bundled set's rule is declared inside the binary and an
`inherit.paths` rule in a file the rule may not select; neither has a
declaration in this policy file to match.

## `uphold scan` — the content policy

Evaluates every rule over the repository's own files, using ripgrep's search
libraries rather than a second regex engine.

Exit codes: `0` clean, `1` violations, `2` the check could not be made. A
reader that closes the pipe (`uphold scan | head`) is not a failure: the rest of
the output is dropped and the exit code is unchanged. A write that fails for
any other reason is `2`, because the report did not reach its destination and a
caller holding half of it must not read `0` as a clean tree.

**What "the repository's own files" means is what git tracks.** The globs in
`[rule.files]` are applied to `git ls-files`, not to a directory walk. A tracked
file that some ignore pattern also matches — a `.gitignore` line, a
`.git/info/exclude` entry, or the operator's *global* ignore file, which is not
in the repository at all — is still tracked, still pushed, and still read by
everyone who clones it, and a walker that honored those patterns could not see
it. In a directory git has no index for, the tree is walked instead with **no**
ignore file consulted, which selects a superset of what would be tracked.
Over-reporting is the direction a checker may fail in; hiding a file is not.

**A submodule is its own repository**, so its content is not among a rule's
files: the gitlink is a pointer, and the scan passes over it. A rule that
declares `files.reach = "pinned"` claims that content too. See
[A rule may reach the content its repository pins](#a-rule-may-reach-the-content-its-repository-pins).

A path a rule selected and could not open — an unstaged deletion, a sparse
checkout, a directory this process may not enter — is **named on stderr and is
exit `2`**, after every other rule has reported. It is not dropped from the
list, because a rule that searched what was left and found nothing there would
otherwise print `policy checks passed` over a tree it never finished reading.
A finding outranks it: `1` when something was found, `2` when nothing was found
and something could not be read, `0` only when the whole selection was read and
was clean.

```toml
allowed_scripts = ["Latin"]

[inherit]
sets = ["process-residue"]          # bundled sets, named by what they refuse
disabled_rules = ["no-task-tracker-references"]

[rule.workflow-declares-permissions]
require_regexp = '^permissions:'
message = "declare the token scopes the job needs"
files.include = [".github/workflows"]
files.glob = ["*.yml", "*.yaml"]
```

`inherit.sets` names bundled sets to inherit; it does not add settings. There
is no `true` shorthand — naming the sets is cheap, and what a repository
inherits should be written in the repository. Twenty-two are compiled into the
binary and mirrored in [`policy/base/`](../policy/base), each **named by what
it refuses** so the name predicts the rule list:

| set | refuses |
|---|---|
| `process-residue` | authoring and process residue in committed content — conflict markers, home paths, dated and status metadata, tracker and thread references in documentation, private data paths — and the residue a process leaves in the policy file itself: a rule transcribed out of a set. **Installs `pre-commit` and `manual`**, and the two report different things |
| `code-residue` | a tracker reference in a source, configuration, build or packaging file: the tracker rule of `process-residue` over every file that is not Markdown, reST, plain text or a stylesheet, under its own id, for a tree whose comments already cite durable contracts. **Installs `pre-commit` and `manual`**, the same ceiling as the set it was split from |
| `credentials` | credential material a commit scanner does not own — populated environment files, browser profile and session stores. Secret shapes (private keys, service tokens, literal credential values) are gitleaks' job: inheriting it also turns on the gitleaks section of [`uphold supply-chain`](#gitleaks-which-owns-secret-shapes), the tool that owns secret shapes |
| `unmanaged-pins` | a version pinned where no manifest holds it — a shell install line, a `releases/download/vX.Y.Z` URL, a versioned `curl` or `wget` |
| `host-identity` | the machine the author is standing on — its username, home path, hostname and default route, read at scan time and searched for in content |
| `broken-links` | a markdown link naming a path that does not exist or leaving the repository, and a selection that yields no links at all. Text inside fenced blocks and inline code spans (any backtick-run length) is literal and not read as a link |
| `captured-fixtures` | a test fixture holding a non-ASCII letter, mark, digit or space, or a symbol or punctuation mark that belongs to one writing system or is East Asian wide, as the one signal that a capture from a live upstream survives redaction; symbols and punctuation every script shares pass |
| `doc-claims` | a document whose anchored fact disagrees with the record it names — a value the record does not hold, a key that is not there, a source or captured artifact that is absent |
| `default-token-grant` | a GitHub Actions workflow with no top-level `permissions:` block, whose `GITHUB_TOKEN` is therefore scoped by a repository setting rather than by the workflow |
| `hand-rolled-toolchain` | a host tool installed by hand where a version manager was available — a `curl \| tar` download-and-unpack, and the `$HOME/.local` symlink that puts its output on PATH. Deliberately silent on `curl \| sh` (a version manager's own bootstrap has nowhere else to live), on a host-prerequisite manifest beside it (a resolver provisions, a doctor verifies), and on distro packages |
| `comment-facts` | a measurement of your own data stated in a source comment, where no anchor can ever recount it — `# 60 s timeout`, `// ~127 MB of rlib`, `# 3 of 5 done`. The complement of `doc-claims`, which checks an anchored fact. Scoped to lines whose first token opens a comment, in source files by extension, so a string literal and a markdown bullet are never read. Lets through a version (`v1.14.1`, `Go 1.25`), a date (`2026-09-04`) and a citation (`ADR 0005`, `issue 101`), none of which is followed by a unit. It cannot tell your data from a platform constant, an enforced limit or a worked example, so it refuses the shape and the reader decides. Installs no git hook; the fix is to drop the measurement (or move it to the commit or pull-request body), and for a number that is not a measurement to give the code a named constant the comment points at. Never spell the digits out as words. Its second rule refuses a comment that says only what the next line says — `# the runner is ubuntu-latest` over `runner = "ubuntu-latest"` — by the `trivial_comments` test, over every file kind that check can read, tests excluded because a test's comment names the case rather than the code; the fix is a why, a constraint or a consequence, or deletion |
| `commit-message-residue` | authorship markers and unusual characters in the message a commit records — **installs `commit-msg`** |
| `unnamed-removal` | a function the change removes and the commit message does not name — **installs `commit-msg`**. The one set whose guard reads no artifact of its own: it judges what the parser, the diff and the message reported, and a file the parser could not read is exit `2` unless the diff saw the removal anyway |
| `unreviewed-history` | a merge made locally rather than through a pull request — **installs `pre-commit` and `pre-merge-commit`** |
| `mismatched-author` | a commit whose author or committer identity disagrees with the global one on the machine making it — **installs `pre-commit` and `pre-merge-commit`**, and declines with a note where no global identity is configured |
| `invisible-characters` | characters that draw nothing, in committed content and in the paths that carry it — **installs four stages**, and reads the whole tree at each |
| `stale-pins` | a hook pinned at a revision its upstream has left, or at none — **installs `manual`** alone, and reaches the network |
| `unowned-push` | a push to an owner this repository has not named — **installs `pre-push`**, and refuses to run until the repository says who it is |
| `private-names` | a private organization or repository named in a commit message, a staged diff, or the tracked tree of a **public** repository — **installs five stages**, and refuses to run until the repository says whether it is published |
| `stale-visibility` | a policy declaring `private` over a repository the forge serves as **public** — **installs `pre-push` and `manual`**, and reaches the network. Refuses that one direction only; it can never confirm privacy |
| `published-text` | host identity, refused markers and private names in the text a command is about to publish — a pull-request body, an issue title, a branch name in a push — and, as `unowned-forge-target`, a `gh` invocation bound for a repository this workspace does not own, which refuses to run until the repository says who it is, and, as `no-empty-merge-subject`, a merge commit subject that is blank once the forge's ` (#N)` is taken off, at the shim, at the harness hook and over a message given to `--text` — see [a merge with no subject](#a-merge-with-no-subject) — and, as `ruling-citations-resolve`, an `Answered:` line citing a catalog line that does not resolve at the uphold revision the repository pins — see [a ruling's citations](#a-rulings-citations) — and, as `questions-name-a-standard`, a design question under a questions heading with no `Standard:` line naming the published standard it follows, with a link, or why none fits — see [a design question's standard](#a-design-questions-standard) — and, as `citations-linked`, a citation of an RFC, an Internet-Draft, a BCP or STD, a CVE, a CWE, a GHSA, a DOI, an arXiv id, a WCAG success criterion, a PEP, a Unicode report, an ISO or an IEEE standard that does not link to what it cites — see [citations of standards and identifiers](#citations-of-standards-and-identifiers). **Installs no git hook**: its rules run at the shim seam (`gh`, `git push`), and it refuses to load until the repository has declared the `[[shim]]` tables itself — see [the set's command ceiling](#what-a-bundled-set-may-install) |
| `prose-shapes` | four sentence shapes that carry nothing — a sentence announcing what the next one will say, a clause behind a dash restating the one in front of it, a hedge admitting no uncertainty, an objection nobody raised being answered. **Installs no git hook**: its rules run in `uphold scan` and at the shim seam (`gh`, `git push`), and like `published-text` it refuses to load until the repository has declared the `[[shim]]` tables itself. `UPHOLD_ALLOW=<rule-id>` is the waiver for the sentence a rule is wrong about |
| `narrated-history` | a document's sentence narrating how something changed, in Markdown outside `adr` directories; the near misses it lets through are listed in the set's header. **Installs no git hook and no command**: it runs in `uphold scan` only, because a commit message and a pull-request body are where a change is narrated. A baseline entry excuses the one sentence it is wrong about |

The nine sets from `commit-message-residue` through `stale-visibility` install
git hooks, so each is a separate decision about what is refused and when:
`stale-pins` needs the network, `invisible-characters` reads the tree at four
stages and is the slowest hook, `unreviewed-history` runs before every commit,
and two of them require a top-level declaration before they run:

```toml
owner = "your-org"          # at the top of the policy file
visibility = "public"       # ditto

[inherit]
sets = ["unowned-push", "private-names"]
```

Both are top-level fields rather than rule parameters: neither is a property of
one rule, and a rule arriving from a set cannot be handed a parameter (see
[built-in parameters](#built-in-parameters)).

`owner_required = true` on the rule is what makes the omission an exit `2`
rather than a guard that quietly reads the answer off `origin`, which is the
remote most likely to be the thing that went wrong. `allowed_owners` or
`allowed_repos` satisfy it too: naming the destinations is a way of saying who
you are.

`visibility_required = true` is the same argument for the other fact. The
private-name guards fire on one condition — is this tree public — and left to
themselves they ask the forge, which answers `unknown` with no token, `unknown`
with no network, and answers about the visibility a repository has *today*,
which is the thing that changes on the day it matters. `visibility = "private"`
is a real answer, not an opt-out: it says the condition does not hold here.

**What then checks the declaration** is `stale-visibility`, and it is a separate
set because it reaches the network. Declaring the visibility makes the guards
offline and deterministic, and it also makes the file a **cache with no
reconcile**: flip a repository to public and the policy goes on saying `private`
forever, with the three private-name guards standing down over a tree everybody
can read.

The rule refuses **one direction and only one**, because that is the only
direction a probe can establish. No probe can prove a repository is private — a
`404` is a private repository, a deleted one, a renamed one, and a request that
carried no credentials — while any probe can disprove it, and disproving it is
what catches the leak.

| declared | what the forge says | outcome |
|---|---|---|
| `public` | not asked | passes, and says no request was made |
| `private` / `internal` | `public` | **refused**, naming the flip |
| `private` / `internal` | `private` / `internal` | passes |
| `private` / `internal` | nothing it could be asked | **exit `2`** — never "confirmed private" |
| nothing declared | not asked | **exit `2`** — no claim to check |

The last two rows are deliberate. If a failed lookup could settle the answer,
an offline machine would switch the guards to `private` and disable a
disclosure check silently. The declaration stays the input; the probe only
ever refuses.

It installs at `pre-push` and `manual` and never at `pre-commit`, for the same
reason as `stale-pins`: a network round trip on every commit invites disabling
the guard.

**Two different "unknowns", and only one of them is `refuse_unknown`'s.** A
forge that *answers* `404` has said something about the name: no repository
visible to this client has it. A forge that could not be asked — no `gh`, no
credentials, a rate limit, no network — has said nothing, and the guard did
not run. The two are reported differently:

| what happened | outcome |
|---|---|
| forge answers `public` | passes |
| forge answers `private` / `internal` | refused |
| forge answers `404` | reported; refused only under `refuse_unknown` |
| forge could not be asked | **exit `2`** — always, whatever `refuse_unknown` says |

The shim seam's `scope = "public-target"` asks the forge the same question and
gives the bottom row the same answer: a scope that could not be evaluated is
exit `2` before the command runs, and `unresolved = "run"` on the `[[shim]]`
table opts out. A repository that declares its own `visibility` answers the
question offline for a destination taken from `origin`; a destination named on
the command line is always put to the forge. Both are described under
[the shims](#uphold-shim--the-shims).

So **`gh` must be authenticated wherever these rules run**, CI included. In a
GitHub Actions job that means `GH_TOKEN: ${{ github.token }}`; the job token
reads this repository and public ones and answers `404` for everything else,
which is the right answer for an invented name. A job without a token exits
`2` rather than passing.

`private-names` does not turn `refuse_unknown` on. What is left fail-open under
that default is the `404` alone, and a `404` is what every invented name in a
document or test fixture produces. Turn it on per repository after naming those
in `public_repos`.

**A name on a host that is not GitHub.** `gh` answers for github.com and for
nothing else — a GitHub Enterprise host is a different forge that happens to
share the software, and asking github.com about a name seen on
`github.acme.com` answers about somebody else's repository. Every other
`host.tld/owner/repo` is therefore a name this tool has no answer for, and which
of two answers it gets depends on **whose name it is**:

| the owner segment | outcome |
|---|---|
| a declared `private_owners` owner, or the policy's own `owner` | **exit `2`** — could-not-look, printed beside any finding |
| anybody else | reported as unresolved; refused only under `refuse_unknown` |

A repository under an owner this policy has named is the case the rule exists
for, so silence about it is not a pass. Any other `host.tld/a/b` is usually a
DOI, a license URL or an article with the shape of a repository name, and
treating those as could-not-look would require every consuming repository to
enumerate every host it cites.

`foreign_hosts` is how a repository says a host is not a forge at all, which
quiets both rows:

```toml
foreign_hosts = ["git.acme-internal.example", "*.sr.ht"]
```

Host globs, matched case-insensitively. It is a top-level policy field for the
same reason as `private_owners_file` (see [built-in
parameters](#built-in-parameters)), and a rule may write its own list, which
**replaces** the policy's for that rule rather than extending it. Neither list
replaces the built-in one: `claude.ai` is quiet in every policy, because an
assistant session link has the shape `host/owner/repo` and is not a forge. The
built-in list holds only hosts that serve no `owner/repo` path for anybody, and
a policy's `foreign_hosts` **extends** it.

`doc-claims` is the one set whose rule needs the author to write something
beside the prose, so its grammar is here rather than only in the set. A
document that leans on a value carries a marker naming where the value lives:

```markdown
<!-- fact-anchor: source=config/services/db.yaml key=read_path states=api -->
#    fact-anchor: source=config/accounts.toml key=sbi.tier states=broker
//   data-anchor: artifact=captures/*/filing.json states=the issuer's own NAV
```

`source` is a repository-relative YAML, TOML or JSON file and `key` a dotted
path into it, where an integer segment indexes a list and a negative one counts
from the end. `states` is the value the prose relies on and **runs to the end of
the marker** — a stated value has spaces in it often enough that stopping at the
first would silently compare half of it — with a trailing `-->` or `*/` not part
of it. A null renders as `none`, a boolean lowercase.

`artifact` is a glob, and a `data-anchor` is checked only for **presence**. The
value inside is never compared, because the point of a captured document is that
this repository does not get to say what it contains; what fails is a literal
standing in for a document nobody captured.

Unlike `broken-links`, this set does **not** set a floor by default. Zero
anchors is the goal state — every fact rendered or read at runtime, no sentence
needing one pinned — so `require_any_anchor = true` is opt-in for a repository
that has decided its anchors are load-bearing.

Each is named separately because taking one is a separate decision:
`unmanaged-pins` refuses a shape a repository that vendors its dependencies
has on purpose, `host-identity` shells out to read the running machine, and
`captured-fixtures` refuses the script a parser's own test corpus is made of.
The `process-residue` set rejects GitHub issue and PR URLs and numbered tracker
references in documentation — Markdown, reST and plain text — under
`no-task-tracker-references`. The same pattern over every other tracked file —
source, configuration, scripts, packaging, including systemd `Documentation=`
fields, but not CSS, Sass, Less or Stylus, where a hash and digits is a
color — is `no-task-tracker-references-in-code`, the one rule of the
`code-residue` set, and the two exclude each other's files so a line is under
exactly one of them. The scopes are two sets rather than one rule because
`[inherit]` takes sets whole and disables rules by id; it cannot narrow a
scope. Keep the durable explanation in the repository; issues can
point to code, but code must not require an issue to explain it. Captured
logs, bug reports, and benchmark results belong in issues. Benchmark programs
and synthetic fixtures belong in the repository. Git history owns edit dates
and change history; tracked files describe the current contract.

`no-process-history-references`, in the same set and over the same
documentation globs, refuses the narrative form alone — a sentence that says a
point was settled in a discussion, in an issue, a thread or a PR, and names no
record — and nothing the tracker rule reads. The two rules are disjoint: the
record-naming forms, in any case of `issue` and `pr`, belong to the tracker
rule, so no line is reported twice.

The static checks recognize tracker references, authoring-date headers,
changelog filenames, and log filenames. Identifying a pasted bug report,
benchmark result, or narrative edit history requires review; these checks do
not claim to recognize arbitrary prose. Both tracker rules retain the set's test
directory and Go test exclusions for synthetic examples, and exclude `testdata`.
Date and log rules exclude `tests/fixtures`, `test/fixtures`, and `testdata`.
Unqualified all-uppercase identifiers are not treated as repository shorthand,
and bare numbers need prose context, an opening delimiter, or a list separator
(a comma, semicolon, or slash) before them, so standards citations remain valid
and a citation list that names its repository once is read to its end. After a
separator, three or six digits followed by a closing paren, a semicolon, a
comma, a percent sign or a percentage are a color, as in
`color-mix(in srgb, #000 20%, white)`, and are not read. Other legitimate
literal uses need a scoped override.

The binary lists what a set contains:

```sh
uphold rules --set process-residue           # the set's rules, one per line
uphold rules --set process-residue --json    # the same set, field for field
uphold rules --sets --json                   # every bundled set, field for field
```

The JSON form exists for one question the summary cannot answer. A set ships
compiled in, so a pattern edited between two releases changes what is refused in
every repository that inherits it, **with no diff in any of them**:

```sh
diff <(uphold-1.1 rules --sets --json) <(uphold-1.2 rules --sets --json)
```

The same document is committed here as
[`policy/base/sets.lock.json`](../policy/base/sets.lock.json), and a test
refuses a tree where it has drifted from what the binary would install — so a
change to a bundled set is a reviewable diff in the repository that owns it.

### What a bundled set may install

What a set may install is declared in the set, and it is a ceiling rather
than a description:

```toml
[set]
stages = ["pre-commit", "manual"]   # empty (the default) means: no git hook at all
commands = ["gh", "git push"]       # empty (the default) means: no command at all
```

A rule in a bundled set declaring a hook outside that list is refused at load.
Beside the ceiling, a set's top level may carry one default for the policies
that inherit it: `private_owners_file`, with `private_owners_optional`, which
the policy's own top-level line overrides — see
[where the owner list lives](#where-the-owner-list-lives). No other top-level
field is adopted from a set.
`commands` is the same ceiling for the shim seam: the `command.before` lines
the set's rules may name, matched **verbatim** — `"git push"` does not admit
`"git"` — so a set cannot widen its reach without editing the line that says
what it may do. What the ceiling does not grant is a shim: a set declaring
`[[shim]]` is refused outright, and a repository inheriting a set whose rules
name a command it has no `[[shim]]` for is refused at load with the table to
write, because a program in front of a real command is a decision the
repository makes visibly or not at all.
The constraint it makes mechanical is *a new guard gets a new set name rather
than joining an existing one*: a content rule arriving with a version bump is a
finding somebody argues about, and a guard arriving the same way is a commit
refused in every inheriting repository at once. Widening `stages` is possible
and is a one-line diff that says so. `[set]` in a repository's own policy, or in
an `inherit.paths` file, is refused — nothing there ships compiled in, so
nothing there has the problem the ceiling exists for.

Organization rules may instead come from a GitHub repository at an immutable
commit. They are merged after `inherit.paths`, before the repository's own
rules, and use the same `[override.<id>]`, shadowing and `disabled_rules` behavior:

```toml
[inherit]
remote = [{ repo = "example/policy", rev = "0123456789abcdef0123456789abcdef01234567", path = "policy/org.toml" }]

[override.org-rule.files]
exclude = ["fixtures/**"]
```

`repo` is `owner/name` on GitHub. `rev` must be a full 40-character commit ID;
a branch, abbreviated ID or tag is refused with exit 2 because it can move.
Resolve a release tag to its commit before recording the pin. Missing commits,
unreachable repositories, missing files, symlinks, directories, non-UTF-8
content and invalid policy all fail with exit 2. Nothing falls back to the
repository's latest revision. Each load fetches into a fresh temporary bare
repository and removes it afterwards; network access and Git credentials for
private sources must therefore be available wherever the policy runs. Git's
normal credential helpers and URL rewrites apply. Terminal and askpass
credential prompts are disabled; HTTP transfers below one byte per second
for 30 seconds abort. No checkout, submodules or source repository hooks run.

Only rules are adopted. Remote files may not declare their own `[inherit]`,
`[override]` or `[[shim]]`: sources and shims remain explicit decisions in the
consumer's own policy. The same holds for an `inherit.paths` file, and any
other top-level line in either kind (`owner`, `visibility`,
`private_owners_optional`, `foreign_hosts`, `redact_matches`,
`allowed_scripts`, `baselines_signed`) is refused at load, naming the line,
rather than dropped: each states a fact about the repository that inherits. This deliberately leaves org-wide shim inheritance
unsupported, separately from the bundled-set constraint. `rules --effective`
shows each remote rule's repository, commit and path; `--json` includes them in
its `remote` object, preserved when an override adjusts the rule. An own rule
that replaces the inherited id has its own provenance instead.

`inherit.disabled_rules` drops an inherited rule, and naming an id nothing
inherited defines is an error. `inherit.paths` merges extra policy files,
repository-relative, after the bundled sets. A path must stay inside the
repository: an absolute path, one that climbs out with `..`, and one that
resolves outside through a symlink are each refused at load with exit 2. A
repository's policy is its own, and a member does not borrow upward from what
encloses it, the same line `discover` holds; a member that inherits
`../policy/rules.toml` would pass inside its superproject and fail in a
standalone clone.

A repository's own rule of the same `id` replaces the inherited one **whole**,
so it is the spelling for a rule that checks something different. To adjust an
inherited rule while keeping its check, write an override:

```toml
[override.no-task-tracker-references]
files.exclude = ["src/**"]

[override.unowned-forge-target]
command.before_append = ["git push"]     # added to the set's command.before

[override.prevent-unusual-unicode-in-files]
allow = ["U+3000"]                       # added to the set's allowances
message = "Only the ideographic space is admitted in these files."

[override.no-broken-doc-links]
require_any_link = false                 # no internal link here yet
```

The inherited rule is kept, with its `regexp` or `builtin`, its provenance and
every field the override does not name. What an override may carry is what
leaves the check alone:

| field | effect | refused where |
|---|---|---|
| `files.include`, `files.exclude`, `files.glob` | replaces the set's value | — |
| `command.before_append` | adds commands to the set's `command.before` | the rule stands in front of no command, or already names the entry |
| `allow` | adds allowances to the set's list | the rule's built-in reads no `allow` |
| `require_any_link` | sets the `links-resolve` floor | the rule is not `links-resolve` |
| `message` | replaces the wording | — |

`uphold rules --effective` prints the fields an override changed beside the rule
(`[override: allow, message]`, and `"overridden"` in `--json`), so a reworded
message reads as this repository's and not the set's. A tightening the set ships
later reaches the adjusted rule on the next pin bump, which is what a full copy
under the same `id` cannot promise: it pins the pattern at whatever the set
shipped the day it was pasted.

`--json` also names each rule's `files.baseline` as `"baseline"`, where one is
set, so a caller deciding which copy of a baseline to trust -- a review gate
that reads the rules from a base and the tree from a head -- asks the loader
rather than reading the policy files a second time.

Four shapes are refused at load, each naming the table:

- an override carrying any other key, such as `regexp`, `builtin`,
  `command.scope` or `files.multiline`, with the fields it may carry listed.
  A copy that changes what the rule matches is a rule of the repository's own
  and is written as `[rule.<id>]` in full, where the shadow note below reports
  it;
- an additive field with nothing to adjust, per the table above, or an empty
  `allow` or `command.before_append`;
- an override of an `id` nothing inherited defines, or one that
  `inherit.disabled_rules` drops;
- an override beside an own `[rule.<id>]` of the same `id`: the rule replaces
  the inherited one and the override keeps it, so one of the two is not doing
  what it says.

An `[override]` table in a bundled set or an `inherit.paths` file is refused
too: it belongs in the policy whose `[inherit]` line brings the rule in.

Two things a set says out loud, because a set is the one place a rule can run
from without appearing in any file in the repository it runs in:

- **A refusal names the set it came from**: `guard refused: no-merge-commit
  [set: unreviewed-history]`. A reader greps their policy for that id and finds
  nothing, because the whole declaration is one word in an `[inherit]` line.
- **A same-id rule that changes the CHECK is reported at load**, on stderr, as
  a note and not a refusal. Adjusting an inherited rule without changing its
  check is the `[override.<id>]` table above; replacing a compiled-in `builtin` with a
  `regexp` of your own under the same id is a private copy of somebody else's
  rule, and it is invisible to everything else here — the id resolves, so
  every claim naming it reconciles green.

The same argument in the other direction is a check: `no-hand-copied-base-rule`
(shipped in `process-residue`) refuses a rule written out by hand under an id a
set already ships, from a set the repository does not inherit. It names the id,
the owning set, and what else inheriting that set would bring. A rule of the
same id from a set the repository **does** inherit is the documented override
and stays silent.

It runs at two stages and they answer different questions:

| stage | what it reports |
|---|---|
| `pre-commit` | only the ids **this change adds**, against the policy file at `HEAD` |
| `manual` | **every** transcription in the policy — the sweep |

A `manual` stage runs only when someone asks for it, so the sweep alone reports
nothing in practice. Refusing the *addition* rather than the *state* lets the
hook arrive without refusing any existing commit, while a new transcription
cannot be committed silently.

These fields interact, so "which rules does this repository run" cannot be
answered by reading the `[rule.*]` tables. The loader answers it:

```sh
uphold rules --effective          # every resolved rule, and where it fires
uphold rules --effective --json   # the same, for a program
```

The JSON is one array of `{"id": ..., "git_hooks": [...], "seams": [...]}`, in
the order the engine resolved them, so no other tool has to re-implement the
loader to find out what runs.

`seams` is one or more of `scan`, `guard`, `shim`, `hook`, `text` and
`guard-text`, and it is the half `git_hooks` cannot express: an empty hook list
is true of a content rule and of a checker standing in front of a command
alike. An empty `seams` means nothing runs the rule at all, which the loader
refuses.

`text` is `uphold scan --text` and `guard-text` is `uphold guard --text`. They
are two entries because they run different rules: only `guard --text` runs the
text guards, such as `citations-linked`. A rule's own `seams` field still names
both commands as `text`.

The two requests this shape exists to make writable:

```toml
# Stand in front of `gh pr create`, search the tree, install no git hook.
[rule.no-ai-authorship-trailer]
regexp = '(?im)^Co-Authored-By:.*<noreply@'
message = "Remove the marker; represent the work as your own."
files.glob = ["**/*.md"]
command.before = ["gh pr create"]

[[shim]]
command = "gh"
match = ["pr:create"]
```

```toml
# `git push` and nothing else.
[rule.no-published-host-identity]
exec = "uphold scan --text -"
message = "Use neutral placeholders."
command.before = ["git push"]

[[shim]]
command = "git"
collect = "git-refs"
```

**A `command.before` and a `[[shim]]` are two halves of one seam, and the load
refuses either half on its own.** A checker naming a command no `[[shim]]`
declares is never invoked by anything; a shim no checker names collects the
subject, consults an empty list of checkers and execs anyway — reporting a pass
over text nothing read. Both failures are silence at run time, so load is the
only place they can be said.

```sh
uphold scan                 # the tree
uphold scan --text -        # a commit message, a release note, a PR body
```

`--text` exists because the content that leaks host identity most often is the
content that never becomes a file. It runs the `forbidden_literals` rules —
those describe the running machine, so they mean something against any text —
and every [`prose_regexp`](#prose_regexp--the-sentence-not-the-file) rule that
declares `command.before`, which is how a shape refused in a pull-request body
is also refused in the commit message `uphold-scan-text` reads at `commit-msg`.
A `regexp` rule is not run here: it is scoped to paths and file types, and
firing it at prose would be guesswork. Neither is a prose rule that names no
command, for the same reason.

Two things it does not do. It does not decode: text that is not UTF-8 is exit
`2` naming the offset, because a lossy decode searches U+FFFD where the bytes
were and calls the result clean. And a repository declaring `forbidden_literals`
rules of its own does not switch the built-in host-identity rule off — the
built-in is added unless one of the declared rules is itself
`forbidden_literals = "running-os-identity"`. Declaring a rule about something
else is not a decision to stop checking this.

### `comment_regexp` and `trivial_comments` — the comment, not the line

Both parse the file rather than searching it, in Rust, Python and Go. That is
the whole reason they are separate checks: `regexp` reads bytes, so
`let marker = "// TODO";` is a hit for a rule about `// TODO` and there is no
way to write the difference down. These read comment nodes, so a marker inside a
string literal is a string literal.

Both also read the files no grammar here parses and every reader agrees about:
TOML, YAML, shell (`sh`, `bash`, `zsh`, `fish`), ini and `cfg`, and a dotfile
with no extension (`.gitignore`, `.editorconfig`). In those a comment is a line
whose first non-blank character is `#`, and only that — a `#` after code may be
inside a value (`color = "#fff"`), so a trailing remark is never read and a
string can never be mistaken for one. The shebang opening a script is an
interpreter directive, not a comment. A rule that selects only files of no
readable kind is refused as a rule its author believes runs, which is why a
bundled rule names every readable extension in its `files.glob` and no other.

```toml
[rule.no-before-after-narrative-in-source]
message = "State what holds, not what it replaced."
comment_regexp = '(?i)\bused to be\b'
files.include = ["src"]
files.glob = ["*.rs", "*.py", "*.go"]

[rule.no-trivial-comment]
message = "This comment says only what the code beneath it already says."
trivial_comments = true
files.include = ["src"]
files.glob = ["*.rs", "*.py", "*.go"]
```

**Documentation comments are excluded from both.** `///` and `//!` are published
output, not remarks to the next reader, and a check that cannot tell them apart
from `//` is one whose findings, acted on, delete a public item's documentation.
The grammar marks them; nothing here matches on the prefix, which is what a
prefix test gets wrong by construction — `///` starts with `//`.

Rust is the only one of the three whose grammar marks them. Python has no such
syntax, and Go's godoc comment is spelled `//` like every other — so in Go every
comment is an ordinary one, which is the reading that leaves the check doing
something. Guessing from position would make every comment above a declaration a
doc comment and exclude it.

`trivial_comments` is a subset test and carries no list of boring verbs: a
comment fails when every word it contributes is a word the statements beneath it
already name, counting their string literals. `// Stop and disable dnsmasq` over
`systemd::stop("dnsmasq")` and `systemd::disable("dnsmasq")` fails; the same
comment with a reason attached does not, and no list had to be edited for that to
be true. The code it is judged against runs from the comment to the next blank
line or the next comment — where a reader stops attributing it. In a
`#`-commented file there is no statement to run to, so the code is the one line
beneath the comment, its identifiers split on case, underscore and hyphen and
the words of its values counted: `# the runner is ubuntu-latest` over
`runner = "ubuntu-latest"` fails, `# the cheapest runner` over the same line
does not.

Eight shapes are left alone, each because its words restate the code by design
while the comment is doing something else: a trailing comment on the same line as
code, one line of a multi-line comment run, a separator (`---`, `===`, box
drawing), a worked example (containing `=` or `→`), a parenthesised aside, a
comment holding a link, one holding a number with a unit (that is a
measurement, and the `comment-facts` set has the rule for it), and one with
more than six content words, which is a paragraph describing the code rather
than a line repeating it. A tree that wants its separators gone writes a
`comment_regexp` saying so; this check does not reach that verdict on its own.

There is no fixer, and that is a decision rather than a gap. A comment worth
deleting is usually worth replacing with the reason the code is that way, and
that is not an edit a checker can make.

### `forbidden_literals` — what must appear nowhere

```toml
[rule.no-host-identity]
forbidden_literals = "running-os-identity"
ignore_literals = ["nas", "lab"]     # extends the default ignore list below
message = "use neutral placeholders"
files.include = ["."]
files.word = true
```

The name says what fails: a literal describing **this machine** — username,
home path, hostname and its identifying segments, default-route addresses —
found in content. Sources: `running-os-identity`, `running-os-metadata`
(identity plus route), `running-default-route`, and `running-user-email` (every
`user.email` git resolves, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_EMAIL` and
`EMAIL`, whose matches are always reported as `[REDACTED_MATCH]`). `forbidden_literals_from`
names any command producing one literal per line (`label<TAB>value`, or a bare
line as its own label):

```toml
[rule.no-lan-hostnames]
forbidden_literals_from = "awk '/^[^#]/ { print $2 }' /etc/hosts"
message = "use neutral placeholders"
files.include = ["."]
```

Every source is asked once per process. The guard judges each argument, body
and file a shim run collected as its own text, and a command that answers a
question about the host answers it the same for all of them, so the first
text runs the command and every later one reads its output — or its failure.
The built-in sources shell out to `uname` and `ip` on the same terms.

**The default ignore list.** Some literals are never searched for, because
they describe a machine's *kind* rather than its owner and would fire on every
legitimate mention. The suppression is a documented list rather than a
hard-coded one; `ignore_literals` extends it per rule, and the defaults are:

- distribution and OS words — `alma`, `alpine`, `arch`, `archlinux`,
  `armbian`, `bsd`, `cachyos`, `centos`, `darwin`, `debian`, `endeavour`,
  `endeavouros`, `fedora`, `gentoo`, `kali`, `linux`, `macos`, `manjaro`,
  `mint`, `nix`, `nixos`, `openwrt`, `opensuse`, `pop`, `popos`, `raspbian`,
  `redhat`, `rhel`, `rocky`, `suse`, `ubuntu`, `unix`, `void`, `windows`
- architecture words — `aarch64`, `amd64`, `arm`, `arm64`, `i386`, `i686`,
  `riscv`, `riscv64`, `x86`, `x8664`, `x64`
- role and form-factor words — `box`, `build`, `builder`, `cloud`, `desktop`,
  `dev`, `gateway`, `guest`, `home`, `host`, `lab`, `laptop`, `local`,
  `machine`, `main`, `media`, `nas`, `node`, `router`, `server`, `srv`,
  `test`, `virt`, `workstation`
- `runner` (a CI machine's own name), and any hostname segment shorter than
  three characters or all digits — too collision-prone even under whole-word
  matching
- any hostname segment that names a package the repository locks: a
  `[[package]]` `name` in a tracked TOML lockfile (`Cargo.lock`, `uv.lock`, a
  uv script's `<script>.lock`, `poetry.lock`). A file that depends on a
  package must name it, and the name is the registry's, not the machine's.
  The whole hostname, the username and the home path are searched for
  whatever a lockfile holds

### `encoding` — the bytes, not the text

```toml
[rule.scrape-output-is-shift-jis]
encoding = "Shift_JIS"                # a WHATWG charset label
message = "scrape output is Shift-JIS by contract"
files.glob = ["scrape/**/ja/**"]
```

Fails when a selected file does not decode cleanly under the declared charset.
The label is a **WHATWG encoding label** — `"UTF-8"`, `"Shift_JIS"`,
`"EUC-JP"`, `"windows-1252"` — resolved against the registry browsers use; an
unknown label is refused at load, not at the first file.

Deliberately separate from `allowed_scripts`: encoding is a property of the
bytes, script is a property of the decoded text. Two fields can say "UTF-8
file containing Japanese" and "Shift-JIS file containing Japanese" apart —
and they compose, so a Shift-JIS file covered by both is decoded under its
declared charset and then script-checked as text.

**Every check reads the declaration, not only `allowed_scripts`.** A selected
file is decoded once — as UTF-8 where it is UTF-8, under a covering `encoding`
rule where one selects it, by its byte-order mark otherwise — and the text is
what `regexp`, `forbidden_literals`, `require_regexp`, `comment_regexp`,
`prose_regexp` and the script check all read. A file whose bytes nothing can
decode goes into the unreadable list: reported beside the findings, exit `2`,
and never a pass. A binary file is the one skip, because it has no lines for a
pattern to be found on.

### `redact_matches` — the finding without the text

```toml
redact_matches = true    # at the top of the policy file
```

Prints the rule and the location of every hit and **not the matched text**. For
the tree where the finding is itself the secret: a `forbidden_literals` rule
refusing a hostname writes that hostname into a CI log every time it fires, and
the log is read by more people than the file was. With redaction enabled,
literal findings omit the source label because it can contain the literal.
A malformed path baseline entry is reported by file, line number and reason
without quoting the entry.

Off by default, because a finding whose text a reader cannot see is one they
have to reproduce locally before they can act on it. It is a policy field
rather than a rule one: what may be printed is a property of where the output
goes, not of any one rule.

### `max_lines` and `max_bytes`, and the baseline that ratchets them

A language's own linter caps the length of the files its parser opens. These run
over whatever `files.*` selects, so the Markdown, the workflow YAML and the
generated table are in scope too — and they take a baseline, which is the reason
they are here rather than deferred to that linter.

```toml
[rule.keep-modules-readable]
max_lines = 400
message = "split the module"
files.glob = ["src/**/*.rs"]
files.baseline = "policy/size-baseline.txt"

[rule.keep-the-agent-file-small]
max_bytes = 20000
message = "the file outgrew its purpose; split it"
files.glob = ["AGENTS.md"]
files.baseline = "policy/byte-baseline.txt"
```

**Two checks and not one field with a unit**, because they bound different
things and a repository means one of them. Lines are what a reader feels, and a
reflow changes them; bytes do not move when a paragraph is rewrapped, and a cap
in lines is defeated by writing longer lines while a cap in bytes reads as
arbitrary to the person who hits it. A file that should be bounded both ways
gets two rules — which is what the exactly-one-check rule says everywhere else,
and it keeps each report in the unit its own cap was written in.

One `path count` per line, in that rule's own unit. A listed file is held to
**its own number** instead of the limit and fails when it grows, so what is
already oversized is frozen rather than exempted — the difference between a
ratchet and a suppression comment, which is invisible in the policy and
permanent in the file. A file listed under a `max_bytes` rule is a count of
bytes; the same file listed under a `max_lines` rule is a count of lines, and
neither baseline can be read by the other rule.

A baselined path the rule no longer selects is reported. An allowance nothing
reports is the rule switched off for that path, and it would apply again in full
the day something takes the name back.

Not to be confused with [`[review] max_lines`](#the-review-tier), which budgets
the compiled review document rather than a file a rule selects.

### `prose_regexp` — the sentence, not the file

`regexp` reads bytes and `comment_regexp` reads comment nodes. Neither can carry
a rule about how a **sentence** is written, because a sentence is spelled
differently in every file that holds one: a wrapped paragraph in a document, a
run of `//` lines in a source file, a run of `#` lines no grammar here parses at
all. So `prose_regexp` is handed the prose, one **span** at a time — one run of
it, unwrapped onto a single line, carrying the line the run starts at.

```toml
[rule.no-empty-hedge]
prose_regexp = '(?i)\b(?:arguably|it is worth noting|needless to say)\b'
message = "State the claim, or state what is actually unknown about it."
files.include = ["."]
files.min_selected = 1
command.before = ["gh", "git push"]
```

The extractor is chosen by the file's kind:

| file | what is prose |
|---|---|
| `.md` | the whole file, minus fenced blocks (` ``` `, `~~~`) and indented code, as a CommonMark parser places them |
| `.rst`, `.txt`, `.adoc`, and a file with **no extension** | the whole file, minus fenced blocks, at any indentation |
| `.rs`, `.py`, `.pyi`, `.go` | the comments, read by the grammar — **doc comments included** |
| `.toml`, `.yaml`, `.yml`, `.sh`, `.bash`, `.zsh`, `.ini`, `.cfg`, and a dotfile with no extension (`.gitignore`) | the lines whose first non-space character is `#`, with the `#` stripped |
| anything else | nothing |

Two consequences. **A wrapped sentence still matches**: the
lines of a paragraph are joined before the pattern sees them, which is why
`files.multiline` is refused beside `prose_regexp` — the span is already one
line and there is nothing left to span. And **a file of any other kind
contributes nothing**, silently: `files.include = ["."]` over a mixed tree is
the normal thing to write, and a captured PNG under it is not a document
somebody wrote badly. That silence is indistinguishable from prose with nothing
wrong in it, so a prose rule is the one most worth giving a
[`files.min_selected`](#a-rule-may-declare-a-floor-under-what-it-selects).

**Code is found where a CommonMark renderer finds it**, because a CommonMark
parser ([pulldown-cmark](https://github.com/raphlinus/pulldown-cmark)) says
which lines are code. A fence closes only on a run of its own character at
least as long as the one that opened it, with no info string after it, so a
` ```bash ` line inside an open ` ```sh ` block is a line of that block, and a
fence never closed runs to the end of the file. Four spaces open indented code
only where they do not continue a paragraph, counted inside a list item or a
block quote from where its content starts, so a nested bullet or a
continuation line under an item is prose. The prose itself is the lines as
written, list markers and all; only where the code is comes from the parser.
`links-resolve`, `commands-resolve` and a ruling's `Answered:` lines read
code, links and headings from the same parser.

**Doc comments are included**, which is the one place this parts company with
`comment_regexp`. That check excludes them because acting on its findings
deletes a public item's documentation; this one is about how a sentence is
written, and a published sentence is exactly what a style rule is for.

**The seams.** `files.*` runs it in `uphold scan`. `command.before` runs it at
the shim, where the subject — a pull-request body, an issue title, a branch name
— is read as whole-text prose, so a fenced example in a body is an example there
too. A prose rule standing in front of a command is **also consulted by
`--text`**: both `uphold scan --text` and `uphold guard --text` ask it about the
text they were handed, so a shape refused in the pull-request body announcing a
commit is refused in the commit message that `uphold-scan-text` reads at
`commit-msg`. [`uphold hook`](#uphold-hook--the-caller-that-spawns-no-process)
asks it too, over the strings a pending tool call was about to send: an agent
posting through an MCP server is publishing what `gh` would have published, and
the rule that stands in front of `gh` is the rule that stands there.
A prose rule with no `command.before` is left out of `--text`, for
the reason every other pattern rule is: it is scoped by `files.*` to particular
paths, and firing it at prose that has no path would be guesswork.

`UPHOLD_ALLOW=<rule-id>` is the waiver at both of those seams, and it is what
makes refusing a sentence acceptable: the rule is wrong about this one, the
person standing there says so, and what was switched off is legible in the shell
history that switched it.

### What `allowed_scripts` reads

The Unicode **Script** property (UTS 24) of every alphabetic character.
`Common`, `Inherited` and `Unknown` — punctuation, digits, combining marks —
are never the subject, and declaring them is refused because it would be read
by nothing.

Values are **Unicode script names as regex engines spell them**:
`allowed_scripts = ["Hiragana"]` admits exactly what `\p{Script=Hiragana}`
matches. An engineer who knows regex already knows the whole namespace. An
unknown or miscased name is refused at load with the standard spelling
suggested — `latin` proposes `"Latin"`, `old italic` proposes `"Old_Italic"`.

Script is the unit rather than a codepoint range because a range is the wrong
shape for the question: Han alone is scattered over non-contiguous blocks plus
extensions, and membership moves with the Unicode version.

`allowed_scripts` at the top level constrains every file no scoped rule
selects. A scoped rule's list is **the whole truth for the files it selects**
— replace, not union — so what is declared beside the path is what holds for
the path:

```toml
allowed_scripts = ["Latin"]

[rule.ja-content-uses-ja-scripts]
allowed_scripts = ["Latin", "Hiragana", "Katakana", "Han"]
exclusive = true
files.glob = ["docs/**/ja/**", "i18n/**/ja/**"]
```

**`exclusive` is the reverse direction.** The forward check says files in
scope may use only these scripts; `exclusive = true` says these scripts are
*also* refused in every file the rule does not select — Japanese text leaking
into `src/` fails, attributed to this rule. Both directions together are the
if-and-only-if; `false` (the default) is the forward-only check. A script
admitted where it stands — by the top level, or by another rule selecting that
file — stays admitted: exclusivity adds refusals where nothing admits the
script, it does not revoke an explicit grant (Latin above passes everywhere on
the top-level grant).

**A file the check cannot read is reported, never skipped.** A non-UTF-8 file
silently passed over would be a file nobody read, reported as clean. Bytes an
`encoding` rule declares are decoded under that declaration and their scripts
judged; bytes nothing declares are exit 2, with the cures named: declare the
charset, exclude the file, or mark it not text in `.gitattributes`.

**What this catches is a script with no business in the text** — a Cyrillic
small a, `U+0430`, sitting inside an otherwise ASCII word and rendering as one
of its letters. It is not a check on which language the prose is written in:
`en` and `de` would both admit exactly Latin, which is why the field names
scripts and not languages.

### `commands-resolve` — a command a reader would run

The third resolver. `links-resolve` checks a path a reader would **click**,
`anchors-resolve` a value a reader would **believe**, and this one a command a
reader would **run**: a documented verb the command does not dispatch on.

```toml
[rule.doc-commands-resolve]
builtin = "commands-resolve"
message = "Name a verb the command dispatches on."
command_sources = ["cmd/{}/*.go", "scripts/{}.rs"]

[rule.doc-commands-resolve.files]
glob = ["*.md"]
```

**`command_sources` is a pattern, not a table of names.** `{}` stands for the command's name and is captured out of the path, so
the convention stays in the repository that has one and nothing about any
workspace's layout is compiled into the binary. A list of command names would be
a second copy of the tree, free to go stale, which is the class of defect this
rule exists to refuse in documents. The capture also **bounds** the union: a
command's verbs are read from the files its own pattern selected and no others,
so a sibling binary in the same repository cannot lend it verbs.

**It parses the dispatch; it does not run `--help`.** Running the binary needs
a build and risks resolving a verb by executing it, and help text is prose that
drifts like any other. The switch **is** the verb list: `case "sync":` is the
mechanism by which the command accepts the verb, so it cannot be stale without
also being broken.

**A command must agree with itself before it judges anyone.** A verb list read
wrong produces confident findings against correct documents. So a command
judges documents only when two independent readings of its own sources agree:
the string labels of its dispatch, and the verbs its own usage block names.
When they disagree the command is **counted, named and skipped**, never guessed
at, and the count is printed every run so partial coverage is visible.

```text
doc-commands-resolve: 3 command(s) discovered, 2 judged, 1 skipped
doc-commands-resolve: not judged: session (no dispatch this parse can read)
```

**Zero judged is exit `1`, not a pass.** A renamed directory, a typo in the
glob, and a grammar that stopped matching all arrive in the same state, and
without this they are indistinguishable from a tree whose every documented verb
resolves.

A dispatch is read with tree-sitter — already in this binary for the comment
checks — and is recognized structurally rather than by a list of subject
spellings:

| condition | what it rejects |
|---|---|
| at least two branches name string literals | a match over an enum, whose variants are not things a reader types |
| a catch-all branch exists | a lookup that never has to answer for a word it does not know |
| where it dispatches on nothing, **every** branch names a literal | a Go tagless `switch { case ready(): }`, whose arms are booleans and not verbs |

Whether the switch has a subject is deliberately **not** a condition. Go spells
a dispatch that also checks its argument count as
`switch { case len(args) > 0 && args[0] == "serve": }`, and "every branch names
a literal" is what separates that from a boolean switch.

Supported languages: Go and Rust.

`command_sources` is a glob read the way `files.glob` is: `**/` is zero or
more directories, a pattern with no `/` matches at any depth, and a leading `/`
anchors it at the repository root. The pattern is used twice, once with `{}`
widened to `*` to select the files and once to read the command's name out of
each path, and both readings are the same glob engine's — the name is captured
from the regex that engine compiles the pattern to, so `*/cmd/{}/**/*.go` names
`tool/cmd/foo/main.go` as surely as `tool/cmd/foo/sub/x.go`.

It **refuses at load** what would let the two readings part: `?`, bracket
classes and brace alternation, which can leave the placeholder something other
than one path segment; a `*` beside the placeholder or a backslash before it,
which change what the widened `*` means; and a leading `!` or `#`, which
selection reads as an exclusion or a comment. A path selected and not nameable
anyway — `cmd/.go` under `cmd/{}.go`, where the `*` matched nothing — is
reported as a failure, never dropped from the count.

What it deliberately does not do:

- **Only code**, a fenced or indented block or an inline span, and only where the command is the
  **first token** of the span. An invocation begins with the binary; a sentence
  that happens to contain the same two words in a row does not, and neither does
  a column of an ASCII diagram. Restricting the check to that shape avoids false
  findings, which would otherwise lead to the rule being waived.
- **No bundled set ships it.** The rule needs a `command_sources` pattern that
  describes one tree's layout, and a rule arriving from a set cannot be handed a
  parameter. A set carrying a layout would either impose one workspace's
  convention on every inheriting repository or ship a rule that refuses to run.

Known limits:

- A flag that takes a **separate** value hides the verb behind it:
  `fg-registry --workspace here sync` reads `here`. Nothing in the text
  distinguishes a flag's value from a verb — only the command's own flag table
  does, and reading that is a second parse with a second way to be wrong.
  `--flag=value` is unambiguous and passes through.
- A binary whose name lives in a manifest rather than in its path is not
  discoverable by a path pattern. `src/bin/{}.rs` works; a single-binary crate
  whose name is set in `Cargo.toml` over `src/main.rs` does not.

## `uphold guard` — the guards

`uphold guard --stage STAGE` runs the guards that have something to say at
that moment. A content rule reads the tree and could run at any time; a guard
reads an **act** — the message about to be recorded, the identity about to be
stamped on it, the range about to be pushed.

| guard | refuses |
|---|---|
| `prevent-ai-author` | AI-authorship markers in the message being written — and at a push, in **every commit message the push publishes** |
| `prevent-author-mismatch` | an identity that is not your global one |
| `prevent-unusual-unicode` | in the same set of messages, a character that **draws nothing**, and in a commit's **subject line** a lookalike letter from another script inside a word (UTS #39 mixed-script confusables). A title a shim collects (`gh pr create --title`, `gh pr merge --subject`) is a subject too; a body, through the `text-guards` consultation or `--text`, is prose and gets only the first |
| `ascii-only-commit-subject` | a commit subject line that is not printable ASCII — a house style, **opt in**: no bundled set declares it. Reads the subject line of the message being written and, where declared at `pre-push`, of every pushed commit |
| `prevent-unusual-unicode-in-files` | characters that draw nothing, in committed content **and in the paths that carry it** |
| `no-private-repo-names` | a private repository named in a public one's message |
| `no-private-repo-names-staged` | the same, in the lines a commit adds |
| `no-private-repo-names-in-files` | the same, anywhere in what is being introduced — content, **path names**, and at a push the **commit messages** the push publishes |
| `prevent-public-push` | a push to somewhere off the allow-list **and off the forge's own answer** — a GitHub destination the allow-list refused is put to `gh`, and a forge that could not be asked is exit `2` |
| `prevent-unowned-target` | a **command** told to publish to a repository this workspace does not own. The same decision as the row above, reached from the shim seam instead of a hook — so it registers with `command.before` and never `git.hooks`, and a destination it could not resolve is exit `2`. Carried by `published-text` as `unowned-forge-target`, with `owner_required` and `command.scope = "always"` in the bundled declaration |
| `ruling-citations-resolve` | an `Answered:` line, under a questions heading, citing a record by a link that names a revision or a line, a record not in the catalog this repository pins, or a quote no item of the record holds there. Text only, so it registers with `command.before`; a pin this binary's own catalog is not is exit `2`. Carried by `published-text`. See [A ruling's citations](#a-rulings-citations) |
| `questions-name-a-standard` | a question, under a questions heading, with no line `Standard: ` carrying an `http(s)` link or `none -- <why none fits>`. Text only, so it registers with `command.before`; no link is fetched and no forge is asked, so there is no exit `2`. Carried by `published-text`. See [A design question's standard](#a-design-questions-standard) |
| `citations-linked` | a citation of a numbered standard or an identifier in prose with no link, a link to another document of its family, or, for a cited section, a link that does not name it as far as the family's anchors allow. Text only, so it registers with `command.before`; no link is fetched, so there is no exit `2`. Carried by `published-text`. See [Citations of standards and identifiers](#citations-of-standards-and-identifiers) |
| `prevent-actor-mismatch` | a `gh` **write** about to run as anybody but the GitHub App the rule's `actor` names: no token in reach, so `gh` would use the login it stores; a personal token by its prefix; or an installation token the forge says is another App's. Registers with `command.before = ["gh"]` and `command.scope = "always"`, and is opt in: no bundled set declares it. See [who a write runs as](#who-a-write-runs-as) |
| `no-local-merge` | a merge that would make a merge commit |
| `no-merge-commit` | a commit finishing a merge or a squash merge |
| `no-stale-hook-pins` | a pin naming no ref, or a branch — in `.pre-commit-config.yaml` **and** lefthook `remotes:`, at any depth in the tree — and a lefthook ref left behind its upstream. Whether a pre-commit `rev:` is the newest tag is `prek update --check`'s, run as the consumer's own `prek-pins-current` hook; a pin it **could not check** is exit `2` |
| `no-uphold-pin-mismatch` | this binary running in a tree whose hook configuration pins another uphold version: a runner builds its hooks from the pin, while the pre-push delegate, the shims and a task that calls `uphold` run what PATH holds. Reads the pins through `no-stale-hook-pins`' reader and asks no remote. **Opt in**: no bundled set declares it. A tree that pins no uphold, or pins one at a `rev:` that is not `X.Y.Z`, is exit `2`. See [one uphold per repository](#one-uphold-per-repository) |
| `no-hand-copied-base-rule` | a rule this policy writes out by hand under an id a bundled set already ships, from a set it does not inherit. Reads the **policy**, not the tree. At `pre-commit` only what the change adds; at `manual` the whole sweep |
| `no-stale-visibility` | a declared `private` the forge no longer serves. Reads the **declaration** and the forge, not the tree; a forge that did not answer is exit `2` and never "confirmed private", and it says which silence it met — a 404 reads differently from a rate limit |
| `removed-function-named` | a commit that removes a function — a Rust `fn`, a Python `def`, a Go `func` or method — whose message does not name it. Reads no artifact itself: it judges **evidence** from the compiled-in providers (the parser over `HEAD` and the index, a pattern over the staged diff, the message), and the refusal names the file, the function and which provider saw it go. A staged file the parser could not read is exit `2` unless the diff pattern found a removal in it, and two parsers disagreeing about one function is a refusal naming both. See [the evidence layer](DESIGN.md#evidence-what-a-provider-reports-and-what-a-policy-may-read) |

Declared like any other rule, in the same file and the same id namespace.
**`git.hooks` is the whole registration.**

`prevent-unusual-unicode` refuses what a reader cannot catch by reading, and
nothing else. It is Unicode Technical Standard #39 (Unicode Security
Mechanisms), done by the `unicode-security` crate, plus the invisible set the
file guard bans:

- **A character that draws nothing**, on every line and at every seam: the
  controls other than tab and newline, the zero-width characters, the
  bidirectional overrides and isolates (the "Trojan Source" set,
  CVE-2021-42574), the fillers, a variation selector that selects nothing — the
  same set `prevent-unusual-unicode-in-files` bans in content.
- **A mixed-script confusable**, in a commit's **subject line** only: a word (a
  run of letters and the marks on them) that is not single-script, where a
  letter from its minority script is drawn like a letter of the majority's. A
  Cyrillic small a (U+0430) in a Latin word is refused, and the report names
  `CYRILLIC SMALL LETTER A`, its column and the script it came from, because the
  glyph itself tells the reader nothing. On a tie (one letter of each script)
  the letter drawn like the other script's is the one named. The East Asian
  scripts count as one writing system, as UTS #39's augmented sets make them
  (Han with kana, with Hangul, with Bopomofo), so kanji and kana in one word
  pass. Because those languages are written without spaces, a run of East
  Asian letters and a run of Latin letters are two words where they meet: an
  `API` or `README` run straight into a Japanese or Chinese subject is not a
  mixed word and passes. The exception is a letter at that boundary which is
  itself drawn like the other side's script: U+3007 IDEOGRAPHIC NUMBER ZERO is
  Han with a Latin `O` for its skeleton, and a run of it is read by two rules
  in order, looking at the nearest letter after the run and before it in the
  same word; marks and letters no script owns (such as the prolonged sound
  mark U+30FC) are skipped in that search. (1) Before a Latin letter it joins
  that Latin word whatever comes before it, so `g` + U+3007 + `od`, U+3007 +
  `K`, and a kanji or kana run + U+3007 + `K` (a kanji numeral included) are
  refused in a word where Latin wins or ties the script vote (see below).
  (2) Otherwise it is read with the letter before it when it is drawn as
  that letter's script: after a Latin letter it is part of the Latin
  word, so `TOD` + U+3007 + U+4E00 U+89A7, `TOD` + U+3007 + kana, `HELL` +
  U+3007 U+3007, and `g` + U+3007 + a Cyrillic `o` are refused; after a kanji,
  a kana, a Hangul letter, a Cyrillic or Greek letter, a digit, or nothing it
  stays Han, so kanji numerals,
  `2026` + U+5E74 U+4E00 U+3007 U+6708, and the U+3007 U+3007 placeholder
  before kana or kanji pass. A U+3007 read as Latin counts as a Latin letter
  when the word's script is decided, so a Cyrillic or Greek letter beside it
  is named when Latin wins or ties that vote. In a word where Cyrillic or
  Greek letters are the majority (a Cyrillic-spelled `exec` + U+3007 + `t`)
  U+3007 is not named: the same majority-vote limit lets an all-Cyrillic
  lookalike of `execot` pass. The cost is U+3007 meant as a numeral or a
  placeholder right next to Latin letters: U+3007 + `GB`, the U+3007 U+3007
  placeholder before a Latin word, and a Latin word + U+3007 + a counter (`API` + U+3007 + U+4EF6,
  "API, zero items") are refused. The report names U+3007, and
  `allow = ["U+3007"]` admits it. A
  skeleton made only of characters no script owns
  (the kanji for "one" skeletons to the katakana prolonged sound mark) is not
  "drawn like" any script.

A punctuation mark or a symbol is never refused by this rule, in any script or
in none: an accented name, a degree sign in a longitude, `≥` in a quota, an em
dash, a `。` in an English sentence all pass. Lookalikes **within one script or
from no script** are out of its scope too, because the test is mixed-script: a
fullwidth `c` (U+FF43) and a mathematical bold `c` (U+1D41C) are Latin, and
U+0251 LATIN SMALL LETTER ALPHA is Latin. Fullwidth forms in a subject are
`ascii-only-commit-subject`'s business. Whoever wants the typographic
house style the rule used to enforce declares `ascii-only-commit-subject` by
name.

**The surface decides which checks run.** The subject line of a commit is what
somebody searches the log for, so at `commit-msg` and over a pushed range the
subject gets both checks and the body the invisible check alone. The subject is
the first line with anything on it. At `commit-msg` the file is read before
git's cleanup, and whether a line opening with `core.commentChar` or
`core.commentString` (default `#`) is stripped depends on the cleanup mode
(`git commit -m "#42 Fix"` keeps it, the editor strips it), so where the first such line opens with the comment
character, the first line that does not is judged as well. Both rules read it
that way, so a `commit.template` whose first non-blank line is a non-ASCII
comment is refused under `ascii-only-commit-subject`, and one whose first
non-blank line carries a lookalike word under `prevent-unusual-unicode`,
although the editor would strip it; either report says why, and a template
opening with an ASCII line passes. A pushed commit was
already cleaned up, and its first line is its subject. A **title** a shim
collects is a subject as well: `gh pr merge --subject` is one outright, and a
pull-request title becomes one when the forge squash-merges it, on a branch no
local hook sees. The same holds for a `title` field of `gh api` or `glab api`
(a pull request's, merge request's or issue's title), GitHub's `commit_title`
on a merge, and the subject GitHub composes for `gh pr merge --squash` or
`--merge`, which the shim fetches and judges. A whole commit message, such as
`glab mr merge -m`/`--squash-message` or GitLab's `squash_commit_message` and
`merge_commit_message` fields, is judged as its first line, a subject, and
the rest, prose. An `--input` JSON document is read by those same keys, the
reader the harness hook uses: a `title`, `commit_title` or `subject` value is a
subject, a `squash_commit_message` or `merge_commit_message` value is a subject
then prose, and every other value is prose. The harness hook reads a tool
call's arguments by the same keys: a
string under `title`, `commit_title` or `subject` is a subject, and one under
`squash_commit_message` or `merge_commit_message` is a message, so an MCP
merge's commit title gets the check `gh pr merge --subject` gets. The keys are read in
every tool the hook's matcher sends it, not only the forge tools, so a matcher
wider than the documented one puts a `title`, `subject` or `commit_title` of
any other tool under the lookalike check as well, and a finding names the key. A pull-request,
issue, release or gist body, a comment, anything handed to
`uphold guard --text`, and every other string of a tool call is prose a reader
reads, and the rule asks it only for characters that draw nothing — so `gh issue edit --body-file` over a body that
carries a degree sign someone typed months ago runs. **An edit is judged on
what it adds.** `gh issue edit` and `gh pr edit` resubmit the whole body, so
with `--body` or `--body-file` the shim asks the forge for the stored body
(`gh issue view --json body`, `gh pr view --json body`, once for every
issue the edit names) and hands this rule only the lines the edit adds to
that body. Only the body is narrowed, never a title on the same command line,
and an edit with no body flag asks the forge nothing. So a
body that already carries a zero-width space can be edited without
`UPHOLD_ALLOW`, and a line the edit adds or changes is read whole, invisible
characters included. A line that carries a bidirectional embedding, override
or isolate (U+202A to U+202E, U+2066 to U+2069) is read whether the edit
changed it or not, because what it reorders is whatever follows it. Every
other rule, whether a pattern, a program or another guard, is asked about the
whole body as before. A forge that cannot be asked is exit `2`, and so is an
option on that `gh` verb the shim does not know, because which issue it
names cannot then be read off the command line; either way the edit does not
run. The same split holds for
paths: `prevent-unusual-unicode-in-files` asks each **path** for lookalike
words as well as invisibles, and file **content** for invisibles only. A
`.gitmodules` submodule *name* is file content there, not a path, and gets the
invisible check.

Where the text is right and the rule is wrong about one character, `allow`
names it: `allow = ["U+0430"]` admits that codepoint past the lookalike test.
The codepoint alone — a message has no path for the file guard's glob half to
select, and an entry carrying one is refused at load. What no allowance admits
is a character that draws nothing: a zero-width joiner, a bidirectional
override, a Hangul filler. Listing one is refused at load, naming the
codepoint, and a list that somehow carried one would admit nothing by it — the
file guard lets a fixture earn an invisible because a captured page is data; a
message is prose, and the only thing an invisible can do in prose is hide. The
field is read wherever the rule runs: at `commit-msg`, at the pushed range, and
through the `text-guards` consultation for a pull-request body.

`ascii-only-commit-subject` holds the subject line to printable ASCII (and
tab): an em dash, a curly quote and a fullwidth `！` are refused there, and the
body is not its business. Its `allow` is the same field with the same reading —
`allow = ["U+2014"]` admits the em dash — and the same load-time refusal of an
invisible. It runs at a git hook and not through `text-guards`, because its
subject is a commit's subject line, which a pull-request body does not have.

```toml
[rule.ascii-only-commit-subject]
builtin = "ascii-only-commit-subject"
allow = ["U+2014"]
git.hooks = ["commit-msg"]
```

```toml
[rule.prevent-public-push]
builtin = "prevent-public-push"
owner = "acme"                    # pinned, not derived from origin
allowed_repos = ["other/thing"]
git.hooks = ["pre-push"]

[rule.prevent-unusual-unicode-in-files]
builtin = "prevent-unusual-unicode-in-files"
allow = ["U+00A0:docs/captured/**"]
git.hooks = ["pre-commit", "pre-merge-commit", "pre-push", "manual"]
```

`owner` is a pin rather than a derivation: taking the owner from `origin` is
tautological for the one remote most likely to be wrong — repointing origin at a
public upstream, the exact accident the guard exists to prevent, also repoints
the allow-list. Where nothing is pinned the guard still runs off origin, and
says so — at the point of refusal, and **on the allow path too**, since a guard
running in its weaker mode is silent for exactly as long as nothing has gone
wrong. The note is exit `0` and it is scoped to the case where the derived owner
is what allowed the push: a pinned `owner` has nothing to report, and an
`allowed_repos` hit decided the question from a written list.

```text
uphold guard: prevent-public-push allowed this push to acme/widget, judged
against acme -- DERIVED FROM ORIGIN, not pinned. […] Pin it with
`owner = "acme"` on the rule.
```

The pin is asked first and the forge second. A destination on the allow-list —
the pinned owner, `allowed_owners`, `allowed_repos` — passes exactly as before,
with no network call. Only a destination the list refused, and only on
github.com, is put to `gh`: whether `gh api user` is the destination's owner, and failing
that whether `gh api repos/<owner>/<repo>` reports `permissions.admin`. Either
is ownership and the run exits `0` with nothing extra printed. This covers what
a pin cannot, since a bundled rule takes no parameter, and it is not the
tautology `owner` exists to refuse: ownership is held by the forge, and editing
a remote cannot change it.

A forge that answers **no** is a refusal, exit `1`, with one line saying
the forge was asked and disagreed too. A forge that **could not be asked** — no
`gh`, not authenticated, no network, output that is neither a yes nor a no — is
exit `2` with the same report and a line saying why: a question that could not
be asked is not a pass. A destination on a host no client answers for keeps the
allow-list's answer unchanged — a refusal, exit `1`. A GitHub Enterprise host
such as `github.acme.com` is one of those: `gh api` without `--hostname` asks
github.com, whose same-named repository is somebody else's, so it is never
asked.

### Built-in parameters

Each built-in declares the parameters it reads, and **a parameter on a rule
whose check does not read it is refused at load** — the same refusal as a
second check field, for the same reason: a field read by nothing looks
enforced and is not.

| parameter | read by | meaning |
|---|---|---|
| `owner` | `prevent-public-push`, `prevent-unowned-target` | the owner this workspace is pinned to |
| `owner_required` | `prevent-public-push`, `prevent-unowned-target` | exit `2` rather than read the owner off `origin` when nothing has declared one |
| `allowed_owners` | `prevent-public-push`, `prevent-unowned-target` | further owners a publication may go to — the pinned `owner` is always allowed, and where nothing is pinned the list stands in for the owner read off `origin` |
| `allowed_repos` | `prevent-public-push`, `prevent-unowned-target` | single repositories allowed through, `"owner/repo"` |
| `visibility` | the `no-private-repo-names` family, `no-stale-visibility` | this repository's visibility, declared instead of looked up |
| `visibility_required` | the `no-private-repo-names` family | exit `2` rather than fall back to the forge when nothing has declared a visibility |
| `private_owners` | the `no-private-repo-names` family | owners whose repositories are private regardless of what a forge says |
| `private_owners_from` | the `no-private-repo-names` family | a command whose stdout is one private owner per line |
| `private_owners_file` | the `no-private-repo-names` family | a file holding one private owner, or one private `owner/repo`, per line, as `xdg:<path>`, `home:<path>` or an absolute path, read with no shell |
| `public_repos` | the `no-private-repo-names` family | names treated as public without asking a forge |
| `refuse_unknown` | the `no-private-repo-names` family | treat a name whose visibility could not be determined as private |
| `foreign_hosts` | the `no-private-repo-names` family | host globs carrying no repository this rule needs resolved — replaces the top-level list for this rule, on top of the built-in one |
| `allow` | `prevent-unusual-unicode-in-files` | codepoints admitted, optionally under one glob — `"U+00A0:docs/captured/**"` |
| `allow` | `prevent-unusual-unicode`, `ascii-only-commit-subject` | codepoints admitted in a message, the codepoint alone — `"U+0430"`, `"U+2014"`; never one that draws nothing, which is refused at load |
| `actor` | `prevent-actor-mismatch` | the GitHub App's bot login a `gh` write must run as — `"example-app[bot]"`; required, and held to that form at load |

The "family" is `no-private-repo-names`, `-staged` and `-in-files`. No
built-in outside this table reads any parameter. The first four rows are **one row twice**:
`prevent-public-push` and `prevent-unowned-target` are one decision reached from
two seams, and who this workspace is means the same thing whether a push or a
`gh` invocation is asking. `no-stale-visibility` reads `visibility` and
nothing else — everything else in that row is about judging names in text, which
the falsifier never does.

The same refusal applies to check-specific fields outside this table:
`exclude_cfg_test` is read only by the content searches (`regexp`, `values` —
it drops a matched *line* inside an item whose `cfg` predicate implies `test`
— `test` alone, an `all` with an operand that implies it, an `any` whose every
operand does, or an inner `#![cfg(test)]` for the item around it; never
`any(unix, test)`, `not(test)` or `feature = "test"` — and no
other check has one), `require_any_link` / `allow_outside_repo` only by `links-resolve`,
`require_any_anchor` only by `anchors-resolve`, and `command_sources` only by
`commands-resolve`. `files.min_selected` goes the other way: every check whose
selection the scan builds reads it, and it is refused only on a guard built-in
whose `[rule.files]` is a scope rather than a selection.

**Five of these are also top-level policy fields.** A rule arriving from a
bundled set cannot be handed a parameter —
the only way to give it one is to write the rule out again, which is the
transcription `no-hand-copied-base-rule` refuses — so the facts that belong to
the repository rather than to any one rule are declared once, at the top of the
file, and every rule that needs one reads it from there:

```toml
owner = "your-org"          # read by prevent-public-push and prevent-unowned-target
visibility = "public"       # read by the no-private-repo-names family
private_owners_file = "home:.private-owners"   # or private_owners_from, a command
private_owners_optional = true    # only where this policy is cloned; see below
foreign_hosts = ["doi.org"]       # hosts that are not forges this repository cites
```

A rule's own field wins where both are written. `private_owners_from` beside
`private_owners_file`, at the top of the file or on one rule, is refused at
load: they are two statements of where one list lives, free to disagree with
nothing to notice when they do.

### Where the owner list lives

`private_owners_file` names a file this binary reads itself, one owner per
line, or one `owner/repo` to declare that repository: its name is then refused
where it is written without its owner, which no other form reads. Leave out a
name that is an ordinary word, since every use of the word would match. `#`
comments and blank lines are dropped — the same reading
`private_owners_from` gives a command's stdout. Three spellings and no fourth:

| spec | resolves to |
|---|---|
| `xdg:principles/private-owners` | `$XDG_CONFIG_HOME/principles/private-owners`, else `$HOME/.config/principles/private-owners` |
| `home:.private-owners` | `$HOME/.private-owners` |
| `/etc/uphold/private-owners` | itself |

A bare relative path is refused: it would resolve against whichever directory
the hook ran in, and a list of names that must not be published is the one file
that must not be looked for inside the tree that publishes.

**A bundled set may ship the file form**, and `private-names` does. A set may
not carry `private_owners_from`, because a command arriving through a set runs
in every inheriting repository on a version bump; a path runs nothing. So the
set's top level carries

```toml
private_owners_file = "xdg:principles/private-owners"
private_owners_optional = true
```

and a policy inheriting it that writes no `private_owners_*` line of its own
reads that file. The policy's own top-level line, in either spelling, overrides
the set's; a rule's own line overrides both for that rule. The set's
`private_owners_optional` is about the set's file and reaches no further: a
source the policy writes itself answers to the policy's own line. The default
appears in `uphold rules --set private-names` and, field for field, in
`sets.lock.json`, so a set changing where every inheriting repository reads its
owner list from is a diff somebody reviews. A set carrying the command form is
refused where it is parsed, and so is one carrying `private_owners_optional`
with no file for it to be about.

### Reading a repository fact from a command

`owner` and `visibility` are otherwise written once per repository.
`owner_from` and `visibility_from` work like `private_owners_from`: a command
whose stdout is the value, run in the repository root, so a workspace fact is
written once outside the tree instead of once per tree.

```toml
owner_from = "cat ${XDG_CONFIG_HOME:-$HOME/.config}/uphold/owner"
visibility_from = "cat .workspace/visibility-cache"
```

**They move a declaration; they do not look one up.** Deriving the owner from
`origin` is the defect rather than the fix — repointing `origin` at somebody
else's remote is the exact accident `prevent-public-push` exists to catch, and a
derived allow-list is repointed by the same command. The same applies to
visibility: a command that asks a forge what a repository is *today* hands three
guards' one scope condition to a network call, which answers nothing offline,
nothing in CI without a token, and answers about the visibility a repository is
in the middle of changing. What the command reads must be a value somebody
decided, not the state being guarded.

So every way the command can fail to answer is exit `2`:

| what the command does | what happens |
|---|---|
| prints one value | that is the declaration, cached for the rest of the process |
| exits non-zero | exit `2`, naming the fallback it refused to take |
| exits `0` printing nothing | exit `2` — the file reads as a declaration and there is none |
| prints more than one non-empty line | exit `2` — one repository, one fact, and no first-line guess. A trailing blank line is not a second value; `cat` gives one back for any file that ends with one |
| prints a word that is not a visibility | exit `2`, naming the command rather than the file |

There is deliberately **no `..._optional`** beside these, and the asymmetry with
`private_owners_from` is the point. An unreadable owner list degrades to a
narrower check, which can be reported and lived with. An unreadable owner
degrades to the tautology above, and an unreadable visibility degrades to
standing a disclosure guard down — neither is a degradation anybody should be
able to opt into.

Two further refusals, both at load:

- **`owner` beside `owner_from`** (or `visibility` beside `visibility_from`) is
  refused. They are two statements of one fact, free to disagree, with nothing
  anywhere to notice when they do — which is the defect the field exists to
  remove, arriving through the field.
- **Neither may arrive by inheritance.** A bundled set or an `inherit.paths`
  file carrying one is refused, as one carrying `private_owners_from` is: a
  command arriving that way runs in every inheriting repository on the strength
  of a version bump, with nothing in any of those trees to review. There is no
  file form for these two, because the owner list is the one fact whose
  absence degrades to a narrower check rather than to a wrong answer.

The command runs at most once per process, on the first ask — the private-name
family asks about visibility three times, once per variant — and the answer is
never cached to disk. A declaration exists to avoid a stale answer, and a cache
outliving the run is a stale answer with a longer life.

**Why the owner list is worth declaring.** A forge lookup only *adjudicates* names something already extracted, and a bare
`owner/repo` is extracted only for declared owners and for this repository's
own — anything else is indistinguishable from a relative path, and treating
every path in every document as a name would be one lookup per path. A
cross-reference `owner/repo#N` is the exception: the `#N` tells it from a path,
so it goes to the forge whoever the owner is. An App's bot identity,
`<slug>[bot]` or its `<id>+<slug>[bot]@users.noreply.github.com` address, is
resolved to the account that owns the App (`gh api apps/<slug>`), user or
organization alike, and that account is judged as an owner named on its own. An
App the forge answers with a 404 or with no owner -- or, asked with an
installation token such as CI's `GITHUB_TOKEN`, with the 403 `Resource not
accessible by integration` that token gets for a private App -- is an
unresolved name, as an
unknown repository is: noted on stderr, and refused only under
`refuse_unknown`. Any other `gh` failure is exit `2`, could-not-look:

| form in the text | with a declared owner list | without |
|---|---|---|
| `https://github.com/owner/repo` | refused | refused |
| `<your own owner>/repo` | refused | refused |
| `otherowner/repo#N`, a cross-reference | refused | refused |
| `otherowner/repo`, bare | refused | **not seen** |
| `<slug>[bot]`, an App's bot identity | refused when the App's owner is declared | **passed** |
| an organization named on its own | refused | **not seen** |
| `<owner>.<document>.v<N>`, a schema id | **passed** | **not seen** |
| `<owner>/<repo>` where that is the repository's own name, or a `public_repos` entry | **passed** | **passed** |

**A schema id is not a repository name**, and the last row is where that is
decided. An organization that publishes document formats writes its own name
into every id it publishes, so the bare-owner search read each of them as the
organization named on its own and no pull request could quote the id of the
schema it was changing. The id is told from the name by what follows the owner:
one or more dotted segments and then a version segment, `acme.widget_state.v1`
and the `.schema.json` file that carries it. Nothing else moves. A schema id has
no slash in it, so `<Owner>/<repo>` under a declared owner is refused exactly as
before, and so is the organization written on its own in a sentence — there
being no id after the name is the whole difference.

**A repository may name itself under a declared owner.** Its own name — the
`origin` it is published to, or at the shim the repository the command names
as its destination — is never a finding, and neither is a `public_repos`
entry. Under a declared owner the bare-owner search used to read the owner half
of that name as the organization named on its own, so a README saying where to
clone the repository from was refused through its first segment.

**One name is one finding.** The same search read the owner half of every
`<owner>/<repo>` under a declared owner, so `example-org/other-repo` was refused
twice: as `example-org/other-repo is private` and as `example-org` named on its
own. An occurrence of the owner that is the owner half of an `<owner>/<repo>` —
bare, in a URL, with `.git` or `#N` after it, in any case — now yields to that
name, which is a finding of its own: refused as private, or skipped where it is
the repository's own name or a `public_repos` entry. The name is read the way
the `owner/repo` form reads it, so `<owner>/<repo>-two` is a different name from
an exempt `<owner>/<repo>` and still refused. This is safe because a declared
owner's `<owner>/<repo>` is never looked up — the forge cannot call it public or
leave it unresolved — so the name the owner yields to is always refused unless
it is exempt. It is per occurrence, not per text: "See example-org/other-repo.
Built at example-org." is refused for the name and for the owner written on its
own in the second sentence.

An unreadable source is exit `2`, whichever spelling declared it — a command
that exits non-zero, or a file that is not there — because a rule with no owners
refuses nothing and would report a clean tree over a list it could not read.
`private_owners_optional = true` is the one exemption and it is for one shape: a
policy in a repository other people **clone**, naming a source that is one
operator's. There the default refuses every clone's first commit, and the usual
workaround — a command that swallows its own failure — loses the bottom two rows
silently and permanently. With the field, the failure is reported on stderr,
naming those two rows, and the run proceeds; where the source is a set's
default, the notice names the set, because no file in the reader's tree carries
the line. Setting it with no `private_owners_file` or `private_owners_from`
anywhere — not at the top, not on a rule, not in an inherited set — is refused
at load: it would permit a failure that cannot happen. `visibility` is held to
`public`, `private` or `internal` **at load**, not when a hook fires: a misspelt
visibility is a fact about the file, and a guard that hears about it months
later has been reporting a clean tree the whole way.

**Which bytes a guard reads: the index, unless a push says otherwise.** At a
push there is no index at all — the artifact is the pushed commit's whole tree
*plus every blob the pushed range introduces*. Neither half covers the other;
see [DESIGN.md](DESIGN.md#which-bytes-a-guard-reads).

**A path is committed text too.** A file name is published exactly as a file's
contents are, so the tree-wide guards read the path as well as the blob under
it: a repository name in a directory name, a zero-width character in a file
name. A tab and a newline are legal inside a file and never inside a path, so
the same `allow` list means something slightly stricter there. At a push the
guards also read the **commit messages** the push publishes, which no earlier
seam can reach for a commit written under `--no-verify`.

**A blob a guard could not read is exit `2`, never a skip.** The only skip is
a binary file — a NUL in the first 8000 bytes. Anything else
that will not decode is a surface this run did not examine, and saying so is
the whole contract. A submodule is enumerated by path and never read as a blob:
its content is another repository's.

`no-stale-hook-pins` reaches every `.pre-commit-config.yaml` and every lefthook
config in the tree — `lefthook.yml`, `lefthook.yaml`, `.lefthook.yml`,
`.lefthook.yaml`, at any depth, gitignored files and submodules excluded — and
reads lefthook `remotes:` entries as pins alongside pre-commit `repo:`/`rev:`
pairs. A `remotes:` entry with no `ref:` is refused as unpinned, because it
follows the upstream's default branch. A lefthook ref is also asked whether it
is the newest tag; a pre-commit `rev:` is not, because `prek update --check`
answers that and the README carries the `prek-pins-current` hook that runs it.
The run prints how many pre-commit pins it checked for existence only, so its
pass is not read as theirs being current. `lefthook.toml`, `lefthook.json` and
the `-local` overlay files are **not** read, so a pin written in one of those is
watched by nothing here.

Three trees that look alike from the outside and are three different answers:

| the tree | the answer |
|---|---|
| a lefthook config and no `.pre-commit-config.yaml` | `0` with a note. That is the documented lefthook-only install path, and any `remotes:` the lefthook config pins *were* read |
| a hook config naming no remote pin — every entry `repo: local` or `repo: meta`, or a lefthook config with no `remotes:` | `0` with a note. These files were read, and what they say is that this repository pins nothing remote |
| no hook configuration of **either** manager, anywhere under the root | `2`. Zero pins found is not zero pins to find: a config renamed, moved above this root, or added to `.gitignore` — ignored files are not walked — arrives here as an empty tree |

A pin whose remote could not be reached is exit `2` for the same reason, so a
runner with no network fails this guard.
`UPHOLD_ALLOW=no-stale-hook-pins` is the deliberate bypass in each of those
cases, and every refusal names it.

#### One uphold per repository

A runner builds the hooks it runs from the `rev:` or `ref:` a repository pins.
The pre-push delegate, the `git` and `gh` shims and any task that calls
`uphold` run the binary PATH holds. Where those are two versions, one
repository is judged by two rule lists. `no-uphold-pin-mismatch` is the binary
comparing its own version with the pin, at the stage the PATH binary runs:

```toml
[rule.no-uphold-pin-mismatch]
builtin = "no-uphold-pin-mismatch"
git.hooks = ["pre-push"]
```

Declare it at `pre-push`, where the delegate runs the PATH binary. At
`pre-commit` the runner's own build would be the one asked, and a binary built
from the pin always agrees with the pin.

It compares, and installs nothing. For each repository to run the version it
pins, whatever the machine holds, give PATH a per-directory resolver: with
[mise](https://mise.jdx.dev), pin the same version in `mise.toml`, and
`uphold` there resolves to that install. Without one, every repository on a
machine must pin the version of the machine's one binary, and each release
is a bump in all of them.

| the tree | the answer |
|---|---|
| every pin of this repository names this binary's version, as `vX.Y.Z` or `X.Y.Z` | `0` |
| a pin of this repository names another version | `1`, naming the file, the pin and this binary's version |
| no hook configuration pins this repository, or one pins it at a sha or a branch | `2`: there was nothing to compare |

Which repository is "this" is the `repository` of the manifest the binary was
built from, so a fork's binary looks for the fork's pin.

A link named for a command is the one exception to "what PATH holds": it is
one file for the whole machine. Where the repository's root hook configuration
pins one uphold version, that version is not the link's, the policy declares a
shim for the command, and the `uphold` on PATH answers `--version` with the
pinned version, the link hands the command to it as
`uphold shim <command> <arguments>` and sets `UPHOLD_SHIM_PINNED`, which stops
the receiver handing it on. It does so before it reads the policy, because a
link older than the pin cannot read a policy that names a newer built-in, and
one newer than the pin carries another catalog than the one
`ruling-citations-resolve` reads. In every other case the link judges the
command itself, as before: no pin or two that disagree, a `rev:` that is not
`X.Y.Z`, no `uphold` on PATH but the link's own file, or one of a third
version. The shim reads the root's `.pre-commit-config.yaml` and lefthook
files only, where the guard reads the tree, because it reads them in front of
every command.

The pre-push delegate `uphold hooks --install` writes is read here as well,
from the directory `core.hooksPath` names (`.githooks` when it names none).
It is a pin with no `rev:` whose upstream is the binary: a copy whose
effective lines are not the ones this binary writes — an older release's text,
or a hand edit — is **behind** in exactly the sense a `rev:` behind its tag is,
and it is refused (exit `1`) with the file named and `hooks --install --check`
pointed at. A copy without the marker `hooks --install` writes is refused the
same way, whatever its lines, with the move that replaces it. A tree with no delegate
is a tree with no delegate, and nothing here says otherwise. The comparison is
the one `hooks --identity` makes, through the same reader, so a file cannot
be reported as drifted by one and current by the other.

### Overriding one

```sh
UPHOLD_ALLOW=prevent-ai-author git commit
```

One spelling. The id is in it, so what was switched off is legible in a shell
history and in a CI log. It stays in the environment and is deliberately not a
rule field: a bypass written into the policy file would be committed, reviewed
once, and permanent.

### Recording what a run decided

```sh
uphold guard --stage manual --junit .test-evidence/check-guards/uphold.xml
UPHOLD_JUNIT=/abs/path/pre-push.xml git push
UPHOLD_JUNIT=/abs/dir gh pr create --body-file body.md
```

Two spellings of one request. `--junit FILE` is the conventional one, as
`--junitxml` is pytest's, for a caller who owns the command line; a relative
value means the caller's directory, as it does for any other command. The
variable is for the caller who does not own it: a hook's command line belongs
to the hook definition the repository pins, and the environment is the only
channel that reaches from `git push` through the runner to the guard. The flag
wins when both are given.

Three seams evaluate rules, and each writes the same document. The suite name
says which one ran:

| the seam | the suite | the flag |
|---|---|---|
| a stage | `uphold guard <stage>` | `--junit` |
| the shim | `uphold shim <command>` | none |
| a harness hook | `uphold hook <harness>` | `--junit` |
| `uphold guard --text` | `uphold guard --text` | `--junit` |

The shim has no flag because its argv is the command it stands in front of, and
`--junit` cannot be typed into a `gh` call the shim does not own. It reads the
variable alone.

Neither given, nothing is written. Given, the run writes one JUnit XML document: one
`<testsuite>` with `package="uphold"`, and one `<testcase>` per rule the seam
evaluated. An Allure reader files a testcase by
its `classname` and the suite by its `package`; it reads no `<properties>`, so
those are for a machine reader and not the report. Allure, nextest and pytest
read the same format, and an Allure publisher reading `.test-evidence/`
consumes the file unchanged.

### A file or a directory

`UPHOLD_JUNIT` and `--junit` name either.

- **A file** is created or replaced, never appended, because a JUnit document is
  one tree. That is why a file names one stage and not one act.
- **An existing directory** gets one file per invocation, named
  `<suite>-<id>.xml`, where `<id>` is unique to the invocation. This is JUnit's
  own results-directory convention, as nextest and pytest-split write. Two `gh`
  calls in one act leave two files, and a publisher that reads every XML under a
  directory reads both.
- **The shim and the hook accept only a directory.** Each runs many times in one
  act, and a file replaced on every call would keep the last and lose the rest.
  A file there is exit `2` naming the value.

| the outcome | the testcase | exit |
|---|---|---|
| pass | `<testcase>` with no child | `0` |
| refuse | `<failure>` | `1` |
| could not look | `<error>` | `2` |
| bypass | `<skipped message="bypassed by UPHOLD_ALLOW">` | `0` |
| out of scope for this invocation | `<skipped message="out of scope for this invocation">` with property `scope=invocation` | `0` |

The fifth outcome is a rule that is not asked about this invocation: its scope,
such as a public destination, did not hold, or the call is one it is not about,
such as a read, or a shell command that publishes nothing. It neither ran
nor was bypassed. It is written rather than left out: a rule a stage never
declared is absent because the policy never aimed it there, a fact a reader can
look up, but a rule stood down here was set aside at run time for this
invocation, and the file answers "did that check run on this body" without a
second source.

```xml
<testsuites name="uphold guard">
<testsuite name="uphold guard pre-push" package="uphold" tests="3" failures="0" errors="0" skipped="2" timestamp="2026-10-18T09:00:00Z">
  <testcase name="prevent-public-push" classname="unowned-push">
    <properties>
      <property name="builtin" value="prevent-public-push"/>
      <property name="set" value="unowned-push"/>
      <property name="stage" value="pre-push"/>
      <property name="uphold" value="1.32.0"/>
    </properties>
  </testcase>
  <testcase name="no-local-merge" classname="unreviewed-history">
    <properties>
      <property name="builtin" value="no-local-merge"/>
      <property name="set" value="unreviewed-history"/>
      <property name="stage" value="pre-push"/>
      <property name="uphold" value="1.32.0"/>
      <property name="allowed" value="id"/>
    </properties>
    <skipped message="bypassed by UPHOLD_ALLOW"/>
  </testcase>
  <testcase name="no-private-repo-names" classname="local">
    <properties>
      <property name="set" value="local"/>
      <property name="stage" value="pre-push"/>
      <property name="uphold" value="1.32.0"/>
      <property name="scope" value="invocation"/>
    </properties>
    <skipped message="out of scope for this invocation"/>
  </testcase>
</testsuite>
</testsuites>
```

The testcase `name` is the rule id and `classname` is the bundled set, or
`local` for a rule the policy declares itself. The properties are `builtin`
(the dispatch name, since a repository may call a rule anything; a prose or
literal rule has none), `set`, `stage` where the seam is a stage, and `uphold`
(the binary's version, because a bundled set's contents belong to the binary).
A bypass also carries `allowed`: `id` when the rule's id was named in
`UPHOLD_ALLOW`, `all` when `all` matched. A shim or hook testcase carries
`subject`, the kind of thing it collected, such as `pr-body`, `issue-title` or
`release-note`. It holds the kind and never the content.

- **No subject text.** A `failure` or `error` message is the rule id and the
  word; the report stays on stderr. No commit message, path, body or argv enters
  the file, and neither does a hostname or a user name. A timestamp is the only
  run metadata kept.
- **No destination.** The file holds no owner, repository, URL or branch name.
  The repository a shim invocation publishes to is what `prevent-unowned-target`
  protects, and a private name in a file a publisher renders is the leak that
  rule exists to stop.
- **Consultations write their inner rules, not themselves.** `text-guards` and
  `text-literals` are dispatch, not judgment. Each inner rule they ran gets its
  own testcase and the consultation gets none, so one refusal is counted once.
- **Opened first.** The file is opened before the first rule runs, so a path
  that cannot be written is exit `2` with nothing judged. A seam that declares
  no rules writes a suite with zero tests, which tells "ran, nothing declared"
  from "never ran".
- **The hook writes on every invocation.** The harness calls it only for the
  tool names its own matcher selects, so the volume is that of publishing calls,
  and one small file per call is the cost of a record that never decides whether
  a call was interesting. Absence would otherwise mean "passed or never ran".
  Retention is the caller's.
- **The variable's path is absolute.** Git runs a hook from the top of the
  working tree, and a relative path would land where the caller did not look.
  A relative value is exit `2` naming it. The flag has no such rule: it was
  typed where the caller stands.
- **An empty value is exit `2`**, for the flag and the variable alike. For the
  variable this is the opposite reading from `UPHOLD_ALLOW=`, on purpose:
  there a blank value switched every guard off without a word, and here it
  refuses one run loudly.
- **A rule that could not look ends the run.** It gets an `error`, the rules
  after it get no testcase, the file is still written, and the exit is `2`.
  Absence is not a claim about those rules. A failure before the first rule
  runs, such as a push that was told nothing or a policy that will not load,
  leaves the file absent and exits `2`.
- **`--stage manual` writes like any other stage.**
- **`UPHOLD_ALLOW=all` at the shim** runs the command unchecked before the
  policy is read, so it knows no rules. It writes a suite with zero tests and the
  suite property `allowed=all`, so "ran unchecked" is a document and not an
  absence. Allure reads no suite properties; the machine reader does.
- **`uphold guard --text` writes a document**, the same one a stage does, with
  one testcase per rule consulted. Given `--repo OWNER/NAME`, a rule whose
  scope does not hold there is the `scope=invocation` skip, as at the shim.

### Text bound for a named repository

```sh
uphold guard --text body.md --repo example-org/private-repo --junit out.xml
```

`--text` alone judges with every rule in scope, because it knows no
destination: a body naming a private organization is refused even when it is
going into that organization's own private repository. `--repo OWNER/NAME`
names the GitHub repository it is going to, and each rule is judged as the shim
judges `gh --repo OWNER/NAME`: under its own `command.scope`, or else the `gh`
`[[shim]]` table's `scope` and `unresolved`, with the destination's own name
exempt from the private-name checks. Visibility is asked of github.com through
`gh`, so a repository `gh` cannot read is exit `2` unless the `gh` table says
`unresolved = "run"`. A value that is not exactly `OWNER/NAME` is exit `2`.
Destination ownership (`prevent-unowned-target`) is still not judged here.

stdout and stderr are unchanged; the file is additive, and the exit code and the
report on stderr are computed from the same list of outcomes the file is, so
they cannot disagree. uphold decides and records nothing beyond this file.
Signing it, storing it and publishing it belong to whatever runs the gate.

## `uphold shim` — the shims

A pull-request body is typed into a CLI and goes straight to a public API
without passing a single hook. So does an issue title, a release note, a branch
name, and a commit message written under `--no-verify` — the one path that
exists precisely to skip `commit-msg`.

`uphold shim` stands in front of the command, checks what the invocation is
about to publish, and **execs through**. Put a link named for the command on
PATH ahead of the real one and `argv[0]` does the rest.

### The links, and what reaches them

```sh
uphold shim --install [COMMAND...]   # one link per command, in one directory
uphold shim --status                 # what is linked, and what PATH would run
uphold shim --uninstall              # take the links back
uphold shim --hook bash|zsh|fish     # those links on PATH inside a policy tree
uphold shim --path                   # the PATH a shell should have, standing here
```

The links live in `~/.local/uphold/shims` unless `--dir` names somewhere else,
and they live **together** so that the whole seam is one PATH entry to add,
inspect or drop and `ls` answers "what am I standing in front of". With no
names, `--install` links the commands this repository's `[[shim]]` tables
declare; it never overwrites a file it did not write, and `--uninstall` removes
only links that land on this binary. Link installation is machine-wide, while
the policy discovered from the working directory determines each invocation's
behavior.

**Installed and reached are different facts.** Both `--install` and `--status`
end by walking PATH for each name and exit `1` when the shell would reach
something else first, naming what wins — `SHADOWED gh (/usr/local/bin/gh comes
first)`. A link nothing reaches refuses nothing, and reporting the install as
done over one would be this tool's own failure mode.

**The hook is the direnv shape**, for whoever does not want the links on PATH
outside a participating tree: the same links, added on entering a tree that
declares a policy and removed on leaving it. It decides nothing itself — it runs
`uphold shim --path` once per prompt and installs what it is handed, so the walk
that finds a policy is the loader's and not the shell's. What is asked is
whether a policy is *discoverable*, never what it declares; parsing it would cost
a parse per prompt and print its refusals there too. When the binary the hook
names is gone the hook says so, once per prompt, because the alternative is
commands publishing with nothing standing in front of them and nothing saying so.

That link is on PATH for the whole machine, while a `[[shim]]` is a line in one
repository's policy — so **where nothing declares the command, the command
simply runs**: no policy in this directory (save the one `gh` case below), or a
policy that declares a shim for some other command. Neither is a could-not-look, so neither is exit `2`; the
policy was read and it said this command is not one it stands in front of. A
policy that exists and cannot be *read* still exits `2`, because the
declaration that could not be read might have been the one. Asked for by name —
`uphold shim faux …` — an undeclared command is still an error, since nothing is
standing in front of anything and the caller asked.

**With no policy in reach, `gh` is judged by its destination.** A leak typed
from a home directory or a scratch checkout is as permanent as one typed from a
participating repository, so one invocation is not simply run: a `gh` verb that
publishes text, read with the `gh` table `uphold init` writes. Its destination
comes from `--repo`/`-R`, the `repos/<owner>/<repo>` path of `gh api`, or
`origin`, and the forge is asked whether it is public. If it is, the text is
checked by `no-private-repo-names` against the user-level owner list,
`$XDG_CONFIG_HOME/principles/private-owners` (else
`$HOME/.config/principles/private-owners`) — the file the `private-names` set
reads by default — and by `text-literals` for the running host's identity, and
what either finds is refused with exit `1`. Where that file
is missing the invocation exits `2`, naming it: with no policy in reach, the
list is the only policy there is. Everything else runs exactly as before, with
nothing printed — a `gh` call that publishes nothing (`gh issue view`, a
bodyless `gh api` GET), a destination the forge calls private, and every
command other than `gh`. A destination that cannot be resolved or asked about
runs, with a line on stderr saying it is not a pass. An alias for a publishing
verb is not expanded here, since expanding one costs a process on every `gh`
call on the machine. A built-in alias such as `gh pr new` is read as the verb
it stands for, as it is everywhere, because that costs no process.

```toml
[[shim]]
command = "gh"
match = ["pr:create", "pr:edit", "issue:create",  # named, never guessed
         "api:*"]                                 # the write half only — see below
text_flags = ["-b", "--body"]
title_flags = ["-t", "--title"]
file_flags = ["-F", "--body-file"]
skip_flags = ["--fill"]
editor_env = "GH_EDITOR"
target = "forge-repo"
scope = "public-target"
unresolved = "refuse"                             # the default; "run" is the opt-out
```

`title_flags` is `text_flags` for the subject a forge shows above the body,
kept separate for two reasons: a format rule with `subjects = ["title"]` is
never asked about a body, and a title given alone is not taken as a supplied
body, so the shim still installs itself as the editor and reads the body.
`message_flags` names flags whose value is a whole commit message, such as
`glab mr merge --squash-message`: the first line is judged as a title, because
it is the commit subject, the rest as a body, and the flag counts as the body
given.

A flag is read where a word is the flag a list names, or `--flag=value` for
one. On every verb the shipped tables match, the shim carries the verb's whole
option grammar and reads each option word as the command's own parser does:
`gh pr create|edit|comment|review|merge|close|reopen`, `gh issue
create|edit|comment|close|reopen`, `gh release create|edit|upload`, `gh gist create`
and `gh api` from `gh` 2.102, and `glab mr create|update|note|merge`, `glab
issue create|update|note`, `glab work-items create|update` and `glab api` from
`glab` 1.123.0, with each `glab mr note` subcommand, and each `glab mr note
draft` subcommand below it, read with its own. So `-st X` is `-s` and then
`-t X`, and `-iF k=v` is `-i` and `-F k=v`. The value follows pflag, which both
parse with, at whichever letter takes it: `=` plus at least one character gives
what follows the `=` (`-b=Text` and `-st=Text` are `Text`), anything else after
the letter is the value whole (`-bText`, `-ftitle=X`; `-b=` alone is the value
`=`), and nothing after it takes the next word. An option the table does not
name is read with the arity the command gives it, so `-Bmain` and `-lwip` are
one option each, `gh pr merge -A -b -t X` is an author email `-b` and the
subject `X`, and `gh issue create -l -b -t X` is a label `-b` and the title `X`.

`glab work-items create|update` reads titles, descriptions, description files
(including stdin), and attachment names with the same checks. Its `-m` on
update names a milestone. A nonempty `--group`, or `GITLAB_GROUP` without a
nonempty `--repo` override, is exit `2`: the repository target resolver cannot
establish a group's visibility. Its `--description -` editor form is also
exit `2`; use `--description-file` instead so the text can be read before
publication.

A letter or an option the verb's grammar does not have is exit `2`, naming it:
a letter nothing here knows cannot be told from a value, so where the options
in its word end, and which word after it is text, is not known. A `gh` or
`glab` that grows an option is refused on it until this tool's grammar learns
it; a test compares each grammar with the help pages checked in under
`tests/fixtures/forge-help`, whose directory names carry the version they were
taken from. The grammar alone decides where an option ends; the table decides
only what a value it names is. Where a table or a `[[shim.verbs]]` entry names
a switch as taking a value — a workspace's `-d` as a description, on `gh pr
create` where `-d` is `--draft` — the command sends no value with it, so the
table's reading is dropped for that word on that verb and the next word is read
for what it is. The other way round, a value-taking option the table names as a
switch (a web, skip or inert flag), would leave the value unread, and is exit
`2` wherever the option is used.

The verb, the noun and each subcommand are found where the command's parser
finds them (cobra's `stripFlags`): an option the level above does not know as a
switch takes the word after it. So `gh pr -d 1 close -c X` is `pr close`, read
with that verb's grammar, its `[[shim.verbs]]` entry and what the forge holds of
it, and `1` is its selector.

A word of that path the parser takes as a built-in alias is read as the verb it
stands for before anything is matched: `gh pr new`, `gh issue new`, `gh release
new` and `gh gist new` are `create`, `glab mr new` and `glab issue new` are
`create`, `glab mr comment` and `glab issue comment` are `note`, and `glab mr
accept` is `merge`. The `match` list, a `[[shim.verbs]]` entry, a rule's
`command.before` and the grammar all see the verb's own name, so none of them
has to list its aliases. The command is handed the words it was given. The
aliases are part of each grammar and are compared with the same help pages.

On a verb with no grammar — one a table matches beyond those above, such as a
consumer's `repo:create` — a word the table does not name whole is skipped
whole, never split. That reads `-Bmain`, `-lbug` and `-Hfeat` as the single
options they are, so the text after them is read. It also means a short-option
cluster or an attached value is **not read** there: `-st X`, `-bText`,
`-b=Text` and their like are passed to the command unchecked, and an unnamed
option that takes a value shifts the reading of the words after it. This is a
known gap; spell each option as a word of its own there. One more is a known
limit: the built-in aliases are read only for a verb with a grammar, so a verb
with none is matched by the names its table writes, and an alias the table
does not name is not checked.

Two option values publish text that is not the value as written, and on a verb
with a grammar both are read whatever the table names:

- **`--attach`.** `gh` writes an attached image into the text as `![alt](url)`.
  The alt is what follows the `#` after the longest prefix of the value that
  names a file. Where there is no such `#`, it is the file's name without its
  extension, with each `.` a space. A comment that attaches a file needs no
  body, so that alt can be all it publishes. `glab` uploads the file under its
  own name, which GitLab writes into the reference (`-` is uploaded as
  `upload`). The alt and the file's name are judged as prose on both.
- **Release assets.** On `gh release create` and `gh release upload`, each
  operand after the tag is a file it uploads. An operand holding a `#` is `file#label`, split at the first
  `#` past its start. The label and the file's name, which the release lists
  the asset by, are judged as prose. Any other operand is a pattern `gh`
  expands itself. One holding `*`, `?`, `[` or `\` names files the command
  line does not, so it is exit `2`; let the shell expand it.

The tag operand of `gh release create` and the `--tag` value of `gh release
edit` are also judged as prose, because they can publish a new tag name. They
are separate from the release title, so a rule limited to titles does not
read them. The existing tag operand of `edit` or `upload` selects a release;
it is not a new tag name.

An alt text or a label is judged whenever it is not empty, including one made
only of characters Rust's `trim` removes (U+000B, U+0085), because `gh`
publishes it as written.

`target` is `forge-repo` or `git-remote`, both built-in resolvers. `scope` is
`public-target | public-registry | always`, with
`scope = { command = { command = "..." } }` as the escape hatch — exit `0` to
be in scope, for a question that is none of the other three (the doubly nested
form is the enum's own spelling). `collect = "git-refs"` replaces the argv walk
for `git`, whose published text is positional: each refspec is read as git
resolves it -- `HEAD` and `@` as the current branch, a glob as every ref it
matches under the destination's name, `:` as every local branch -- and a push
that types none reads `remote.<name>.push`, then `push.default=matching`, then
the current branch, and under `push.default=upstream` the branch it merges from
as well. Any prefix git accepts of `--all`, `--branches`, `--tags`
or `--mirror` lists every ref under it; `remote.<name>.mirror` is read as
`--mirror`, and `--follow-tags` or `push.followTags` as every tag. An option of
`git push` is read as git reads it: by any unambiguous prefix, and `-uf` as
`-u -f`. With `target = "git-remote"` the same
collector names the destination: the repository word, else `--repo=`, else
`branch.<b>.pushRemote`, `remote.pushDefault`, `branch.<b>.remote`, and
`origin`, read through `git remote get-url --push --all`. A push with more than
one destination -- push urls that are not one repository, or a `remotes.<name>`
group -- is exit `2`, as is one whose remote differs between the two readings
of an option nothing here names. A push whose url names
origin's repository keeps origin as its destination, declared `visibility`
included; one that goes anywhere else is a named destination and is asked of
the forge it names. A url with no host -- a path or a `file://` url -- is no
forge and not public, so `public-target` does not hold for it; a word that is
no remote, no url and no path is exit `2`; a host no forge client here answers
for is a visibility that could not be established, which `unresolved` decides.
Both were judged as `origin` before. `collect = "head-status"` keeps
the `gh` table's argv walk and adds, on a merge, the state of each commit status
its `contexts` names on the head commit (see
[A merge whose head commit did not pass](#a-merge-whose-head-commit-did-not-pass)).

For `gh`, an explicit repository flag takes precedence over `GH_REPO`, which
takes precedence over the current origin. An environment-selected destination
is checked for ownership and visibility as its own repository. Host-qualified
GitHub destinations bind visibility and ownership probes to that host;
unsupported enterprise hosts are refused. An explicit host takes precedence
over `GH_HOST`. Repository placeholders in API endpoints can still be expanded
by `gh` for visibility and text checks, but an ownership rule requires a
concrete destination and refuses unresolved placeholders.

**`public-target` asks this repository before it asks anybody else.** Where the
policy declares a top-level `visibility`, it settles the question offline:
`public` is in scope, `private` and `internal` are out of it, and nothing is
spawned. A declaration is about one repository, so it is read only where no
`target_flags` value is present and the destination came from `origin`; for
`gh`, neither `GH_REPO` nor `GH_HOST` may override the local context. A named
destination always goes to the forge, including `gh -R this-owner/this-repo`,
because the name carries no host and `--hostname` or `GH_HOST` can make
`owner/repo` a repository on a different forge. A tree whose `origin` cannot be
read has no destination for the declaration to describe, and a policy that
declares nothing changes nothing.
The guard seam does the same thing one step less strictly (see
`guard::names::target_is_public`), and the difference is deliberate: a guard
reads text belonging to this repository, while a shim stands in front of a
command that may be publishing somewhere else entirely.

**A scope that could not be evaluated is not a scope that said no.** Where the
question reaches a forge and gets no answer (`gh` unauthenticated, a rate limit,
no network, or a repository with no `origin`), the predicate's third answer is
**exit `2` before the command runs**, naming what could not be asked. Reading it
as out of scope would stand down every checker behind the table, including
`prevent-unowned-target`, whose own contract is exit `2` on a destination it
could not resolve. `unresolved = "run"` on the table opts out: the command runs
and the shim says on stderr that no checker did. The field is refused at load on
a table that cannot reach `public-target` through its own `scope` or the
`command.scope` of any rule naming the command, because nothing would read it.

**Forge failures are classified.** A 404, an unauthenticated `gh`, a rate limit
and a `gh` that is not installed each call for a different action. A failed
forge call is classified once, in `shim::Silence`, which the shim seam,
`no-stale-visibility` and `prevent-public-push` all share so they cannot
disagree about one exit code, and the refusal carries the cause:

```text
uphold shim: the forge did not say whether acme/widget is public, so whether the
`public-target` checks apply here could not be established. The forge is
rate-limiting this client; the budget resets in about 15 minutes. This is not an
answer about the repository -- it is the same silence for a public one and a
private one.
```

For a rate limit, the reset time is read from the one endpoint GitHub exempts
from that limit, so asking does not consume more of it. **None of this changes
a verdict**: each case is still exit `2`, never a pass and never cached. Naming
the cause matters because a reader who cannot tell a rate limit from a deleted
repository is left with `UPHOLD_ALLOW` as the only option.

**An alias is expanded before the `match` list is consulted.** `match` names
verbs literally, and every one of these commands lets a person rename one:
`git -c alias.p=push p origin HEAD:refs/heads/x`, a persisted `[alias] p =
push`, `gh alias set` and `glab alias set` all present a verb no list contains.
Where — and only where — nothing matched, the shim asks the
real command what the word expands to (`git config --get alias.<word>`,
`<command> alias list`) and matches again against the expansion, with the global
options left in front of it. A `gh` or `glab` alias is read with its arguments
put in, as each command does it: every `$1`, `$2`, … in the expansion's text is
replaced by that argument before the text is split into words, and once the
expansion holds no `$` the remaining arguments follow it. So with `pc` set to
`pr comment $1 -b "$2"`, `gh pc 5 X` is read as a comment whose body is `X`. An
expansion that still asks for an argument after that is refused by the command,
and is exit `2` here. The text is then split into words as both commands split
it, by `google/shlex`'s rules: a `#` that opens a word comments out the rest of
its line, so with `hash` set to `pr comment $1`, `gh hash '5 #c -R' -b X` is
read as `pr comment 5 -b X`, as `gh` runs it; a `#` inside a word or inside
quotes is a letter; and a backslash takes the next character as a letter,
inside double quotes too. A backslash in an argument is read that way, not
refused. An unclosed quote, or a backslash at the end of the text, is refused
by the command, and is exit `2` here. `git`'s aliases take no arguments and are
split as git splits them, and one holding a backslash or a carriage return,
where git's splitter and this one differ, is exit `2`.

`gh alias list` prints the YAML its config holds the aliases in, and it is
decoded as YAML: a quoted expansion (`note2: 'pr comment $1 --body "Note:
$2"'`), a block scalar (`ml: |-` and the indented lines under it) and a quoted
name are each read as `gh` reads them. Output that is not a map of names to
expansions is exit `2`. `glab alias list` prints a table. A continuation row
from a wrapped or multiline expansion, or a row the shim cannot read, makes
the lookup exit `2`: the complete expansion cannot be recovered reliably
from its presentation. Run the command the alias stands for instead. An
alias's name is split into words as `gh` splits it, so one set with
`gh alias set 'pr say' …` is found where `gh` runs it, at `gh pr say`, and its
arguments are the words around both. A name of three words or more whose first
two the invocation spells is exit `2`, and so is an invocation two aliases
name. `gh` runs an expansion through its own root command again, so an
expansion that names another alias runs that one too: with `a2` set to `pr
comment 5 -b` and `a1` to `a2 $1`, `gh a1 X` comments `X`. A `gh` expansion is
expanded again until it names no alias. `git` also follows chains of aliases,
keeping global options and command-line configuration overrides at every link.
For either command, an alias met twice on the way is a loop, and a chain more
than eight aliases long is not followed; both are exit `2`. `glab` is expanded
once here; it runs an expansion that names another alias as no command.

A **shell alias** (`!…`) and a lookup that failed are
could-not-looks, not absences: exit `2`, since what a shell runs is not an
invocation any table can read and it may well be a push. An ordinary `git push`
pays no process for this — a `match` hit is already the answer.

**`git push` reads its refspecs under both readings of the grammar.** The
matcher tries an unclassifiable option both ways and matches under either; the
positional collector does the same, because an option in front of the
refspecs shifts every one of them by one. Where the two readings disagree about
which names are being published — `git --attr-source HEAD push origin` reads
`origin` under one and the current branch under the other — the answer is exit
`2` and not a guess. This is a *matched* invocation, so nothing here risks the
warning-on-every-command failure the [stand-downs](#the-stand-downs) exist to
avoid.

**`--all`, `--mirror` and `--tags` name no refspec and publish many.** They are
enumerated with `git for-each-ref` and every name is checked. A leading `+` is
the force marker and is stripped, so `+fix/acme-outage` is checked as
`fix/acme-outage`.

**A rule may carry its own scope.** The table's `scope` answers for the
command — is this push going somewhere public — and one answer cannot fit
every rule consulted behind it. `command.scope` on a rule overrides the
table's for that rule alone, in the same vocabulary:

```toml
[rule.no-published-host-identity]
builtin = "text-literals"
command.before = ["gh", "git push"]
command.scope = "always"     # this rule reads every egress the shim collects
```

A private-name check belongs only where the destination is public, and the
table's `public-target` says so once for it. Host identity in a pull-request
body is worth refusing whatever the destination — a private forge repository
is still somebody else's infrastructure with its own retention. Without a
per-rule scope, a workspace of private repositories would have its
`public-target` table stand every checker down. Each distinct
scope is evaluated once per invocation, the editor checkpoint stays open when
any rule's scope holds, and the editor pass consults only the rules whose
scope held.

**A rule reached through a consultation is judged under its own effective
scope**, exactly as when the shim reaches it directly: `text-guards` scoped
`always` runs the guards the policy declares, and each of those that names
this command in its own `command.before` is asked under its own
`command.scope` where it wrote one and the table's where it did not. So a
`text-guards` rule that reads every egress does not carry a `public-target`
rule with it to a private destination. A guard the consultation reaches that this command does not
name — one standing at a git hook, say — is consulted as before, because no
scope was ever written about it here. A scope that could not be told is exit
`2` on this path too: an inner rule whose destination question the forge could
not answer is neither in scope nor out of it.

`editor_env` names the variable the command consults for its editor —
`GH_EDITOR` for `gh`, `GLAB_EDITOR` for `glab`. The shim sets it to itself
before exec'ing, which is what closes the editor path below; without it there
is nothing to re-enter through, and the shim can only say it did not see the
body. Whether a verb opens that editor at all is `editor`'s to say (see
[`[[shim.verbs]]`](#one-command-more-than-one-flag-vocabulary)).

The shim finds the subcommand by walking argv for the first two words that are
neither an option nor an option's *value*, honoring `--`, `--flag=value`, and
its own `text_flags`/`file_flags`/`skip_flags` as value-taking. `gh --repo
owner/name issue create` matches `issue:create`; where a release puts its flags
is not something a policy author should have to track.

**`gh api` and `glab api` are matched when the call carries a body.**
`gh api -X PATCH repos/OWNER/REPO/pulls/N -F body=@file` publishes the same body
to the same tracker as `gh pr edit`, so the tables list `api:*` on both `gh`
and `glab`.

`api` differs from the other verbs in two ways. **It is read with its own
grammar**: `-F` is `--body-file` on `gh pr create` and `--field` on `gh api`, so
the table's flag lists answer for neither and the `api` walk reads `-X`/`--method`,
`-f`/`-F`/`--field`/`--raw-field`, `--input`, and the value-taking options
around them. **And only the write half is checked**: a call carries a body when
`-X`/`--method` names something other than `GET`, or when any field or `--input`
is present — which is when `gh` switches to POST anyway. A GET with no fields is
left exactly where it was, unmatched and unexamined, because that is also the
call `public-target` makes to ask a forge about visibility, and a shim standing
in front of its own lookup is a loop.

| what it reads | what becomes a subject |
|---|---|
| `-F`/`--field` | the value after `key=`, with `@file` read from the file and `@-` from stdin |
| `-f`/`--raw-field` | the value after `key=` as written, `@` included, because that is what is sent |
| either, by key | a **title** where the key is `title`, `commit_title` or `subject`; a **message** (first line a title, the rest prose) where it is `squash_commit_message` or `merge_commit_message`; prose otherwise |
| `--input FILE` | the whole file — each **string value** where it is JSON, read by its key as a `--field` is (a `title` is a subject), the raw text where it is not. One that starts as JSON (`{`, `[` or `"`) and does not decode here is exit `2`; on `glab`, which sends every `--input` body as JSON, so is any non-empty body that is not JSON |
| a `glab` `-F` value starting with `[` or `{` | decoded as JSON, as `glab` decodes it, and judged by each string under its key (the field's own at the top) and by each object key as prose. One that does not decode here is exit `2`, naming the field: `glab`'s decoder takes values this one refuses (a lone surrogate escape, a number too large for a double, nesting 128 deep), so the value cannot be judged as written |
| a placeholder in an `-F` value | the value **as the command fills it** (see below), not as written |
| the endpoint's query string | prose, with the call's placeholders filled, both as written and percent-decoded, because a forge reads a query parameter as it reads a field |
| the endpoint path | `repos/OWNER/REPO/…`, or GitLab's `projects/OWNER%2FREPO`, as the **destination** |

The destination is the same `owner/repo` a `--repo` resolves to on every other
verb, so `prevent-unowned-target` and a `public-target` scope read a `gh api`
call exactly as they read a `gh pr create` one — `gh api -X POST
repos/other-owner/their-repo/issues -f title=…` is refused by the destination
guard on ordinary prose. A path naming no repository (`gh api graphql`, `gh api
user`) falls through to the table's own `target` resolver, because the
destination of a GraphQL mutation is inside its query, and nothing in
a path can say. A JSON body is judged one string value at a time because the
encoding otherwise hides the text — a prose rule reading the raw document reads
the escapes rather than the sentence — and "JSON" means a document that starts
with `{`, `[` or `"`, not YAML's superset reading, under which an
ordinary Markdown body with a `Note: something` line would parse as a mapping
and most of it would reach no checker at all.

Both commands fill placeholders into a typed field's value (not into a raw
`-f` field, an `@file`, `--input` or `glab`'s `--form`), and the filled value is
what is judged:

- **The call's own.** `glab api --placeholder name=value` puts `value` where a
  field or the endpoint says `:name`, so `-F title=:t --placeholder t=X` sends
  the title `X` and is judged as `X`. The endpoint is read with the value put
  in as one path segment, so `projects/:p/issues --placeholder p=owner/repo` is
  aimed at `owner/repo` for the destination checks.
- **The current branch.** `gh`'s `{branch}` and `:branch` and `glab`'s
  `:branch` are filled with the branch checked out where the command runs.
- **The current repository.** `gh`'s `{owner}`, `{repo}`, `:owner` and
  `:repo`, and `glab`'s `:fullpath`, `:group/:namespace/:repo`,
  `:namespace/:repo`, `:group`, `:namespace` and `:repo`, are not filled here.
  Which remote the command picks, and how it reads a url, are the command's own
  rules, and a copy of them drifts. Instead, every source the command may read
  the names from is judged, under the field's key, as one subject: each
  `remote.<name>.url` and `remote.<name>.pushurl`, each url `git remote -v`
  prints (with `insteadOf` applied), each saved resolution
  (`remote.<name>.gh-resolved`, `glab-resolved`, `glab-resolved-base`,
  `glab-resolved-head`), and for `gh`, `GH_REPO`. Each is judged as written
  and percent-decoded. A finding in any of them refuses, so a remote holding a
  name the rule refuses blocks the placeholder even where the command would
  have picked another. `glab api` reads no `GITLAB_REPO`.

  The shim does not read `glab`'s per-host `subfolder` configuration or
  `GITLAB_SUBFOLDER`. For an instance installed below the domain root, the
  remote URL alone cannot distinguish that installation prefix from the
  project's namespace. The source judged for `:group` or `:namespace` can
  therefore include an installation prefix that `glab` removes when filling
  the placeholder; it is not a reconstruction of the substituted segment.

A placeholder that asks for a branch where none is checked out, or for a
repository where there is no source to read, is exit `2`. The command cannot fill it
either. `glab`'s `:id`, `:user` and `:username` are filled only by asking
the forge (the project's number and the account's own name), and are judged as
written.

**Known limits: text the shim does not read.** Each of these publishes text
that reaches no checker:

- `glab api --form key=@file` uploads the file's contents as a multipart
  part, and only the value as written is judged.
- `--recover FILE` on `gh pr create` and `gh issue create` reloads a title and
  body saved by an earlier run that failed. `gh` takes it only when it runs
  interactively, where it prompts with that text before it publishes.
- `gh release create --generate-notes` publishes notes GitHub composes.
- `gh gist create` publishes the files it names, and only the description is
  read.

Two switches publish text from a source on this machine that is not the
command line, and are exit `2` rather than read: `gh release create
--notes-from-tag` (the tag's annotation becomes the notes) and `--recover` on
`glab mr create` and `glab issue create` (the title and description come from
`glab`'s recovery file). The message names the options that carry the same
text on the command line, `--notes`/`-n` for `gh` and `--title`/`-t` and
`--description`/`-d` for `glab`, where it is judged.

### Who a write runs as

The checks above ask what an invocation publishes and where. Neither asks
**whose credential** it runs under, and a workspace that requires its GitHub
App for every write had nothing that refused a write made under a person's own
login: plain `gh`, with no token in the environment, opens and merges pull
requests as whoever `gh auth login` stored, and every one of them is authored
by that person. `prevent-actor-mismatch` is the declaration that writes run as
one App:

```toml
[rule.gh-writes-run-as-the-app]
builtin = "prevent-actor-mismatch"
actor = "example-app[bot]"        # the App's bot login, `<slug>[bot]`
command.before = ["gh"]
command.scope = "always"
```

**Opt in.** No bundled set carries it, and a repository that declares nothing
behaves exactly as before; a person's own repository, written under that
person's login, is the case that should declare nothing.

**Which invocations it judges.** The writes the `gh` table's `match` list
names, and no others: that list is the statement of which verbs publish, and
this rule is consulted from it as every `command.before` rule is. A `gh api`
call is a write when it carries a field or `--input` or names a method other
than `GET`, the same reading that decides whether its text is checked, so
`gh api graphql -f query=...` is judged whether the query reads or writes. A
read — a bodyless `GET`, `gh pr view`, any verb the table does not name — is
never judged: it publishes nothing, and this tool's own forge lookups are such
reads. A write verb the table does not name, such as `gh pr ready`, is judged
once it is added to `match`.

**How it decides**, in this order, and the first answer settles it:

| what `gh` would send to github.com | answer |
|---|---|
| no `GH_TOKEN`, no `GITHUB_TOKEN` (empty counts as unset, as it does to `gh`) | refused, exit `1`, offline: `gh` would use its stored login, which is a person's. `gh`'s own credential store is never read |
| a token starting `ghp_`, `github_pat_`, `gho_` or `ghu_` | refused, exit `1`, offline: a personal token, a fine-grained one, an OAuth token, or a user-to-server token that acts as the person who authorised the App |
| a token of no prefix GitHub issues | refused, exit `1`, offline |
| an installation token, `ghs_` | `gh api graphql --hostname github.com` asks for the `viewer`'s login, which for an installation token is the App's bot login: the declared one runs, exit `0`; any other is refused, exit `1`, naming the App the forge reported |
| an installation token, and the forge could not be asked or answered without a login | exit `2`: who the token belongs to is unknown, and the command does not run |

`GH_TOKEN` is read before `GITHUB_TOKEN`, as `gh help environment` documents.
The probe is `gh` itself, so the answer is about the credential the write will
actually use, resolved by the client that will send it. The token reaches it
through the inherited environment and **never on a command line**; `GH_DEBUG`
and `DEBUG` are taken off the probe, and nothing this rule prints carries the
token. The comparison ignores case, as GitHub logins do.

**One host.** `actor` names an App on github.com. A write that reaches another
host is exit `2`: `gh` sends a different token there (`GH_ENTERPRISE_TOKEN`), to
a different forge with different Apps. The host is read the way `gh` reads it:
for `gh api`, `--hostname`, then `GH_HOST`, then github.com — never the
checkout's remote, which `gh api` does not consult; for every other verb, the
destination's own host, then `GH_HOST`, then github.com.

**First.** The rule is asked before anything else that reaches the forge, the
`[[shim]]` table's own `public-target` scope included: that scope asks the forge
whether the destination is public with the credential in question, and a forge
that could not answer would otherwise end the run with exit `2` over a refusal
nobody saw.

**At load**, each of these is refused, because each would load and then judge
nothing or judge against an account no token could be: no `actor`; an `actor`
that is not `<slug>[bot]` — a user login, a slug with a space or a `/`, or a
commit author's `<id>+<slug>[bot]@users.noreply.github.com`, whose refusal
names the login it carries; `git.hooks` or `files.*`, where no `gh` write is
about to happen; a `command.before` entry that is not `gh` or a `gh` command
line; and any `command.scope` other than `always`, written on the rule. Whose
credential a write uses does not depend on whether the destination is public,
and the `public-target` scope a `gh` table usually carries would stand the rule
down at every private repository, after asking the forge, with the very
credential in question, whether it was public.

**A refusal** names what was attempted (`gh pr merge`, `gh api` — never the
arguments), what was found (a personal login, an unidentified token, or the
App the forge reported), what is declared, and how to comply: run the command
with an installation token of the declared App in `GH_TOKEN`, as the wrapper
the repository's instructions name mints one, or change `actor` where the App
itself changed. It ends the run before any other forge lookup, with the line
`Nothing was published. Fix the credential, or override once with
UPHOLD_ALLOW.` `UPHOLD_ALLOW=<rule-id>` stands this rule down for one
invocation and is recorded as a bypass like any other.

**What it does not cover.** It stands in front of `gh` where the shim does.
A write made in the forge's web interface, through another client, or with the
real `gh` invoked by its full path reaches the forge without passing it; holding
those to the App is a server-side ruleset's job (a branch or repository ruleset
whose bypass list and required reviews say who may merge), not a shim's.

### A merge with no subject

A bulk merge wrote ninety-five squash commits onto a default branch whose
whole subject was ` (#N)`: each was handed an empty subject, and the forge
appended the pull-request number to nothing. Every text guard passed them,
because a guard judges what text says and an empty string says nothing.

`no-empty-merge-subject` is one pattern rule in `published-text`, reached from
three seams. Every repository that inherits the set has it, with nothing
declared:

```toml
[rule.no-empty-merge-subject]
require_regexp = '^\s*(?:[^\s(]|\((?:[^#]|$|#(?:[^0-9]|$|[0-9]+(?:[^0-9)]|$|\)\s*\S))))'
subjects = ["title"]
seams = ["shim", "hook", "text"]
command.before = ["gh pr merge", "gh api"]
command.scope = "always"
```

**The id is a contract.** A caller that relies on this verdict names the rule
and checks that it is in force: `uphold rules --effective --json` lists it with
`"seams": ["shim", "hook", "text", "guard-text"]`, and a policy that does not inherit `published-text`
does not have it.

**Blank** is empty or whitespace (Unicode `\s`) once one trailing ` (#N)` is
taken off, because that suffix is what the forge appends to a squash subject: a
commit whose subject is ` (#N)` was given nothing. The pattern is a
`require_regexp`, so an empty subject is judged at all; it reads as alternatives
on the first character that is not whitespace, which must be one that cannot
open the suffix, or an `(` that does not go on as `#`, digits and `)` to the end
of the line. A character that draws nothing is not whitespace and passes; it is
`prevent-unusual-unicode`'s to judge.

| seam | the subject it judges |
|---|---|
| the shim, `gh pr merge` | the verb's title flags (`-t`, `--subject`, as the `[[shim]]` table names them), and the subject the forge would compose where none is sent. An **exactly empty** `--subject ""` is not sent and is not judged: cli/cli v2.102.0, `pkg/cmd/pr/merge/http.go:68`, is `if payload.commitSubject != "" { input.CommitHeadline = ... }`, so the forge writes the pull request's title as if the flag were absent. The shim drops it where it reads what `gh` sends; the rule makes no exception for it. A subject of whitespace is sent, and refused |
| the shim, `gh api` | every title field the call sends: `commit_title` on `repos/{owner}/{repo}/pulls/{number}/merge` in every field form (`-f`, `--raw-field`, `-F`, `--field` with a `@file` read whole, a top-level string of `--input`), sent as written, so an exactly empty one is an empty subject; and a GraphQL `commitHeadline` (on `mergePullRequest`, or `enablePullRequestAutoMerge`) written in the query as a string or block string, escapes decoded, or as a `$variable` given by `-f`/`-F` or an `--input` document's `variables`. The shim's kinds do not tell a pull request's title from a commit's subject, so a blank `title` on any `gh api` call is refused too; the forge refuses a blank title on every object that has one |
| `uphold hook`, an MCP tool call | every string under a title key the call carries (`commit_title`, `title`, `subject`, at any depth), and the first line of one under `squash_commit_message` or `merge_commit_message` (see [what it reads](#what-it-reads-out-of-the-call)), so the GitHub MCP server's `merge_pull_request` is judged on its `commit_title`. An **exactly empty** `commit_title` is not sent and is not judged: github/github-mcp-server v2.0.2 reads it untrimmed (`pkg/github/pullrequests.go:1743`) and hands it to go-github as `PullRequestOptions.CommitTitle` (`:1761`), and github/go-github v92.0.0, `github/pulls.go:514`, is `CommitTitle string` tagged `json:"commit_title,omitempty"`, so the request leaves it out and the forge writes the pull request's title. The hook drops it where it reads the call; the rule makes no exception for it. A `commit_title` of whitespace is sent, and refused. An empty `title` is not dropped, because the same server's `update_pull_request` sends one as written (`pkg/github/pullrequests.go:1039`), and neither is an empty message, which no GitHub MCP tool takes |
| `uphold guard --text` and `uphold scan --text` | the first line of the text, so `git log -1 --format=%B \| uphold guard --text -` gets the verdict the merge would have got |

**Never judged:** the body, by any route — `--body ""`, an empty `--body-file`,
an empty `commit_message` through `gh api` or an MCP tool — because an empty squash body is how GitHub's list
of the branch's commits is left out of it, which is deliberate; and a subject
left off, which the forge writes as the pull request's title. A
`commitHeadline` inside a variable holding the whole `input` object
(`mergePullRequest(input: $input)`) is not read, because binding that variable
to `input` is a GraphQL parser's job. A merge made in the web interface, by
another API client, by the real `gh` run by its full path, or by an MCP tool the
harness hook is not configured in front of, passes neither the shim nor the
hook, and holding it to a subject is a server-side ruleset's job; `--text` is
how such a commit is judged after the fact. The hook reads title keys in every
call its matcher sends, so a matcher wider than the documented one holds a
blank `title` or `subject` of any other tool to this rule as well.

The refusal is a pattern rule's: the rule id, the subject kind and where it was
found, and the rule's message, ending at the shim with `Fix the text`, and at
the hook as the harness's `deny` document, naming the tool and the key.
`UPHOLD_ALLOW=no-empty-merge-subject` stands it down for one invocation.

### A merge whose head commit did not pass

A gate that posts its result as a commit status on a pull request's head
commit holds nothing by itself: where the forge has no branch protection to
require that status, `gh pr merge` merges a pull request whose gate failed or
never ran. `collect = "head-status"` on the `gh` table reads that status before
the merge runs, and a pattern rule decides which states may merge:

```toml
[[shim]]
command = "gh"
match = ["pr:merge", "api:*"]
collect = "head-status"
contexts = ["gate/{name}"]
```

**What is read.** On a merge, and only on a merge, the shim asks the forge for
the pull request's head commit and the
[combined status](https://docs.github.com/en/rest/commits/statuses) of that
commit, which is the latest status per context, page by page up to the count the
forge gives. Every question goes to the same `gh`, under the same environment,
as the command it stands in front of, so it carries the credential the merge
does. The statuses are asked for on the host the pull request answered from:
`--hostname` with the host of its url for `gh pr merge`, and the same absolute
prefix for a REST call written as a whole URL. Three doors merge. Two are read:

| invocation | the head commit and repository, from |
|---|---|
| `gh pr merge [<selector>] [-R <repo>] ...`, `--auto` and `--admin` included | `gh pr view [<selector>] [-R <repo>] --json headRefOid,url` |
| `gh api -X PUT` on `repos/<owner>/<repo>/pulls/<n>/merge`, in any spelling the endpoint takes: a whole URL, a leading slash, a query string, `{owner}`/`{repo}` placeholders | `gh api [--hostname <host>] repos/<owner>/<repo>/pulls/<n>` as written, so `gh` fills its placeholders as it fills the merge's; `head.sha` and `base.repo.full_name` |

A `gh pr merge` given an inert flag (`--help`, `--disable-auto`, as the table
names them) merges nothing and reads nothing, and so does a `gh api` call on the
merge endpoint with any method but `PUT`: a GET reads, and its fields are a
query.

The third is refused. A `gh api graphql` call whose request names
`mergePullRequest` or `enablePullRequestAutoMerge`, in a field, a field read
from a file or an `--input` body, names its pull request by node id, so no
head commit is read from it: it exits `2`, names the two doors above, and
merges nothing. Only where a rule would read a `status` subject, as for the
other two.

**The subjects.** Each context in `contexts` becomes one subject of kind
`status`, in the order written. Three placeholders name the pull request's
base repository: `{repository}` is its full `owner/name`, `{owner}` the half
before the `/` and `{name}` the half after it, so a gate that posts
`gate/<name>` is named `gate/{name}`. The value is the context's state as the forge reports
it, `error`, `failure`, `pending` or `success`, or `missing` where the head
commit carries no status under that context. A refusal of a `status` subject
names the value (`the status subject "pending" does not satisfy "^success$"`),
the shim prints each context's state on stderr before any rule is asked, and
the closing line is `Fix the head commit's status`.

**The judging is the policy's.** `published-text` ships
`merge-needs-passing-head-status`, which lets only `success` merge:

```toml
[rule.merge-needs-passing-head-status]
message = """
Merge a pull request whose head commit passed: every status context the `gh`
table's `contexts` names must be `success` on that commit. Run the gate that
posts it, or wait for the one that is pending.
"""
require_regexp = '^success$'
subjects = ["status"]
command.before = ["gh pr merge", "gh api"]
command.scope = "always"
```

A repository that does not inherit the set writes the same rule under its own
id, or a different pattern. `subjects = ["status"]` keeps the pattern off the
merge's title and body, and every rule without a `subjects` list is handed the
`status` subjects as well. `command.scope = "always"` keeps the rule asked on a
private repository, the one most likely to lack branch protection.

**No context, no read.** A table with no `contexts`, or none at all, collects no
`status` subject and asks the forge nothing, so every merge runs as before. The
read is also skipped unless some rule in front of the invocation names `status`
in its `subjects`, is not switched off with `UPHOLD_ALLOW`, and has a scope that
holds; a rule with no `subjects` list does not count.

**A read that fails is exit `2`.** A `gh` that cannot be run or exits non-zero
(no network, no credential, a rate limit, a pull request that does not exist),
an answer that is not JSON or lacks the head commit, the repository, the
status count or a status's context and state, a state outside the four, and
pages that run out before the count the forge gave each refuse the merge with
exit `2`, naming the question and the cause. None of them is read as a
`missing` subject, and none as a pass.

Each door is read only where the table's `match` stands in front of it, so a
table that holds merges to a status names both `pr:merge` and `api:*`. The load
refuses `contexts` beside any other `collect`, `contexts` on a table whose
`match` names neither door, `collect = "head-status"` on a command other than
`gh`, and a context that is blank or carries a placeholder other than
`{repository}`, `{owner}` and `{name}`.

**Limits.** The head commit is read before the merge runs, so a push to the
branch between the read and the merge lands a commit that was not read;
`--match-head-commit <sha>` on `gh pr merge`, given the commit the shim
reports, closes that window on the forge's side.
A merge through `gh api graphql` (`mergePullRequest`), the web interface,
another client, or the real `gh` run by its full path is not read. A commit's
check runs (the Checks API) are not commit statuses and are not read.

### A ruling's citations

A design question is answered from the records a repository adopts (`[decide]`
in its policy), and the answer cites each record it used by a link to the
record's file, with no revision and no line, and the item quoted:

```text
## Questions for the ruling

1. **Edit without a label.** (a) or (b)?
   Standard: none -- which forge call carries a label is this tool's choice
   Answered: (a). [unix-composability review_questions](https://github.com/HackingGate/uphold/blob/HEAD/principles/unix-composability.toml) "Can a script or an agent do everything a person at a terminal can"
```

The quote identifies the item by its exact text, as a
[W3C Web Annotation TextQuoteSelector](https://www.w3.org/TR/annotation-model/#text-quote-selector)'s
`exact` does, not by its position, and which catalog it is read in is the pin
the hook configuration already states. A bump that only moves an item, or
changes other items, needs no edit to the bodies that cite it. The link text
may name the field for a reader; it is not read.

`ruling-citations-resolve`, in `published-text`, reads every body `gh`
publishes. An answer is a line opening `Answered:`, optionally as a list item,
outside a code fence, either under a heading whose title contains "question"
and before the next heading at that level or above, or in a
[MADR 4.0](https://adr.github.io/madr/) record's decision: from its
`Considered Options` heading through the `Decision Outcome` heading at the
same level after it, up to the next heading at that level or above. A MADR
record holds one decision, so that span is one question, and its answer sits
under `Decision Outcome`. Each link on it to
`principles/<id>.toml` -- a URL, a Markdown link target, or a bare path with a
`#` fragment -- is refused, exit `1`, when it is not
`https://github.com/HackingGate/uphold/blob/HEAD/principles/<id>.toml`. A link
at a revision or a line, the form earlier releases wrote, is refused as a copy of the
pin, and the message names the link to write. It is refused as well when the
catalog has no record `<id>`, and when the first double-quoted text after the
link, before the next one, is missing or is in no string the record's TOML
holds, as parsed. That last refusal means the text the answer rested on
changed: the question is re-ruled before the body is published again. Every
failing citation is listed under the question that holds it, named by the
nearest heading above the answer, or by its line where the section has none.
Requirement ids the answer changes in a declared specification
(`[decide.specification]`) follow the last record quote, in backticks, and are
not citations this rule reads.

The labels are not read: a body with an `Answered:` line is checked whatever
the issue is labelled, so `gh issue edit`, which does not say, is judged like
`gh issue create`, and no forge is asked. A body with no answer passes without
a pin being read, and so does an answer that links no record.

The catalog checked against is the one compiled into the running binary, which
is the catalog at `v<its version>`. Every revision a `.pre-commit-config.yaml`
or lefthook `remotes:` entry here pins for this repository must be that one; a
pin at any other revision, a branch or a commit included, is exit `2`, and so
is a citation where nothing here pins uphold: whether it resolves cannot be
read, and the cure is to run the uphold the repository pins.

### A design question's standard

A ruling picks among the options a question offers, so a question that names
no standard leaves the ruler to find the one its parts follow, and options
none of which conform are ruled on as though one did. The framer names it, on
one line under the question:

```text
## Questions

### Q1. One grant per row

Standard: role-based access control, [ANSI/INCITS 359-2012](https://csrc.nist.gov/projects/role-based-access-control)

- (a) ...
```

or `Standard: none -- <why none fits>`.

`questions-name-a-standard`, in `published-text`, reads every body `gh`
publishes, from the same sections as `ruling-citations-resolve`. A MADR 4.0
record's decision is one question, opened at its `Considered Options` heading,
and its `Standard:` line sits with the options. In a questions section,
where the section has sub-headings, each one at the shallowest level among them
opens a question. Where it has none, each top-level ordered-list item opens
one, and so does each top-level bullet item or paragraph whose text opens
`Q<n>` (bold or not), so option bullets such as `- (a)` are not questions. A
question runs to the next one or to the end of the section; text before the
first is in none. Each question is refused, exit `1`, unless a line in it,
outside code and with at most one list marker taken off, opens `Standard:` and
the rest of that line carries an `http` or `https` URL, inline or written out,
or is `none --` followed by a reason. Every failing question is listed, by its
line and its opening text.

The labels are not read, as for `ruling-citations-resolve`: a body is judged
on its text whatever the issue is labelled, and only the text being published
is judged. The whole body is judged, so an issue filed before a repository
pinned this rule passes until it is next edited, and that edit is refused
until each of its questions carries the line. A section that holds text and no
question in any of those shapes, such as a bullet that does not open `Q<n>`,
is not judged: the rule names the section count on stderr, says it judged
nothing in them, and lets the command run, and its record for the invocation
is a pass, because it found nothing to refuse in what it could read. This is
one rule standing down on part of a body, not one of the
[stand-downs](#the-stand-downs) of the seam, and the other rules still ran. A
section with nothing in it holds nothing to judge. Whether the standard named is the right one is the
ruler's question, not this rule's; `citations-linked` checks that a numbered
standard's link is to that standard. `UPHOLD_ALLOW=questions-name-a-standard`
stands the rule down for one invocation.

### Citations of standards and identifiers

A body that says `RFC 9110 §10.2.3` asks its reader to find the section. A
link to the whole RFC, or to another section, looks the same as the right one
until it is followed. `citations-linked`, in `published-text`, reads every body
`gh` publishes, the text a tool call carries at `uphold hook`, and the text
given to `uphold guard --text` (not `uphold scan --text`, which runs no guard),
and refuses, exit `1`, a citation with no link, a citation whose link is not
one of its family's links to that document, and a cited section whose link
does not name that section. Every failing citation is listed with the links it
should have.

The families are a closed table compiled into the binary. Each row is held to
the strongest check its links allow:

| Family | Recognized as | Links | Section |
|---|---|---|---|
| RFC | `RFC <n>` or `RFC<n>`, optionally followed by `§<s>`, `Section <s>` or `Appendix <X>` | `https://www.rfc-editor.org/rfc/rfc<n>.html`, `https://datatracker.ietf.org/doc/html/rfc<n>` | `#section-<s>`, `#appendix-<X>` |
| Internet-Draft | `draft-<name>-<nn>`, with the same locators | `https://datatracker.ietf.org/doc/html/draft-<name>-<nn>` | `#section-<s>`, `#appendix-<X>` |
| BCP, STD | `BCP <n>`, `STD <n>` | `https://www.rfc-editor.org/info/bcp<n>`, `…/info/std<n>` | — |
| CVE | `CVE-<yyyy>-<n>` | `https://www.cve.org/CVERecord?id=<id>`, `https://nvd.nist.gov/vuln/detail/<id>` | — |
| CWE | `CWE-<n>` | `https://cwe.mitre.org/data/definitions/<n>.html` | — |
| GHSA | `GHSA-xxxx-xxxx-xxxx` | `https://github.com/advisories/<id>`, `https://github.com/<owner>/<repo>/security/advisories/<id>` | — |
| DOI | `doi:<doi>`, or a bare `10.<registrant>/<suffix>` | `https://doi.org/<doi>`, compared without regard to case | — |
| arXiv | `arXiv:<id>`, optionally with a version | `https://arxiv.org/abs/<id>`, `https://arxiv.org/pdf/<id>` | — |
| WCAG 2.1, 2.2 | `WCAG <v> SC <a>.<b>.<c>`, or `success criterion` | `https://www.w3.org/TR/WCAG<vv>/`, or the dated `https://www.w3.org/TR/<yyyy>/REC-WCAG<vv>-<date>/` | begins `#x<a>-<b>-<c>-` |
| PEP | `PEP <n>`, optionally followed by `§<name>` or `Section <name>` | `https://peps.python.org/pep-<nnnn>/` | any, when a section is cited |
| Unicode | `UAX #<n>`, `UTS #<n>`, with the same locators | `https://www.unicode.org/reports/tr<n>/`, or a dated `…/tr<n>/tr<n>-<rev>.html` | any, when a section is cited |
| ISO, ISO/IEC | `ISO <n>`, `ISO/IEC <n>`, with optional `-<part>` and `:<year>` | any page under `https://www.iso.org/standard/` | — |
| IEEE | `IEEE <n>`, `IEEE Std <n>`, with optional `-<year>` | any page under `https://standards.ieee.org/` or `https://ieeexplore.ieee.org/document/` | — |

A section cited is matched by its anchor as far as the number gives it, so no
link is fetched and no forge is asked. An RFC or draft section's anchor is the
number, and a fragment naming a paragraph of it, `#section-10.2.3-1`, is in
it. A WCAG success criterion's anchor begins with its number and goes on with
its name, so the prefix is checked; the unnumbered `#contrast-minimum` the same
page also carries is refused, because nothing ties that name to the number. A
PEP's or a Unicode report's anchors are names, so a cited section asks only
that the link name one. The version a WCAG citation states must be the one
linked; an undated link to it is accepted, as an undated PEP or Unicode link
is. WCAG 2.0 is not in the table: its pages name a success criterion's anchor
without its number. An ISO or IEEE link is held to the catalogue's host and
path and no further: the catalogue numbers its pages itself (ISO 8601-1:2019
is `/standard/70907.html`), so which page belongs to which standard cannot be
told from the citation. A section not cited leaves the fragment free. An arXiv citation that states a version must link to that version; one
that does not may link to any. `https://www.rfc-editor.org/rfc/rfc<n>`, with no
`.html`, is not an RFC link here: it answers with a redirect to the RFC's info
page, where a fragment names nothing.

A citation's link is the Markdown link whose text it is, inline or by reference
(`[RFC 9110 §10.2.3][retry]` with `[retry]: https://…`), or else the first
bare URL after it and before the next citation in the same paragraph. An id
inside a URL is the URL's, not a citation of its own, and fenced code,
indented code and inline code are not read.

Not in the table: a family cited only by name ("the HTML spec"), which carries
no id a row could recognize; and families whose section anchors are not yet
confirmed in the rendered page. A repository cannot add a row.
`UPHOLD_ALLOW=citations-linked` stands the rule down for one invocation.

### The stand-downs

Four paths through this seam **run the command with nothing checked, exit `0`,
and say so on stderr**. All are deliberate, all are stated here so the contract
is not folded into "the shim passed it", and a reader who sees `This is not a
pass.` on a terminal is reading one of them.

| what happened | what runs | what is printed |
|---|---|---|
| **two or more options nothing can classify sit before the subcommand**, and the readings disagree about which word it even is | the command | which option, that the subcommand could not be established, and that no checker ran |
| `UPHOLD_ALLOW=all` | the command | that it ran unchecked, every time |
| `unresolved = "run"` and a scope that could not be evaluated | the command | what could not be asked, and that no checker ran |
| `UPHOLD_SHIM_INNER` is set | the command | that it ran unchecked, and by which marker, every time |

The first is bounded on purpose. **One** unclassifiable option is not a doubt —
the two readings are then the whole space, both are asked, and both missing is a
conclusion. That case is silent, because a warning there would fire on most
ordinary git invocations, and a warning printed over every command trains its
reader to ignore the one where the doubt is real.

The second is asked **before** the policy is read, which is what makes it the
way out of a policy file that will not parse — see [when the policy itself will
not load](#when-the-policy-itself-will-not-load). An empty `UPHOLD_ALLOW=`
switches nothing off, and `UPHOLD_ALLOW=<rule-id>` stands one rule down rather
than the seam.

The fourth keeps uphold from shimming its own probes. A `public-target` scope asks whether the destination is public, and
where this repository has not declared its own `visibility` — or where the
command named a destination, which a declaration does not speak for — it asks
by running `gh api repos/<owner>/<repo> --jq .visibility`; a `git-remote` target
asks by running `git remote get-url origin`, which is how an unnamed destination
is resolved in the first place and so runs either way. PATH answers
`gh` and `git` with the shim, so **every question this tool asks on the way to a
verdict is a command it stands in front of**. A `match` entry that covers a
probe turns it into an unbounded process loop: with `api:*` listed, the
visibility probe matched itself. A bodyless `GET` is exempt from `api:*`, and
the marker below guards the general case, since any `match` entry, or a binary
and a policy that disagree about which entries exist, can reopen it.

So uphold sets `UPHOLD_SHIM_INNER=<depth>` on every `git`, `gh` and `glab` it
spawns for its own probes, and a shim that sees it resolves the real command —
walking PATH past its own file, the same walk the final exec does — and hands
over without judging.

It is **not a bypass**, and the reason is not that it is hidden. It is set only
by uphold's own processes, on the children they spawn for their own questions,
and never on the exec that runs the command a person typed — so a `git push`
that fires a hook that re-enters this tool arrives unmarked and is checked.
Exported by hand it is `UPHOLD_ALLOW=all` under another name, it buys nothing
that one does not, and it is printed on stderr exactly the way that one is,
every time, so a habit of it is visible in a shell history and in a CI log.
Every probe uphold makes reads its child with `output()`, which captures that
line, so the notice a person sees on a terminal is one they set themselves.

The value is a depth rather than a flag, and past `2` the seam refuses with exit
`2` and names the loop instead of running anything. Nothing legitimate goes that
deep — a shim probes, the probe execs the real command, and the real command
does not probe — so a marker deeper than that is a chain calling itself, and
the seam does not publish.

Everything else this seam cannot establish is exit `2` and no command at all: a
non-UTF-8 argument on a matched invocation, a body file that is not there, an
alias that is a shell command, refspecs two readings disagree about, a
destination `prevent-unowned-target` could not resolve, an installation token
whose owner `prevent-actor-mismatch` could not establish, a write to a host
other than github.com under that rule, a scope that could not be evaluated
under the default `unresolved = "refuse"`, a `current_exe()` the editor re-entry
cannot be installed from, and a `UPHOLD_SHIM_INNER` deeper than `2`.

### The checker contract

```toml
[rule.no-published-host-identity]
exec = "uphold scan --text -"
message = "use neutral placeholders"
command.before = ["gh", "glab", "git push"]
```

Any executable: the subject on stdin, its kind in `UPHOLD_KIND`, **0** to
pass, **1** to refuse, **2** to say it could not look. Exit 2 is the third
answer and is never folded into either of the others.

**A checker need not be asked about text at all.** A shim resolves two things
from an invocation: the **subjects** it is about to publish, and the
**destination** it was told to publish them to. Those are two questions, and a
checker answers one of them. Every kind above judges a subject; a rule whose
built-in is `prevent-unowned-target` judges the destination. `published-text`
carries one, so a repository that inherits the set and declares its `gh` table
has it already; written out, it is:

```toml
[rule.unowned-forge-target]
builtin = "prevent-unowned-target"
owner_required = true
command.before = ["gh"]
command.scope = "always"
```

A repository whose tables also stand in front of `glab` shadows the id with the
same built-in and `command.before = ["gh", "glab"]` — the set's `commands`
ceiling admits `gh` and `git push` and nothing wider, and the override is the
documented one: same id, same check, a wider reach said in the one file that
can say it.

A destination is a property of the **invocation** and not of any subject it
carries, so a target-judging checker is consulted **once per invocation**,
outside the per-subject loop, and even where the invocation collected no
subject at all: `gh issue create --repo other-owner/their-repo` with an empty
body still publishes somewhere. Without it, clean text sent to somebody else's
`--repo` would pass every subject checker.

It is the same decision `prevent-public-push` makes at `pre-push`, and it is
**the same rule body** — one predicate, reached from both seams, so a push and a
`gh` invocation cannot come to different conclusions about the same owner. The
parameters are the ones in that guard's row: `owner`, `owner_required`,
`allowed_owners`, `allowed_repos`.

`command.scope = "always"` is the scope to write here, and `public-target` is
wrong for two reasons. It stands the rule down exactly where the forge lookup
failed, which is the invocation that most needs asking about; and whether a
destination is *yours* is a fact about the destination, not about its
visibility — a private repository belonging to somebody else is still not yours.
The resolution costs no round trip either way: the destination is read off
`--repo`/`-R` or off the remote, and no forge is asked.

**A destination that could not be resolved is exit `2`.** No `--repo` on the
command line and no remote to read one off is a could-not-look, not a pass —
`explicit-unknown`, the same reading the editor pass and a non-UTF-8 argv take.

**A checker must read stdin to the end.** One that exits 0 having consumed part
of a long subject — a bare `grep -q`, a `head -c` — is answering about text it
did not finish reading, so the short write is exit `2` rather than a pass.
A refusal after a short read still stands as a refusal: the checker saw enough
to say no. Both shipped checkers (`uphold guard --text -`, `uphold scan --text
-`) read to EOF.

**`before` is what the checker is asked about, and nothing else.** The match is
the command, then its subcommand words in order — `"gh pr create"` catches
`gh -R acme/x pr create`, because where a release puts its flags is not
something a reader should have to track.

**The editor is a checkpoint, not a blind spot.** No body on the command line,
no `--web`, and a command about to open an editor is the case where the text has
not been written yet at the moment the shim runs — so there is nothing in argv
to hand a checker. The shim sets the command's own editor variable
(`editor_env`, above) to itself: the command opens *this binary* as the editor,
the binary runs the real editor, reads the file back when it closes, and
consults the same checkers over what was actually typed. A refusal exits 1,
which is what makes `gh` or `glab` abandon the publication; an editor that
itself fails is exit `2`, not a pass.

The shim says the editor is the checkpoint only where the verb's `editor`
says one opens. `gh pr close` opens none, so nothing is said. `gh pr merge` on a
terminal with no method flag stands the shim in as the editor even with
`--body` given, and says the checkpoint holds *if* the prompt opens an editor.
`gh pr merge --squash`, `gh pr merge --auto`, or any `gh pr merge` without a
terminal, opens none, and GitHub composes whatever part of the merge message
was not given — the subject from the pull-request title, the body from its
description or its commit list, as the repository's merge settings say. Under
`--squash` or `--merge` the shim asks GitHub what it would compose — `gh pr
view --json id`, then the `viewerMergeHeadlineText` and `viewerMergeBodyText`
GraphQL fields, the same text `gh` seeds its own "Edit commit message" with —
and judges the subject as a title and the body as prose, saying on stderr
that it did. Only the part nobody gave is asked for: `--subject` and `--body`
together ask nothing. A forge that cannot be asked is exit `2` and the merge
does not run; a composed message is never a silent pass. So is an option on
`gh pr merge` the shim does not know, where the message has to be fetched,
because which pull request and which method it names cannot then be read. `--rebase` writes no
message of GitHub's, and `--auto` with no method names no merge to ask about,
so for those the shim prints one line saying the message was not checked.
`--auto --squash` is judged on what GitHub would compose now; the merge itself
happens later. A `--subject ""` counts as not given, because `gh` sends no
headline for an empty subject and GitHub composes it; a `--body ""` is the
body, because `gh` sends a body whenever the flag is given, empty or not. `gh pr merge --help`
and `gh pr merge --disable-auto` merge nothing, so neither is said.

**A `glab` note given no message is read off stdin.** `glab mr note`, `glab
mr note create|update` and `glab mr note draft create|update` take the note
from stdin where no `-m`/`--message` holds anything but white space and stdin
is not a terminal, and open the editor where it is one. The shim does the same:
off a terminal it reads stdin as the note, judges it, and hands the same bytes
to the command; on a terminal it stands in as the editor. A blank `-m` counts
as no message there, as each verb trims it. `--attach` keeps the note off
stdin on the verbs that take it, and so does a `--resolve` or `--unresolve` of
a thread other than `0` on `glab mr note`, which then writes no note. Stdin
that is not UTF-8 is exit `2`.

The re-entry is routed by a WORD on the command line. The editor variable is set
to `<this binary> shim --as-editor <command>`, and `--as-editor` is what tells
the re-entered process that it is the editor. Two environment variables carry
the data it then needs, both set by the shim on the command it execs:
`UPHOLD_SHIM_EDITOR_REAL` (the user's actual editor command line) and
`UPHOLD_SHIM_EDITOR_ARGV` (the original argv words, quoted as a shell would
quote them). The editor pass splits the words back exactly and reads them the
way the argv pass did: they decide which `command.before` rules apply, and a
target flag among them decides which repository the forge is asked about. A
value that does not split back is refused with exit 2 before the editor opens,
rather than read as no words at all. Neither variable routes anything, so a
process that inherits them does nothing with them.

Routing an editor re-entry through the environment would be a defect: an
environment is inherited by every descendant, and the
descendants of the editor pass include the `git` its own checkers run — which,
after the install above, *is this binary* under a link. A child that reads such
a marker takes itself for somebody's editor, opens the user's editor on whatever
its last argument happens to be, consults the same checkers, runs `git`, and
recurses without bound. A process is the editor because it was invoked as one,
and only argv can say that.

For the same reason the shim will not hand off to a link that lands on another
`uphold`: two copies on `PATH` — a `cargo install` beside a packaged one, a
release binary beside a build under test — are two different files, so each one
reads the other as "the real `git`" and execs it back.

A third file the walk can meet is **another tool's shim** that resolves the
command the same way, by walking `PATH`. mise installs a link named for every
tool it knows (`~/.local/share/mise/shims/gh` points at `mise` whether or not
any mise tool provides `gh`) and walks `PATH` skipping only its own directory.
With that directory ahead of the uphold shim's, each hands the command to the
other, and every arrival is a fresh invocation rather than an uphold probe, so
`UPHOLD_SHIM_INNER` is never set: the checks and the alias probe repeat without
bound.

So the exec of the real command is marked too. `UPHOLD_SHIM_HANDED` names the
shim's own pid, the command's name, and the file identities the walk has handed
that command to. An exec keeps the pid, so the shim, the foreign shim and the
shim again are one process, and a `gh` that arrives carrying its own pid under
its own name is the hand-off having come back around: it is not checked a
second time — the editor variable this process installed would now name itself
— and the walk it makes steps past every file the marker lists. That pass
prints one line on stderr with the path it stepped past, since it runs the
command without checking it again, unless the shim is sure it would check
nothing in the invocation (`gh pr list`): a line on every such call read as the
error behind a run that printed nothing else. A reading that could not find the
subcommand is not sure, nor is a policy or alias that could not be read, nor a
pass that also carries `UPHOLD_SHIM_INNER` (uphold reads its own probe's
stderr, so the line is shown to nobody there). A walk that steps past a file and then finds no
command prints the path either way, because that line explains the failure.
The marker is believed only where that walk meets a file it lists
before any other candidate: `$$` before an `exec` is the pid the shim will run
under, so a caller can write the marker, and one that lists nothing the walk
steps past is judged like any other invocation. What the marker proves is
bounded by who can write an environment: a caller that also lists the identity
of the file the walk meets first (`stat` gives it) is believed, and the command
runs unchecked -- but never silently where the shim would have checked it,
because stepping past that file on such an invocation prints its path on
stderr every time. Nothing a PATH shim reads can do better against
a caller running as the same user, which can as well run the real binary by
its absolute path. A hook that the real command
runs, which runs `gh` again, is a fork
and arrives under a pid of its own, so it is judged like any other invocation;
the name is part of the key because a wrapper exec'd as `gh` that turns around
and execs `git` keeps the pid, and that `git` has not been checked. The alias
probe is marked `UPHOLD_SHIM_INNER` like every other probe, although it is run
by the path the walk resolved rather than by name, because that path can be the
foreign shim and the foreign shim resolves the name again. Nothing is named:
the loop is detected rather than the manager, and the next shim manager needs
no entry here.

Where `current_exe()` cannot be resolved there is nothing to install as the
editor, and the invocation is refused with exit `2` rather than warning and
continuing. The body does not exist yet, so it cannot be checked now, and after
the hand-off there is no process left here to check it later. The text would be published
unexamined by the one path the editor re-entry exists to close. This is the only
place the shim refuses without having read anything, and `explicit-unknown` is
why: an unobserved property must not resolve to success.

### When the policy itself will not load

A policy that exists and cannot be read is fatal for every command the shim
stands in front of, because the declaration that could not be read might have
been the one standing in front of *this* invocation. The `git checkout` that
would restore the file is itself a shimmed command, so the way out is:

```sh
UPHOLD_ALLOW=all git checkout policy/principles.toml
```

`UPHOLD_ALLOW=all` is asked **before** the policy is read, so it works when
nothing else does. It is not a pass — the shim says on stderr that the command
ran unchecked, every time, so a bypass that becomes habit is visible in a shell
history and in a CI log. An empty `UPHOLD_ALLOW=` switches nothing off.

## `uphold hook` — the caller that spawns no process

```sh
uphold hook claude-code   # the pending call arrives as JSON on stdin
uphold hook codex         # Codex uses the same PreToolUse protocol
```

The shim decides by `argv[0]`, which works for exactly as long as publishing
means running a command. An agent reaching a forge through an MCP server sends
the body over HTTPS from inside its own process. There is no command to link a
name in front of, so `prevent-ai-author`, the `private-names` guards and the
`credentials` rules read nothing — not because any was disabled, but because all
of them are reached from a seam that needs a process to have been spawned.

`hook` is that seam without the process. The harness hands over the pending call
and reads a verdict back, and the rules it consults are the literal rules, the
text-capable guards, **the `prose_regexp` rules that stand in front of a
command**, and the `regexp` and `require_regexp` rules whose
[`seams`](#seams--which-published-text-seams-run-a-rule) names `hook` — the same
dispatches `scan --text` and `guard --text` reach, through the same functions.
A refused rule is reported with its `message`, as at every other seam: the reader
here is the agent that made the call, and the message is what tells it what to do
instead. A prose rule naming `gh` is asked here for the reason it is
asked at `commit-msg`: this seam is what an agent uses *instead of* `gh`, so a
sentence shape refused when a person publishes it and allowed when an agent
publishes it would be the same rule with two answers. A prose rule that names no
command is left out, as it is at every `--text` seam — it is scoped by `files.*`
to particular paths, and a tool call has none.

**Known limit: a commit message under `message`.** The GitHub MCP server's
`create_or_update_file`, `push_files` and `delete_file` take the commit message
under `message`, and its first line becomes a commit subject no local
`commit-msg` hook sees. This seam reads that string as prose, so a lookalike
letter in it passes while a character that draws nothing is refused. `message`
is too generic a key to read as a subject: many tools carry an unrelated
`message`, and telling them apart would take a table of tools, which is the
list this seam declines to keep. A pushed range checked with `uphold guard`
still reads the subject after the fact.

### Configuring it

For Claude Code, enable the `uphold` plugin. This repository is its
marketplace, and the tag you add it at is the release you get:

```text
/plugin marketplace add HackingGate/uphold@<tag>
/plugin install uphold@uphold
```

A repository enables it for every collaborator in `.claude/settings.json`. The
plugin's source is a path inside the marketplace, so a collaborator who trusts
the folder needs no install of their own:

```jsonc
// .claude/settings.json
{
  "extraKnownMarketplaces": {
    "uphold": {"source": {"source": "github", "repo": "HackingGate/uphold", "ref": "<tag>"}}
  },
  "enabledPlugins": {"uphold@uphold": true}
}
```

The plugin's `hooks/hooks.json` holds four entries, each running
`uphold hook claude-code`:

| event | matcher | options |
|---|---|---|
| `PreToolUse` | `mcp__github__.*` | `onFailure: "block"` |
| `PreToolUse` | `^(Bash\|WebFetch\|WebSearch)$` | `onFailure: "block"` |
| `SessionStart` | | `async: true` |
| `Stop` | | `timeout: 900`, `onFailure: "block"` |

`onFailure: "block"` makes a hook that cannot start (`uphold` not on `PATH`,
exit 127) refuse the call or the turn's end; without it Claude Code treats the
failure as non-blocking and proceeds. It needs Claude Code v2.1.295 or later.
Claude Code runs a plugin's hook separately from an identical one in a settings
file, so a hook block pasted beside the enabled plugin runs every hook twice:
remove it. A cloud session does not add marketplaces from a repository's
`extraKnownMarketplaces`, so the plugin does not reach one through project
settings.

### Shell and web tools

The `Bash`, `WebFetch` and `WebSearch` entry reaches the same judgment as every
other call, through a compiled-in `[[hook]]` table that says these calls
publish nothing to a forge:

```toml
[[hook]]
tools = '^(Bash|WebFetch|WebSearch)$'
publishes = false
```

So they are judged by the rules that mean the same against any text: the
literal rules, and the pattern rules a policy writes for `seams = ["hook"]`. The
commands of a `Bash` call are also asked the rules about a command line: see
[`argv_subject`](#judging-the-command-line-itself-argv_subject).
A shell command runs on this machine, so the rules reading `running-os-identity`,
`running-os-metadata` or `running-default-route` are recorded as out of scope
for a `Bash` call: a `cd` into the home directory is not a disclosure. They
judge `WebFetch` and `WebSearch`, whose text goes to another host. Text a `gh`
command publishes is judged at its shim, with or without a policy in reach; a
`curl` that posts the home path is not refused. A repository that wants every
`Bash` call judged as a publication writes its own `[[hook]]` table with `tools = '^Bash$'`.
The guards and the prose rules are about a publication and are recorded as out
of scope, so a private repository's name in a `cd` and an authorship marker in
a drafted commit message are not refused here. They are refused when the text
is published, at the shim or the forge's hook.

Two literal rules run wherever the call is made, policy or none:
`no-running-os-identity-metadata`, except on a `Bash` call, and at this seam only `no-running-user-email`,
which reads `running-user-email`. The second refuses the running user's own
address. It does not refuse every email-shaped string: an SSH remote, a package
pin and an image digest look like addresses and identify nobody. A refusal and
its `--junit` record name the rule and where the address was configured, never
the address or the line it was on. Each string the call carries, except a
title or commit subject, is also read through up to four layers of
percent-encoding (RFC 3986 section 2.1), so `owner%40example.test` and
`owner%2540example.test` are found.

A repository changes either end in policy. Declaring a rule that reads
`running-user-email` replaces the fallback, and like every `forbidden_literals`
rule it needs `files.*` and is then a content rule `uphold scan` runs over
those files too: scope it to where the address must never appear, since a
maintainer field or a `SECURITY.md` contact carries it on purpose.

```toml
# The address in tool calls, in the docs tree, and nowhere else in the tree;
# a shared role address the user also sends as is exempt.
[rule.no-running-user-email]
message = "Leave the address out."
forbidden_literals = "running-user-email"
ignore_literals = ["security@example.test"]
files.include = ["docs"]

# Every address, whoever's, in a tool call.
[rule.no-address-in-tool-calls]
message = "Leave addresses out."
regexp = '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'
seams = ["hook"]
command.before = ["gh"]
command.scope = "always"
```

Both rules, and the user-email fallback, also judge the GitHub MCP server's
calls, which are the hook seam too. The shim and `--text` seams do not get the
fallback: a `Signed-off-by` trailer at `commit-msg` is the author's decision. A
repository that wants it there declares the rule.

The check reads the arguments the harness supplies. It cannot see headers an
HTTP client adds after the hook, shell concatenation, the contents of a script
or an uploaded file, environment variables, or tools that never call a local
hook. A pass is not an attestation about the request that is eventually sent.
The Codex plugin's matcher is `^(Bash|mcp__.*)$`, so its shell tool is sent here
too.

### Installing the Codex plugin

For [Codex](https://developers.openai.com/codex/), this repository publishes
`.agents/plugins/marketplace.json`, pointing to `plugins/codex`. Add the
marketplace at the same release tag as the installed binary:

```sh
codex plugin marketplace add HackingGate/uphold --ref <tag>
```

Install `uphold` from the marketplace in the desktop Plugins Directory.
For this checkout, `.codex/config.toml` enables `uphold@uphold` from the local
marketplace. Discovery and enablement do not grant hook trust: review the
current definitions with `/hooks`, and trust the project too. See
[plugin distribution](https://developers.openai.com/plugins/build/plugins).

The plugin runs `uphold hook codex` at `PreToolUse`, `SessionStart` (asynchronous,
900 seconds), and `Stop` (900 seconds). Its pre-tool matcher is
`^(Bash|mcp__.*)$`, so its shell tool and plugin-prefixed and differently named
MCP servers also reach the policy. The
policy's hook table still distinguishes known reads and destinations; an
unknown tool is checked with an unknown destination. Each command preserves
stdin and stdout and converts a nonzero binary exit, including a missing
binary, to exit 2 with a diagnostic. That blocks a pending tool or continues
a stopped turn under the [hook protocol](https://learn.chatgpt.com/docs/hooks).
This launcher requires a POSIX shell. A host timeout or failure to launch the
shell is outside it; disabled or untrusted hooks do not enforce anything.

Without the plugin, copy `plugins/codex/hooks/hooks.json` to
`.codex/hooks.json` in a consuming repository or `~/.codex/hooks.json` for all
projects. Use the plugin or copied hooks, not both, to avoid duplicate runs.
The copied file includes the baseline and stop gate as well as tool checks.

For a tool-only setup, the same launcher can be declared inline in
`.codex/config.toml` or `~/.codex/config.toml`:

```toml
[[hooks.PreToolUse]]
matcher = "mcp__github__.*"

[[hooks.PreToolUse.hooks]]
type = "command"
command = 'uphold hook codex || { printf "%s\n" "uphold hook codex failed; install uphold on PATH and check the diagnostic above." >&2; exit 2; }'
```

Choose one form per configuration layer: Codex loads matching hooks from both
files when both are present. Use `/hooks` in Codex to review and trust the
hook's current definition. New or changed hooks are skipped until trusted;
project hooks also require a trusted project. `uphold` must be on the PATH
of the hook process. See the [Codex hook documentation](https://learn.chatgpt.com/docs/hooks).

Both harnesses send `tool_name` and `tool_input` and read the same denial
document, so the two names select one shared protocol in uphold. The hook
checks text in the pending arguments; it does not execute the tool or resolve
file paths in its arguments. The inline example matches the GitHub MCP server, whose
reads and destinations the compiled-in `[[hook]]` table below already
describes. Codex hosted tools such as web search do not run these local tool
hooks.

The `.*` is required. A matcher of `mcp__github` holds only exact-match
characters, so it is compared as a string and matches no tool.

The example matcher does not match a GitHub server installed through a
plugin, whose tools are named `mcp__plugin_<plugin>_github__…`: those calls
never reach the hook. The compiled-in `[[hook]]` table below would judge them,
so widening the matcher is the operator's change to make.

**Which calls arrive is the harness's decision; which of them are judged, and
where they publish, is the policy's.** The matcher is one line, often shipped
for every consumer at once, so it cannot say which of a server's tools publish
or where to. A `[[hook]]` table says that, per server, as the next section
describes.
Tool-name rules also run when arguments contain only numbers, booleans, nulls,
or empty containers. Such calls have no argument-text subject; an explicitly
supplied empty string still has one.

The hook does not infer a destination host or repository from arbitrary tool
argument names: a `[[hook]]` table points at them. Destination ownership
(`prevent-unowned-target`) remains a command-adapter check; raw `scan --text`
and `guard --text` input supplies no destination (`guard --text --repo`
names one for scopes and the private-name exemption, not for ownership). A missing required argument
surface is an unread subject and exits `2`, rather than being treated as a
call with no prose.

### Which calls are judged, and where they go: `[[hook]]`

A tool call is judged where the shim would judge the same act made through
`gh`: a call that publishes, under each rule's scope at the repository it
publishes to. A read that names a private repository publishes nothing and
passes. The two facts that takes, which calls publish and where to, are a
`[[hook]]` table:

```toml
[[hook]]
tools = '^mcp__(plugin_[a-z0-9_-]+_)?github__'      # searched in tool_name
skip = ["get_file_contents", "issue_read"]   # reads, by the name after the tools match
target = "forge-repo"      # the call names a repository; "none" (the default) if not
forge = "github"           # the forge asked about it; github.com is the only one
owner = "/owner"           # JSON pointers (RFC 6901) into tool_input, not ""
repo = "/repo"
shim = "gh"                # take scope and unresolved from this [[shim]] table
# or, instead of shim:
# scope = "public-target"  # as on [[shim]]; "always" where neither is written
# unresolved = "refuse"    # as on [[shim]]; "run" is the opt-out
# or, for a call that publishes to no forge, with none of the above:
# publishes = false        # judged by literal rules and seams = ["hook"] patterns only
```

That table is compiled in, from
[`policy/hook.default.toml`](../policy/hook.default.toml), and read after a
repository's own: the first table whose `tools` matches speaks for the call,
so a repository overrides it by writing a table naming the same tools. It
skips the reads `github/github-mcp-server` v2.0.3 ships, each by name. `skip`
takes names and not patterns: a tool not listed is judged whatever its name
looks like, so a write the server adds later is checked the day it ships.

The compiled-in table describes the GitHub MCP server at its default host,
github.com. The server's host is its own configuration (`--gh-host` or
`GITHUB_HOST`), which no tool call carries, so a repository whose server
publishes to GitHub Enterprise writes its own table for those tools: no
destination, and `scope = "public-target"`. Every check that needs the
destination is then unresolved and refused, or let through under `unresolved =
"run"`, rather than asked of a github.com repository that shares the name.

- **A call whose name, after where `tools` matched it, is in `skip`**
  publishes no text: only a rule that refuses a tool by its name is asked,
  wherever the call goes. Under `--junit` its record names every other rule as
  skipped, out of scope, so a read is not mistaken for a call the hook never
  saw. A name that only ends in a listed one is judged in full.
- **A judged call** has its destination read at `owner` and `repo` and asked
  of `forge`, once per call. `forge = "github"` is github.com, and is asked
  of github.com whatever `GH_HOST` names: that is this machine's `gh`
  setting, not the destination's. A rule with a `command` section is judged under
  its own `command.scope`, else the table's scope; with `shim = "gh"` that is
  the repository's own `[[shim]]` for `gh`, so the two seams cannot disagree
  about one act. A `public-target` scope at a private destination stands the
  rule down, as at the shim. The destination's own name is exempt from
  `no-private-repo-names`, as at the shim.
- **A rule with no `command` section** — a git-hook guard reached as a text
  guard, a literal rule — has no scope a table speaks for, and runs as it
  always has. So `no-private-repo-names` from `private-names` still refuses a
  private name bound for a private repository, at the hook and through `gh`
  alike, because it judges against this repository's declared visibility.
- **A judged call without its destination** — no string at `owner` or `repo`,
  or one that is not a repository name (one path segment each) — and **a call no table names** are
  unresolved for every rule whose scope needs a destination. `unresolved`
  decides: `refuse` (the default, and the only answer for a call no table
  names) exits `2` before the call is made; `run` lets it through with those
  rules stood down and says on stderr that this is not a pass. A server whose
  calls should be judged as before, every rule in scope, gets a table naming
  its tools and nothing else, since `scope` defaults to `always`.

The load refuses a table whose `tools` is not a regular expression, a `skip`
entry that is not a tool's name, an `owner` or `repo` that is not a JSON
pointer — or is the empty one, which RFC 6901 allows for the whole document
but which names an object and never an owner here — a `target = "forge-repo"` without all of `forge`, `owner` and
`repo` (or those without the target), `target = "git-remote"` (a tool call has
no remote), `scope =
"public-registry"`, `shim` beside `scope` or `unresolved`, a `shim` naming a
command no `[[shim]]` in the repository stands in front of, and `unresolved`
where no scope its calls reach can fail to answer. `forge` is `github` alone:
a GitLab project is on whichever instance its server publishes to, no field
names that host, and `glab` asked without one answers for the instance it is
configured for. A table in an
`inherit.paths` file is refused, as a shim there is. A rule the hook judges with `command.scope = "public-registry"` loads, since
the scope is right at the shim, but that scope reads an npm command line, which
no tool call has: at the hook it is unresolved, and the refusal names the rule.
A pattern or prose rule takes `seams = ["shim"]` to stay off the hook.
`publishes = false` beside `skip`, `target`, `forge`, `owner`, `repo`, `shim`,
`scope` or `unresolved` is refused: those say where a publication goes, and
the table says there is none. See [Shell and web tools](#shell-and-web-tools).

### What runs where there is no policy

Every other seam requires a policy and exits `2` without one, because a git hook
runs in the repository whose policy applies by construction. A tool call does
not: it is made from wherever the session was started, which is frequently a
workspace superproject whose policy is deliberately not borrowed, a scratch
directory, or a checkout with no `policy/` at all. **Could-not-look is the
ordinary case at this seam rather than the edge**, and the choice of what it
means is load-bearing:

- refusing on it blocks routine work from every non-policy directory, and
  `psychological-acceptability` says what happens next — the cheapest response is
  deleting the matcher, and the seam's real coverage goes to zero
- passing silently reports an unknown as a pass, which `explicit-unknown` refuses

So the halves are split by what each needs. The **host-identity rules run
anyway**, except on a [shell command](#shell-and-web-tools), carrying the
fallback `scan --text` documents for this case, because a
seam that stood down here would be absent in exactly the places nobody thought
to configure it. The **guards and the prose rules do not run** — both are
declarations, and there is no file declaring them — and their absence is printed
to stderr: partial coverage, said out loud, rather than a pass.

### The exit code is the harness's, not uphold's

Everywhere else in this binary `1` is refused and `2` is could-not-look. Here the
harness owns the protocol. Claude Code and Codex read a refusal out of a JSON
document on stdout at exit `0`. Exit `1` means a failure *of the hook* rather
than a verdict *on the call*, so using it to mean refused would let the body
through with a complaint attached. The refusal travels in the document:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",
 "permissionDecisionReason":"uphold refused what mcp__github__create_pull_request ..."}}
```

It is printed to stderr as well, so a person running `uphold hook` by hand reads
the report rather than a line of JSON. `2` keeps its meaning for the things
that are uphold's own: a harness name the binary does not describe, an event that
is not JSON, an event carrying nothing at all where the subject pointer says it
should be, and a policy that does not load. None was examined, and none is
reported as allowed. The policy is loaded before the subject is read, so a broken
one is `2` on every call, including one carrying no strings; no policy found is
not a broken one, and loads as empty.

Codex also treats exit `2` with a reason on stderr as blocking the pending
call, so uphold's could-not-look failures block there as well.

That third one is the case that does not announce itself. The JSON parses, the
run exits, and what the call was about to send was never read — which is what a
harness renaming its field looks like from here. **Absent is not empty.** A
subject that is present and holds no strings is a call carrying only numbers and
flags: read, and clean. A subject that is a bare string rather than an object is
text, and text is what every rule at this seam judges. The question is whether
the subject was found, never what shape the harness chose for it.

### What it reads out of the call

Every string anywhere under the harness's input pointer, at any depth. Not a
list of field names per tool: a server decides what to call the field holding a
body, a release note or a branch name, and a table of those names is a table
missing the one a new server just added — silently, and in the green direction.

A key decides only which check a string gets. A string whose nearest key is
`title`, `commit_title` or `subject` is judged as a subject, and one under
`squash_commit_message` or `merge_commit_message` as a subject on its first line
and prose below it — the closed list the shim reads `gh api` and `glab api`
fields by, one list and not a copy. It fails the other way from a table of
fields to read: a title key it lacks leaves that string prose, which is how
every string here was judged before the list existed, so a missing key costs one
field its lookalike pass and never costs the seam a string. Every checker other
than the guards still reads the call's strings joined.

### Adding a harness

The shapes are data, one row per harness: a pointer to what the call is called,
a pointer to what it is about to send, the refusal document, where in it the
report goes, and which exit code that harness reads as blocked. A name the table
does not carry is refused and the known ones are listed, because none of those
five values is derivable from a name.

### The end of a turn: `[stop]`

An agent can finish, say it is done, and leave a tree the repository's own gate
refuses; the refusal then arrives at the next commit, often in another session.
Both plugins' `SessionStart` and `Stop` entries for `uphold hook`
(see [configuring it](#configuring-it)) hold the end of a turn to the commands
a repository names:

```toml
# policy/principles.toml
[stop]
run = [["uphold", "check"], ["cargo", "test", "--locked", "--quiet"]]
```

Each entry is one command as argv, run from the repository root with no shell.
A command that needs a pipeline names a script holding it. An entry with no
program is refused at load, and so is `[stop]` in a file read through
`[inherit]`: what a tree has to pass is that repository's own declaration.

`hook_event_name` says which arrived. Every other event, and an event naming
none, is judged as a pending tool call, as above.

- **`SessionStart`** runs every command once and records which failed, under
  the worktree's git dir (`.git/uphold/stop/<session_id>.json`). It prints
  nothing on stdout, because Claude Code adds that to the conversation, and
  `async` keeps the session from waiting for it. Because the agent is already
  working while it runs, the tree is fingerprinted before and after (HEAD, and
  the size and modification time of every changed or untracked path); a
  baseline whose tree moved is discarded, so every red command blocks. A gate
  that writes outside ignored paths therefore never leaves a usable baseline.
  Claude Code fires `SessionStart` again on resume and compaction under the
  same id; the first baseline, finished or not, is kept. A `session_id` outside
  `A-Z a-z 0-9 - _`, or longer than 128, is refused rather than used as a
  file name.
- **`Stop`** runs the commands again. One that fails now and passed at session
  start blocks the turn with `{"decision": "block", "reason": ...}`, where the
  reason names the command and the last 40 lines of its output. One that was
  already failing does not block, and is named in `systemMessage` for the
  person. With no baseline, because `SessionStart` is not configured or the
  id was unusable, every failing command blocks and the reason says so. A
  baseline still being written is waited for, up to 300 seconds from when it
  started (a killed one is not waited on again), so the `Stop` entry's
  `timeout` covers that wait plus one run of the gate.

A turn's end is blocked once. When `stop_hook_active` says this stop follows
a block, a gate still red is named in `systemMessage` and the turn ends: the
reason told the agent to fix it or say it cannot, and blocking an agent that
said so would spend Claude Code's own cap (eight consecutive continuations,
reset by a tool call) on a turn that is over. A command that cannot be started
is exit `2`; at `Stop`
that sends stderr to the agent as the reason, so a broken gate fails closed,
once: on a stop that follows a block it is named in `systemMessage` instead.
With no policy, or no `[stop]`, nothing runs, and stderr says no gate was
checked rather than that one passed. `--junit` is not written for these two
events. The gate judges the session's working directory, so work done in a
separate `git worktree` is checked only if the session runs there.

## `uphold audit --for-publication`

Every guard across every seam conditions on *is the target public **now***. So
content written into a private repository is correctly allowed at write time,
and nothing re-examines that decision when the repository later goes public. A
private→public flip is a **bulk republication event** covering the tree, every
commit message, and every issue and comment at once — and no seam has a trigger
for it.

```sh
uphold audit --for-publication
```

One shot, not a hook. It judges under the visibility the repository is *about
to have*, using the repository's own `no-private-repo-names` rule with that one
field overridden — so what counts as a private name here is what counts
everywhere else.

The names must come from outside the tree, since a public repository cannot hold
the list of what must not be published:

```toml
[rule.no-private-repo-names]
builtin = "no-private-repo-names"
private_owners_file = "xdg:principles/private-owners"
git.hooks = ["commit-msg"]
```

A literal `private_owners` list is right for a repository staying private, and
the audit reports it as a finding for one being published.

What it reads is **every blob reachable** from `HEAD`, from `origin`'s branches
and from the retained pull-request refs — not `HEAD`'s tree. A name committed
and deleted before `HEAD` is served by the forge forever and survives the
default-branch rewrite, so a tree-only audit would miss it. On the
forge side it reads issue and pull-request **titles** as well as bodies, plus
review bodies and review-thread comments, and a listing that comes back at the
request cap is reported as truncated rather than quietly cut short.

Two surfaces survive a history rewrite: `refs/pull/<n>/head`, which is fetched
explicitly and scanned, and comment **edit history**, which no API exposes.

A fetch of `refs/pull/*/head` that brings back nothing is asked about rather
than assumed: `git ls-remote origin 'refs/pull/*/head'` separates "the forge
retains none", which is a fact about a repository that has never opened a pull
request and leaves the run able to exit `0`, from "the fetch matched nothing",
which is a published surface that went unread.

The reachable blobs are read by **one** `git cat-file --batch`, and a run over
more than a couple of thousand objects prints its progress on stderr, so a slow
audit can be told from a hung one.

An object the batch names without content — the ordinary case in a shallow or
partial clone — is reported as a surface this run could not read, and so is exit
`2`. It is not skipped: an object the audit could not open is not an object the
audit found clean.

Each blob is decoded the way the guards decode it: a byte-order mark is
honoured, so a UTF-16 file is searched as the text it holds rather than as
replacement characters. A blob that is neither text nor binary — Latin-1, or a
UTF-16 mark over bytes that do not decode as UTF-16 — is reported as a surface
this run could not read, is left out of the count of surfaces read, and so is
exit `2`. It is still searched for what its bytes spell in ASCII, so a name
written in it is reported too, and that finding makes the exit `1`: a violation
outranks an unread surface, and both are printed. A binary blob is still
searched, where the guards skip it, because a name written into one as plain
bytes is published by the flip all the same.

The edit history is a **standing caveat**, not an unreadable surface. It is true
of every run, on every repository, and nothing about this run could change it —
so it is stated in the body of every report and is *not* counted as something
this run failed to read; counting it would make exit `0` unreachable. Exit `1` for something
found, `2` where a surface this run tried to read could not be read, `0` when
every surface a flip would republish was read and was clean — subject to the
standing caveats, which the clean line says.

## `uphold supply-chain` — four scanners, one check of its own, one verdict

```sh
uphold supply-chain             # what the pushed range changed
uphold supply-chain --base REV  # what REV..HEAD changed
uphold supply-chain --all       # every manifest in the tree
```

Runs four external scanners: **osv-scanner** (known
vulnerabilities and reported-malicious packages), **zizmor** (workflow
security), **cargo-deny** (origin, advisories, bans, licenses) and
**cargo-vet** (has anyone looked at this dependency); one check of its own,
the **git pins** ([below](#git-pins-git-sources-urls-and-paths)); and
gitleaks ([below](#gitleaks-which-owns-secret-shapes)).

**There is no heuristic malware scanner.** Earlier releases ran guarddog for
the window between a malicious release being published and OSV learning of it.
uphold no longer does. That window is closed at install time instead, by the
package manager's own release-age setting, which refuses a version younger than
a chosen number of days (bun's `minimumReleaseAge`, uv's `exclude-newer` with a
relative duration, Dependabot's `cooldown`). A `[[supply_chain.waive]]` row
naming guarddog is read and ignored: the run names each such row on stderr and
is not failed by it, so a policy written earlier keeps working until the row is
deleted.

The scanners come from the host's own toolchain; none is built or fetched
here. A tool that is not on PATH is **could not look**: reported by name, exit
`2` through the same verdict ranking every other command here uses, and never
a refusal or a pass.

Each of the four also has a **version floor**. Several sections read a
scanner's own output to learn that it did not look — cargo-vet's 255 with an empty stdout, cargo-deny's exit 1 over an
unfetched database, zizmor skipping an unparseable workflow — and each reader
was measured against one release. Before a scanner runs it is asked its
version (`--version`; `cargo deny --version` and `cargo vet --version` for the
two cargo subcommands), and the first `major.minor.patch` it prints is
compared with the floor:

| scanner | floor |
|---|---|
| osv-scanner | `2.5.1` |
| zizmor | `1.30.0` |
| cargo-deny | `0.20.2` |
| cargo-vet | `0.10.2` |

A release below its floor is **could not look** for that section, exit `2`,
naming the tool, the version found and the floor. So is a version command that
fails, and one whose answer holds no version this can read: a reader matching
text of an unknown shape is not a pass. The floors live in `src/supply.rs`
beside the readers that depend on them, so raising one is the same diff as
changing the text a reader matches. They are floors, not pins — the host still
supplies the scanners, and newer releases are accepted.

**A floor raised in an uphold release can newly exit `2`** on a host whose
scanner is older than the new floor, with no change to the tree being scanned.
That is intended — the old release is one the new reader was not measured
against — and the release notes name every floor that moved, so a consumer
upgrades the scanner in the same step as uphold.

Per section: `vendor/`, `upstream/`, `target/`, `node_modules/` and `.git/`
are never descended into, because vendored and third-party manifests are out of
scope. cargo-deny runs once per crate or workspace root against the root
`deny.toml` (no `deny.toml`, and the section says so and stands down);
cargo-vet runs only where a `supply-chain/` store exists, because a store
created automatically is a store nobody owns; the git pins check reads each
`uv.lock` through `uv export` and each `package.json` directly (see
[below](#git-pins-git-sources-urls-and-paths)). A
section with nothing to read says so — "no workflows here" and "checked and
clean" must never look the same.

**No scanner writes a lockfile into the tree it scans.** cargo-deny, the
`cargo metadata` below and cargo-vet run with `--locked`, so a lock that is
missing or out of step with its manifest is the tool's refusal rather than a
file resolved and written for the scan. `uv export` runs with `--frozen`: it
reads a `uv.lock` as it is and writes nothing, and whether the lock is in step
with its `pyproject.toml` is uv's question (`uv lock --check`), not the scan's,
which reads only the pinned set. A crate root with no
`Cargo.lock` beside it is asked of the locks that are here before cargo-deny
is pointed at it, by `cargo metadata --locked` of each crate that has one,
nearest enclosing first:

- a **workspace member** of a crate whose lock lists it is run on its own, as
  before, through that lock;
- a **path dependency** that is not a member, such as a vendored
  path-dependency crate without its own lockfile, is not run alone, because
  resolved alone it comes out at versions nobody builds. The versions that
  ship are judged by the run of the crate whose lock pins it, and the line
  says so: `<manifest>: checked through <parent manifest>`. It is counted in
  `N crate(s) checked`;
- **anything else** is not checked, which is could-not-look (exit `2`):
  `NOT CHECKED: <manifest>: no Cargo.lock: cargo-deny would resolve versions
  nobody builds`. Where a lock that might pin it could not be asked, the reason
  names that lock and what cargo said.

The parent is asked through `cargo metadata` rather than read out of its
`Cargo.lock`, because a lock lists a member and a path dependency the same
way, by name and version with no `source`, and only the first may be run.

zizmor is handed the repository's own `zizmor.yml` where one exists, and a
**bundled default** (`ref-pin`) where none does. `--config` is always named
explicitly: zizmor resolves a discovered config relative to a single input path
and finds none when handed several, then silently falls back to its hash-pin
default and reports findings the repository never opted into.

Each scanner's own exit code decides; findings are shown, never re-judged.
The one filter applied is cargo-deny's headline lines, dropping the four
classes that describe `deny.toml` rather than a dependency.

Three hook ids ship it in `.pre-commit-hooks.yaml`. The dependency
sections never run at `pre-commit`, because each reaches the network.
`uphold-supply-chain` at `pre-push` scans the range; `uphold-supply-chain-all`
at `manual` carries `--all`, since one entry cannot vary its arguments by
stage. Pin the first for the push gate and the second for a schedule — only
the full sweep can find an advisory published against a dependency no commit
touched. `uphold-supply-chain-staged` at `pre-commit` carries `--staged`
([below](#gitleaks-which-owns-secret-shapes)). All three are deliberately absent
from `hooks/lefthook.yml`: that file is merged into a consumer's own config
wholesale, so a command there would arrive with a `ref:` bump in every consuming
repository and refuse every push with exit `2` on any machine without the
scanners installed. A lefthook consumer opts in by writing the command in its
own file.

### A scheduled sweep in CI

`uphold-supply-chain-all` exits `2` on a runner that lacks a scanner the tree
needs, so pinning it only makes sense in a job that installs them. It is also a
`manual`-stage id, so nothing runs it until something asks for that stage. The
recipe below does both: [mise](https://mise.jdx.dev/) installs the scanners from
one file, which a contributor's machine reads too, and the job runs the manual
stage weekly, where a new advisory against an untouched dependency is found.

```toml
# mise.toml
[tools]
"aqua:google/osv-scanner" = "latest"
"aqua:zizmorcore/zizmor" = "latest"
"aqua:EmbarkStudios/cargo-deny" = "latest"
"cargo:cargo-vet" = "latest"          # only where a supply-chain/ store exists
"aqua:astral-sh/uv" = "latest"        # the git pins check reads `uv export`, not uv.lock
"aqua:gitleaks/gitleaks" = "8.30.1"   # only where the policy inherits credentials
```

```yaml
# .github/workflows/supply-chain.yml
name: Supply chain
on:
  schedule:
    - cron: "0 7 * * 1"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sweep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
          fetch-depth: 0              # gitleaks under --all reads every commit
      - uses: jdx/mise-action@v4
      - uses: j178/prek-action@v3.0.0
        with:
          extra-args: --all-files --hook-stage manual
```

`latest` and not a version for the four dependency scanners: each floor above
is the oldest release whose output the readers here were measured against, and
a newer one satisfies it. gitleaks is the exception, pinned for the reason given
[below](#gitleaks-which-owns-secret-shapes). A lefthook consumer writes the same
job with `lefthook run` and a named group holding
`uphold supply-chain --all`.

Pin `uphold-supply-chain` itself only at `pre-push`. At any other stage there
is no pushed range, and every run is exit `2`. `uphold check` refuses a
`.pre-commit-config.yaml` that pins it anywhere else, naming the stage and the
id for the sweep, and the no-range refusal names both ids.

### gitleaks, which owns secret shapes

The sixth section is **gitleaks**, the only secret-shape check: token formats,
a per-rule entropy threshold, and path and regex allowlists, maintained
upstream. The `credentials`
set's shape and key/value regexes, which approximated the same job by hand with
no entropy test, were deprecated in v1.20.0 and removed in the release after.
What the set keeps is what a commit scanner does not own: `no-env-secret-values`
reads populated env files, and `no-browser-profile-artifacts` reads paths. A
`policy/upheld.toml` claim naming one of the removed ids is refused like any
claim nothing supplies, and the refusal says to claim `uphold-supply-chain` or
`uphold-supply-chain-staged` instead.

It reads **commits**, not files: each pushed range at `pre-push`, and every
commit under `--all` or for a branch the remote does not have. Never the
working tree, which holds ignored files — a populated `.env` — that no commit
carries. Never **git notes** either: a pushed `refs/notes/*` ref is a declared
gap in every section, and every commit is git's `--all` with `refs/notes/*`
excluded. A notes ref carries no manifest, only text a tool attached to other
commits, such as a signed gate record whose cache-key hashes gitleaks reads as
API keys; scanned, its first push would widen to every commit and refuse the
record that is being published.

It runs only where the policy **inherits `credentials`**; elsewhere the section
says it was not asked. A missing scanner is exit `2` here as everywhere in this
command, and a set nobody inherited must not refuse pushes on a machine
without gitleaks on the strength of an uphold bump.

It is the one scanner **pinned to a version**, `8.30.1`, because its verdict is
the rule list compiled into it: two versions are two gates over one commit. A
gitleaks reporting any other version — a `go install` build reports none — is
exit `2`, naming the version wanted.

A `.gitleaks.toml` at the root is handed over with `--config`; without one,
a bundled default ([`policy/gitleaks.default.toml`](../policy/gitleaks.default.toml))
extends gitleaks' own rules and allowlists test trees (`tests/`, `test/`,
`*_test.go`), the exclusion the set applied. `--config` is always explicit,
so a `GITLEAKS_CONFIG` variable left in one shell cannot change the gate. A
`.gitleaksignore` at the root holds the fingerprints of accepted findings.

gitleaks answers `1` both for findings and for a scan it could not finish, so
it is run with `--exit-code=3`: `3` is a finding (exit `1`), and any other
non-zero code is could-not-look (exit `2`). Findings print with `--redact`.

**`--staged`** runs gitleaks alone over the index (`gitleaks git --staged`),
for the `pre-commit` id `uphold-supply-chain-staged`. The range scan sees a
secret at `pre-push`, after it is in local history and can only be rewritten
out; the staged scan sees it while unstaging is the fix. gitleaks reads no
network, so the cost that keeps the other sections off the commit is not
paid here, and they are not run. The same gate applies: only where the policy inherits `credentials`, the
same pin, the same config and exit codes, and a missing gitleaks is exit `2`. `--staged` with `--all` or
`--base` is a usage error rather than one flag winning. A staged finding has no
commit, so its fingerprint is `file:rule:line`; gitleaks matches that form in
`.gitleaksignore` for a commit scan too, so one line accepts a finding at both
stages.

### The range

The command scans **what a range changed**, not the tree. At `pre-push` the
range is the one the push guard already reads — git's ref lines on stdin, or
the `PRE_COMMIT_FROM_REF` / `PRE_COMMIT_TO_REF` pair pre-commit and prek export
in their place. `--base REV` names one by hand (`REV..HEAD`); `--all` scans
every manifest. **No range and no flag is exit `2`**, naming both flags: the
fall-through available here is the working tree, which at pre-push is quite
likely a different branch, and a green tick about the wrong tree is the failure
the push guard refuses for the same reason.

The scanners open files in the working tree, so each changed file a scanner
would read is compared with the copy the range ends at. One that differs on
disk, or is missing from it — another branch checked out, an uncommitted edit —
is exit `2`, naming the file: check out the commit being scanned, or put the
edit aside.

The changed set is filtered to `Cargo.toml`, `Cargo.lock`, `uv.lock`,
`pyproject.toml`, `package.json`, `package-lock.json`, `.github/workflows/**`
and the unscanned CI configuration below — that last group is in the set
*because* nothing reads it, so a push carrying only a `.circleci/config.yml`
is told the file went unscanned instead of being told there was nothing here.
A range holding none of them runs none of the first five sections and says so
in one line; where gitleaks is not asked for either, that is the whole run and
it exits `0`. Per scanner: osv-scanner is handed the changed
lockfiles by path; zizmor the changed workflow files; cargo-deny each crate
root whose `Cargo.toml` or `Cargo.lock` moved, and the crate whose lock pins a
moved path dependency; cargo-vet only where a
`Cargo.lock` moved and a store exists; the git pins check each directory with a
`uv.lock` whose `uv.lock` or `pyproject.toml` moved (one with no `uv.lock` is
named and left out, as the whole-tree walk leaves it out) and each changed
`package.json`; gitleaks each pushed range as `--log-opts=FROM..TO`, whatever
files it touched.

A **submodule pointer** that moved is expanded inside the submodule and its
paths prefixed — a member's new lockfile is in the push as surely as one at
the root. git is asked there with the hooked repository's environment taken
away, so the `GIT_DIR` git exports to a hook on a push from a linked worktree
does not send the question to the superproject's store. Where the submodule's
object store lacks either commit the range
cannot be read, so every manifest under it is in scope and the run says so; a
branch the remote does not have widens the same way, for the push that
introduces everything. A submodule that is **not checked out** is exit `2`
rather than a widening: there is no tree to widen into, and reporting a clean
scan of manifests that are not on disk is the shape this crate exists to
refuse.

### CI configuration nothing here scans

zizmor parses GitHub Actions and nothing else, so a pipeline defined for any
other vendor is read by no scanner here. Where a run finds one it says so, by
name:

```text
== zizmor -- workflow security
   .circleci/config.yml is CI configuration no scanner here reads -- a declared gap, not a scanner that failed
   1 workflow directories
```

**The asymmetry is the tooling's, not a preference.** Actions is not the CI
system uphold favors; it is the one somebody wrote a scanner for, and a job
that mints a token, pulls an unpinned action or orb, or runs a command over
untrusted input is the same defect whichever vendor's file it lives in. The
rest are enumerated by name because their file names are what identifies them:
anything under a `.circleci/` directory at any depth, and `.gitlab-ci.yml`,
`.gitlab-ci.yaml`, `azure-pipelines.yml` or `Jenkinsfile`. A list rather than
`*.yml`, which at a repository root is a config file for anything.

**A declaration, not a verdict.** Neither count moves and the exit code does
not change: nothing failed, and nothing was prevented from looking. What the
line refuses is the silence — five green sections over an unread pipeline read
like six. The paths are in the changed set for the same reason, so a push
carrying only a `.gitlab-ci.yml` is told the file went unscanned rather than
that there was nothing here.

**Why declared rather than filled.** [checkov][checkov], the one scanner found
that reads a CircleCI config, fails open: on a YAML parse error it exits `0`
with `"parsing_errors": 0`, so a config it could not read is indistinguishable
from a clean one. It is named here, not recommended. A scanner that reads one of
these vendors the way zizmor reads Actions would be added through
`interesting()` and a new entry in the section array.

[checkov]: https://github.com/bridgecrewio/checkov

### Git pins: git sources, URLs and paths

A PEP 508 direct reference -- `name @ git+https://...@<commit>`, which is how
`uv export` spells a uv git source, `name @ https://...`, or a path -- names
nothing an index holds, so no registry and no scanner here can vouch for it.
This check reads each `uv.lock` through `uv export --frozen` and sorts the
export:

| In the export | What happens |
|---|---|
| `name==version` (an index) | not this check's |
| `-e ./member`, `./libs/x`, `name @ file://...` inside the repository | the repository's own; nothing to check |
| `name @ git+<url>@<commit>` on the first-party forge under the declared owner | asked of its remote with `git ls-remote` |
| a git source under any other host or owner | refused by name, exit `1` |
| `name @ https://...` or any other direct URL | refused by name, exit `1` |
| a path that resolves outside the repository, through a link or not, or does not resolve | refused by name, exit `1` |

A git source is **first party** when its host is the `forge_host` in
`[supply_chain]` (`github.com` where none is written) and the first segment of
its path is the owner the policy declares: the top-level `owner`, or what
`owner_from` answers. That is the declaration `unowned-push` reads, and it is
never read off `origin`. A policy that declares no owner has no first-party
git source.

```toml
owner = "example-org"                  # top of policy/principles.toml

[supply_chain]
forge_host = "gitlab.example.com"      # only where the forge is not github.com
```

For a first-party source, the locked commit must be what some ref on the remote
points at, peeled tags (`^{}`) included. Where the source's entry in `uv.lock`
names a tag (`?tag=v0.1.0#<commit>`), that tag must exist and point at the
locked commit. A commit no branch or tag points at is refused by name, and so
is a tag that is missing or points elsewhere. `git ls-remote` runs read-only,
with `GIT_TERMINAL_PROMPT=0` and the hooked repository's `GIT_DIR` and related
variables removed; a remote it cannot answer for (no network, authentication
refused, git not on PATH) is could-not-look, exit `2`, with git's own reason.
An `owner_from` command that fails is could-not-look for the same reason.

The same rule applies to an npm `package.json`'s `dependencies`. Its git
dependencies (`git+<url>#<ref>`, `git://...`, `github:`, `gitlab:` and
`bitbucket:` specifiers, and the `owner/repo` shorthand) are held to the same
first-party rule and the same remote check. Its commit is the one `bun.lock` or
`package-lock.json` records, read from the manifest's directory and each one
above it up to the repository root. Its `#<ref>`, where it names one, must
point at that commit if it is a tag; if it is a branch, the commit must be what
some ref points at, as for a commit the lock names alone. A git dependency no
lock records a commit for, and whose `#` is not itself a commit, is refused by
name: there is no pin to check. `devDependencies` are not read.

### How the scanners report could-not-look

`tool_read()` hands each scanner's exit code, stdout and stderr to a reader
that may name a could-not-look. A tool whose exit code already separates the
two passes a reader that never fires.

- **osv-scanner** separates them itself: `0` clean, `1` a vulnerability, `127`
  a path, lockfile, config or query it could not read, `128` inputs that
  yielded no package. Only `1` is a finding.
- **zizmor** answers `11` through `14` by highest severity present, so any
  other non-zero code audited nothing. Its dangerous case is exit `0`: handed
  one unparseable workflow among good ones it skips that one, audits the rest
  and reports no findings, and its SARIF asserts `executionSuccessful: true`.
  The `failed to parse input:` line on stderr is the only witness, and this
  section hands zizmor a list of files, which is exactly that shape.
- **cargo-deny** returns a bitmask — `1` advisories, `2` bans, `4` licenses,
  `8` sources — so a matched RUSTSEC advisory and a database it could not
  fetch share the `1`. A run that reached its checks prints the per-check
  summary on stdout; one that did not leaves stdout empty.

### cargo-vet and exit 255

cargo-vet answers `255` for two different facts. Dependencies that carry no
audit exit `255` and name them, which is a finding. A run that could not happen
at all — no store to read, a store that does not parse, a lockfile `--locked`
refuses — also exits `255`. `tool()` answers by exit code, and every non-zero
code is a verdict, so the could-not-look half currently reports as out of step.
A scanner that exits `0` on work it did not do would be the same defect with the
codes reversed; cargo-vet exits `255` on work it could not start.

The exit code is the only place the two are confused. They separate cleanly on
the stream: a vetting failure prints `Vetting Failed!` to stdout and leaves
stderr empty, while a run that could not start prints `ERROR` to stderr and
leaves stdout empty, and `cargo vet --output-format=json` separates them too.
The section does not read these yet; the information is available.

## `uphold hooks --identity` — across repositories

```sh
uphold hooks --identity ../repo-a ../repo-b ../repo-c
```

Every other command here reads one repository. This one reads several, because
the question has no answer inside any of them: **a forked hook declaration is
byte-perfect in every repository that holds it**, and only the comparison shows
that the copies stopped agreeing. A claim naming that id then means one thing in
one repository and something else next door, and `uphold check` reconciles both
green.

Four findings, and they are four different failures:

| finding | means |
|---|---|
| `forked` | one id, two declarations — different `args:`, a different `entry:`, a different glob |
| `pinned apart` | one id, one upstream, two revisions. Everybody runs the check; some run an older one |
| `absent` | an id **most** of the set declares and one does not |
| `drifted` | the pre-push delegate `hooks --install` writes, in a repository where it is no longer the text **this binary** writes |

`absent` is deliberately reported only where a majority declares the id. "This
repository has a hook the others do not" is the normal state of a fleet — a
repository with no Go in it has no business declaring `gofmt` — and reporting
every such id turns the answer into a list nobody reads.

The same id in a `.pre-commit-config.yaml` and in a `lefthook.yml` is one check
written twice in two formats, which is what supporting both runners means; the
two are never compared against each other. A lefthook command under two hook
names is two declarations, not one that disagrees with itself.

The pre-push delegate is read as a declaration too, under the id `pre-push`
and the manager `git`, from the directory `core.hooksPath` names (or
`.githooks` when it names none) — so a tree that keeps its hooks elsewhere is
read where git reads it. Its body is the file's *effective lines*: the shebang
and every line that is not a comment, with a line ending in `\` joined to the
next and whitespace runs collapsed, so a copy that wraps one command at a
different word is the same declaration. Two copies that match
each other are compared with the binary as well, because a fleet whose every
copy agrees can still be a fleet on the text an older release wrote, and
`forked` would call that agreement. `drifted` is reported per repository, and
`no-stale-hook-pins` reads the same file through the same reader (below) so
the finding is also a refusal at pre-push. `hooks --install --check` shows the
difference.

Exit `0` when every declaration agrees, `1` on a divergence, `2` when a named
directory is not a repository — a directory that declares nothing and one that
could not be read are different answers.

### Waivers

`policy/hooks.toml`, in the repository the command is run **from** — a
fleet-wide exemption written inside one of the repositories it exempts is a
repository excusing itself.

```toml
[[waive]]
id = "uphold-guard-push"
findings = ["absent"]        # or omit: covers all four
repos = ["uphold"]           # or omit: every repository in the comparison
reason = "the hooks repository cannot pin itself"
```

One file holds both halves: the waivers this command reads and the `[[probe]]`
fixtures `uphold probe` drives. Each reader names the other's table, so neither
refuses a well-formed file, and both still refuse a misspelled field of their
own — which is what `deny_unknown_fields` is for.

`reason` is required and an empty one is refused: a waiver with no reason is a
check switched off with nobody's name on it. A waiver naming a finding that does
not exist is refused, since it would waive nothing while reading as though it
does. A waiver that matches nothing is **reported** — an exemption that no
longer describes the fleet reads as a decision that is doing something while
doing nothing. Whether a waiver is stale depends on which repositories were
compared, because the comparison set is whatever was named on the command line.

## `uphold hooks --install` — the hooks git actually runs

```sh
uphold hooks --install                      # runner detected from PATH
uphold hooks --install --runner pre-commit  # or named; --dir DIR for the directory
uphold hooks --install --check              # report the directory; write nothing
```

Writes the four guard-stage hook files — `pre-commit`, `commit-msg`,
`pre-merge-commit`, `pre-push` — into a **tracked** directory (`.githooks/` by
default) and points `core.hooksPath` at it. The hook git runs is then a file a
diff can review, and a rerun of the runner's own `install` cannot quietly take
its place.

The file that justifies the inversion is `pre-push`. As of prek 0.3.13, prek
computes the pushed range as `<local sha> --not --remotes` and,
when that range comes back empty, skips the whole pre-push stage —
`always_run: true` included. The empty range is the dangerous case, not the
boring one: repointing `origin` at somebody else's remote is a URL edit, not a
commit, so the push that publishes the entire history hands the runner a range
of zero commits. The written `pre-push` runs `uphold guard --stage pre-push`
unconditionally, reading the destination off argv — where git puts it, and
where a `git config` lookup would answer with the very thing that was just
changed — and only then delegates to the runner.

git itself does run the hook for an empty range (checked with git 2.55.0): a
push whose every ref is already up to date starts the pre-push hook
with the remote's name and url on argv and **nothing** on stdin. That is why
the delegate reads the destination off argv, and it is the push `uphold probe`
drives with `push = "empty"` (below).

The other three files are delegates. `core.hooksPath` makes git look for
**every** hook in the named directory, so a directory holding only `pre-push`
would silently switch the other stages off — the defect the pre-push file
exists to close, at the other stages.

Fail-closed, in every direction it can be: the written `pre-push` refuses
(exit `2`) when `uphold` or the runner is not on PATH rather than passing what
it could not check; a file in the directory this command did not write is
refused, never replaced; a `core.hooksPath` already pointing elsewhere is
refused, never repointed; and a `default_install_hook_types` naming a hook
type outside the four is refused, because that type would otherwise stop
firing while the install read as one that worked. lefthook is refused by name:
it installs and owns its own hooks, and a `core.hooksPath` written here would
displace them. A push whose every ref lands under `refs/notes/` runs the guard
and stops there: it carries notes and no tree, and the runner's hooks judge
the checkout it was pushed from, so a red one there would refuse a note — a
signed gate record — it never read. When no `core.hooksPath` is set, installation also checks the
default hooks directory Git resolves, including the shared directory of linked
worktrees. Existing executable hooks there are named and refused before any
files or configuration change; migrate their behavior before retrying.
Executable `.sample` files and non-executable files are inert.

**`--check`** writes nothing and says, for each of the four files, whether it
is absent, written by this command and matching this binary, written by this
command and **not** matching (an older install, or edited since — rerunning
`--install` rewrites it), or not written by this command — with the diff
wherever the lines differ — and whether
`core.hooksPath` actually points git at the directory. Exit `0` only when all
four match and git runs them; `1` otherwise.
On Unix, executable access is checked for the invoking user, including the
applicable permission class and ACLs. An execute bit for another class alone
does not establish that Git can run the hook.

## `uphold probe` — can each hook refuse?

```sh
uphold probe                       # runner detected from the config and PATH
uphold probe --runner lefthook     # or named
```

A hook that **cannot fail** reports the same green tick as a hook that keeps
finding nothing, run after run, for as long as nobody plants what it is supposed
to catch. For example, an entry declared as `gofmt -l .` can never exit
non-zero, because `gofmt -l` *prints* its findings
and exits 0.

So each probe drives one hook to both verdicts, in a throwaway `git worktree` at
HEAD — never the tree you are standing in:

1. plant the fixture it must refuse, run that hook **alone**, expect non-zero;
2. put the clean fixture in its place, run it again, expect zero.

Isolation is what makes step 1 an answer about the hook rather than about the
stage: the runner is asked for one id, so a non-zero exit is that hook refusing
and not a neighbour.

```toml
# policy/hooks.toml
timeout_seconds = 900       # optional; how long one run may take, for every probe

[[probe]]
id = "gofmt"
path = "probe/fixture.go"
refuses = "package main\nfunc  main( ){}\n"
allows = "package main\n\nfunc main() {}\n"
stage = "pre-commit"        # optional; pre-commit is the default
expect = "gofmt"            # optional; words the refusal must contain
timeout_seconds = 60        # optional; this probe's own patience
```

| report | means |
|---|---|
| refuses its fixture, accepts a clean one | a demonstrated gate |
| refuses its fixture, no `allows` | one verdict driven, and the report says so |
| **ACCEPTED what it is declared to refuse** | the hook cannot fail |
| refused the clean fixture as well | it refuses everything, so its refusal says nothing |
| refused **without the words `expect` names** | a red from somewhere else — reported with what it did say |
| still running at its deadline | killed and **unmeasured** — exit `2`, never a refusal and never a pass |

`expect` pins the refusal to the *rule* the probe is about. Running the hook
alone already narrows a non-zero exit to the hook; it cannot narrow it further,
and a planted fixture that trips a **neighbouring** rule in the same hook — a
whitespace fixer objecting to the fixture written for a home-path rule — reads
as a demonstrated gate without it. An empty `expect` is refused: every refusal
contains the empty string, so it would assert nothing while reading as though
the refusal had been pinned.

`timeout_seconds` is a declaration rather than a constant compiled in, because
where it sits is an operator's call about the machines this runs on: long
enough that a probe pulling a container image on a cold runner is not called a
timeout, short enough that a hung hook is not waited on indefinitely. The
nearest declaration wins — `--timeout` for one run, the probe's own field, then
the file's — and with none of the three the run waits without limit. A hook killed at its deadline is **unmeasured**: exit
`2`, never a pass, and `--timeout` is how a suite proves that a timeout is a
failure rather than a silent green. `timeout_seconds = 0` is refused wherever
it is written.

A superproject's hooks read its mounts, and a throwaway worktree has none: a
hook that reads a submodule goes red there for that reason alone, which the
report calls refusing everything. `submodules = "checkout"` at the top of
`policy/hooks.toml` gives the worktree each submodule at the commit HEAD pins,
as a detached `git worktree` of your own checkout of that submodule, so nothing
is fetched and the objects are borrowed. Each is removed with the probe. A
submodule you have not checked out is exit `2`, with the
`git submodule update --init` that fixes it. Leaving the field out probes
without submodules. `"checkout"` is the only value.

```toml
# policy/hooks.toml, in a repository that pins others
submodules = "checkout"
```

Fixtures are staged in the throwaway worktree the moment they are planted, so
a rule that reads **tracked** files sees every plant — a probe is never
invisible to the scan it drives. This includes fixtures matched by `.gitignore`.
A staging failure is exit `2`, with git's diagnostic. A fixture path must name
a file within the worktree: absolute paths, parent traversal and `.git`
metadata are refused, as are paths through symlinks. These checks apply before
planting and before removing a fixture.

### `push = "empty"` — the range the delegate exists for

```toml
[[probe]]
id = "empty-range"                 # the report's name for it; no runner declares it
push = "empty"                     # the only value
refuses = "someone-else/widget"    # a destination, not a file
allows = "acme/widget"             # the owner the policy pins
expect = "prevent-public-push"
```

One probe is not a `<runner> run <id>`. The pre-push delegate `uphold hooks
--install` writes exists for a push whose range is **empty** — prek skips its
whole pre-push stage over one — and a runner run can never reach that case,
because the runner is the thing being stepped around. So `push = "empty"`
drives `git push` itself: a throwaway bare remote is made, brought to the
worktree's tip with a push that skips the hooks, and then pushed to again
**through** the hooks git runs, so there is nothing to send and the only thing
on the push path that can refuse is whatever git runs before the runner is
reached. The remote is named on the command line for that one push and never
added to the repository's config.

The fixture is a **destination**, because an empty range carries no content
for a hook to object to, and what a pre-push guard judges on it is where the
push is going. `refuses` and `allows` each name one, as `owner/repo`: the
bare remote is made under a directory of that name, so the url git hands the
hook parses to the same `owner/repo` the guard would read off a forge url,
through the one parser both use. No host: a value that is not one owner, one
slash and one repository is refused at load, and so is a `path` or a `stage`
beside `push` — the push plants no file and runs at pre-push by definition.

The six verdicts are the runner probe's, read off the push's exit code and
output exactly as they are read off a runner's. The one worth naming: a tree
with no delegate — nothing installed, or a directory `core.hooksPath` does not
point at — reports **ACCEPTED what it is declared to refuse**, because that
push went through, so the probe shows whether a tree has the delegate. `expect` is
what keeps a red from somewhere else from counting: the delegate refuses every
push when `uphold` is not on PATH, and that refusal does not name the guard.

Fixtures are written down rather than generated. uphold knows what its own rules
match and knows nothing about `gofmt`, `ruff`, or a locally written hook — and
the hooks worth probing are exactly the ones it knows nothing
about. A fixture in a file is also reviewable, which matters more than the
typing it saves.

The count of declared hooks with **no** probe is printed every run: "two hooks
were probed" means one thing beside two declarations and another beside twenty.
A probe naming a hook nothing declares is refused (a `push` probe names none), and so is an empty `refuses`
— an empty fixture demonstrates nothing, and a hook that accepted it would be
reported as unable to fail.

Exit `0` when every probed hook behaved, `1` when one could not fail or refuses
everything, `2` when there is no runner to drive them with — a hook that could
not be run has not been shown to refuse anything. `probe` runs the repository's
own hooks, which means the programs it already trusts on every commit.

## `uphold check --base` — a change may move a claim, not drop it

```sh
uphold check --base ../base   # this tree's claims, and none the base enforced dropped
```

`--base` names a checkout of the commit a change is compared against, with its
own policy and hook configuration. uphold reconciles the base's
`policy/upheld.toml` against the base, then this tree's against this tree, and
compares the two by principle and seam:

- every principle that reconciled at the base must reconcile here;
- at every seam it was enforced at there.

A principle no claim here keeps is exit `1`, and so is one moved off a seam,
for example from the pre-push guard to a hook of the repository's own. A
claim's rule id is not compared. It is the part a renamed hook changes, and
the reconcile has already verified the new one against this tree. So a rename
lands in one change: the hook and the claim that names it move together.

A guard's stages are compared one at a time, and so are a local hook's. A hook
of the repository's own is recorded with the stages it runs at, "a hook
installed here at pre-commit, pre-push", read from its `stages:`, else the
config's `default_stages:`, else from the lefthook stage it is a command under.
So a local hook moved from `pre-commit` to `manual` is a weaker claim and is
refused like a dropped one, and adding a stage beside the old one is not.
pre-commit's legacy names `commit`, `push` and `merge-commit` read as the git
hook each names. A pre-commit hook that names no stage, under no
`default_stages:`, is recorded as "a hook installed here": it runs at the
runner's default, which no file here states, so moving it to any named stage
reads as a seam lost.

Without `--base`, a claim whose only supplier is a local hook that runs at
`manual` alone still reconciles, and the report notes that it runs at no git
stage: the hook fires only when someone runs it.

A claim the base could not reconcile enforced nothing there and is not required
here. A base that declares no claims keeps nothing, and says so. A base with no
policy, an unreadable declaration, or a reconcile that could not look is exit
`2`: what the base enforced is then unknown, and unknown is never read as
nothing.

A review gate that judges a change by its base keeps doing so for the rules,
`policy/principles.toml`: a change cannot loosen what it is judged against.
The claims are statements about the tree, and they come from the change,
checked against the base with `--base`.

## `uphold check --coverage` and `--oscal`

```sh
uphold check --coverage       # every rule this repository runs, vs the claims
uphold_check.py --oscal > component-definition.json
```

The reconcile credits a rule to each seam this repository's own configuration
declares for it: the scan and a git stage where a hook id or lefthook command
runs them, a shim where a `[[shim]]` table names the command in the rule's
`command.before`, `--text` where a hook runs `uphold scan --text` over the
commit message (`uphold-scan-text`, or the same command under lefthook), and the
hook where a tracked `.claude/settings.json`, `.codex/hooks.json` or inline
`[hooks]` in `.codex/config.toml` runs `uphold hook`. Each is what the repository asks for rather than what a machine
has installed. A pinned hook id counts without asking whether `pre-commit
install` ran, and a shim table counts without asking whether the link is on
PATH. Hook trust in Codex and user-level settings are outside this declaration
check. A settings file that cannot be parsed in its JSON or TOML format is exit
`2`, including when another settings file declares a valid hook.

`uphold check --json` renders the same evaluated reconciliation as the default
human report. It emits one JSON object on stdout, including partial evidence
when the result is refused or unavailable:

```json
{
  "schema_version": 1,
  "verdict": "clean",
  "claims": [
    {
      "principle": "explicit-unknown",
      "rule": "catalog-tests",
      "status": "reconciled",
      "suppliers": [{"component": "local", "seam": "a hook installed here at pre-commit"}],
      "behavior": [{
        "rule": "catalog-tests", "subject": "rule",
        "manager": null, "stage": null, "source": null,
        "state": "unmeasured", "outcome": "not_requested",
        "detail": "no behavioral probe requested", "provenance": null
      }]
    }
  ],
  "violations": [],
  "unavailable": [],
  "notes": []
}
```

`schema_version` is an integer. `verdict` is `clean`, `violations`, or
`could_not_look`, corresponding to process status `0`, `1`, or `2`. `claims`
contains every evaluated declaration entry, in declaration order. Its `status`
is `reconciled`, `refused`, or `unavailable`; only reconciled claims have
suppliers. Each supplier names its `component` (`local` or `uphold`) explicitly
and carries the supplying `seam` as a description. Consumers route by component
and treat seam descriptions, notes and diagnostics as text for a person.
`violations`, `unavailable` and `notes` are arrays of diagnostic strings.
`decide` is the policy's [`[decide]`](#design-rulings-decide) as written,
`{"adopt": [...], "order": [{"prefer", "over", "why"}]}`, empty where the
policy has none. Additional fields may be added within a schema version.

A missing or invalid policy or declaration, discovery failure, or other error
before evaluation produces no JSON: stdout is empty, the diagnostic is on
stderr, and the process exits `2`. `--coverage` and `--json` are separate modes
and cannot be combined. Exit precedence remains the same as the human mode:
a claim whose missing rule may be in unread configuration exits `2`; otherwise
a known violation exits `1` even if other configuration is unreadable. The
`unavailable` array records unread evidence regardless of the exit code.

A range-only hook configured exclusively at stages without a push range does
not supply a claim. A valid declaration of the same id at another stage or
through another runner still supplies it independently.

Installation and behavior are separate evidence dimensions. A reconciled claim
establishes installation from repository configuration. Each claim's `behavior`
array says whether a control was exercised: `unmeasured`, `demonstrated`, or
`measured_failure`. Ordinary checks report `unmeasured` with
`outcome = "not_requested"`; they need no runner or Git repository to do so.
The human report prints behavior separately from the installation evidence.

```sh
uphold check --probe           # installation plus fresh behavioral evidence
uphold check --probe --json    # the same evidence as a structured report
```

`--probe` runs the file probes in `policy/hooks.toml` during this invocation,
using the runner detected from root configuration and PATH, as `uphold probe`
does. It adds evidence without changing reconciliation's exit status or making
probes a prerequisite for claims. A failed probe can therefore accompany a
clean installation verdict. Use `uphold probe` when the probe verdict itself
must determine the process exit. `--coverage` is a separate mode.

A demonstrated measurement requires both refusal and acceptance controls. Its
subject is the exact hook id in the selected manager's root configuration at
the probed stage. The report names `manager`, `stage` and `source` separately;
a same-named hook under another manager remains unmeasured. A hook probe does
not certify an engine rule behind its wrapper. Empty-range push probes exercise
Git's delegate, so their labels are not matched to runner-hook claims.

`cannot_fail`, `refuses_everything` and `unexpected_refusal` are measured
failures. Known startup, signal and snapshot-read failures during a control
are `unread` measured failures; an unread prerequisite leaves behavior
unmeasured. `timeout`,
`missing_clean_control`, `no_matching_probe` and `unmatched` remain unmeasured.
No missing probe, timeout or recognized unread condition establishes a
demonstration. Runner exit codes follow the existing probe contract: nonzero
for the bad control, zero for the clean control. Third-party runners have no
universal code for an internal error; declare `expect` to bind a nonzero exit
to the intended refusal rather than relying on the exit alone.

Measured evidence carries `provenance`: the runner executable path, manager,
hook, stage, repository revision, configuration source, canonical hook
declaration, upstream and pin, and the fixture's path, refusal contents,
acceptance contents and expected refusal text. A clean committed snapshot is
captured before loading the policy and reconciling. Probes run a detached
checkout of that exact revision. Changes outside the fixture during either
control invalidate the pair. A dirty tree or a changed revision before or after
measurement leaves behavior unmeasured with the reason reported.

No behavioral evidence is saved or reused: changing a rule, fixture or revision
requires a new run. Demonstration establishes only the exercised cases at that
snapshot, not universal correctness, coverage of every seam, or independence
from the author of the fixtures. The snapshot does not capture external
inherited policies, runner dependencies, machine configuration, or remote
services; the report is evidence of this invocation, not a promise of future
reproducibility.

The Python review and OSCAL consumers read this JSON contract. They reject
unknown schema versions, malformed or inconsistent reports, unexpected process
statuses, and any unavailable evidence. Review accepts an evaluated refusal
and retains the claims that reconciled. OSCAL requires a clean report. Neither
consumer parses the human report's wording.

`--coverage` counts the direction the reconcile cannot — a rule firing under no
claim is invisible to a reconcile. It reports and does not refuse: `0`, or `2`
where a tier's configuration could not be read, with a count of `?` rather than
`0`. See [DESIGN.md](DESIGN.md#coverage-is-not-the-reconcile).

`--oscal` emits a NIST OSCAL component-definition. It reconciles first and emits
only what held. Identifiers are UUIDv5 over repository, tier and rule, so a
re-export with nothing changed is a diff with nothing in it. Four fields ride
along as props in this repository's namespace: the rule id, the seam, the
record's `enforcement.level` and its `automatable`. The catalog itself does not
cross over — see [DESIGN.md](DESIGN.md#why-oscal-and-why-only-the-mapping).

## `uphold schema` — the policy file's JSON Schema

```sh
uphold schema > principles.schema.json
```

Prints a JSON Schema (draft 2020-12) for `principles.toml`, and for the bundled
sets and `inherit.paths` files, which are read by the same deserializer. It is
derived from the structs that read the file, so an unknown key is
`additionalProperties: false` because the reader refuses it, and a key's
description is the doc comment on its field. The `[override.<id>]` table is read
by hand and is described by a stand-in type that a test holds to the reader's
keys. Output is deterministic and takes no arguments; exit `0`.

The schema states the shape and not the whole of loading. A rule that carries
two checks, a `[set]` header outside a bundled set, an `owner` beside an
`owner_from`, and a regular expression that does not compile are refused after
the read, with the rule's id in the message. A document that validates has the
right shape; `uphold scan` or `uphold rules --effective` is what says it loads.

The committed copy is `docs/schema/principles.schema.json`, and
`tests/schema_cli.rs` fails while it differs from what the binary prints. After
a change to a policy struct, regenerate it and read the diff:

```sh
UPHOLD_SCHEMA_GOLDEN=bless cargo test --test schema_cli
```

The same test holds the file to the 2020-12 metaschema, validates this
repository's `policy/principles.toml` and every bundled set against it, and
checks that documents the deserializer refuses are refused by the schema.

Each release carries the schema as an asset, `principles.schema.json`, with
`principles.schema.json.sha256` beside it. To get completion and diagnostics in
an editor that speaks the Even Better TOML language server (taplo), make the
first line of the policy file a schema directive naming the asset:

```toml
#:schema https://github.com/HackingGate/uphold/releases/latest/download/principles.schema.json
```

Replace `latest` with a tag to pin the schema to the release a repository's
`uphold` is pinned to, so the editor and the binary agree on what is a key.

## The review tier

`enforcement.automatable` routes each record to a static rule, to a reviewer, or
to both:

| value | static | review tier |
|---|---|---|
| `yes` | **must** carry a claim — unclaimed is an error, not a statistic | excluded; a rule already refuses it |
| `partially` | may carry claims | the remainder compiles in |
| `no` | must carry **no** claim | compiles in |

```sh
uphold_check.py --review          # what routes where
uphold_check.py --review --emit   # write each file `[review] emit` names
uphold_check.py --review --print  # the same document on stdout, no file written
uphold_check.py --review --check  # refuse a stale or over-budget document
```

A compiled entry is `claim`, `applies_when` and `review_questions` — no new
schema. `[review] max_lines` (default 900) budgets that compiled document, and
is a different field from the [rule one](#max_lines-and-max_bytes-and-the-baseline-that-ratchets-them)
of the same name. It is load-bearing rather than a nicety: see
[DESIGN.md](DESIGN.md#why-the-review-tier-is-not-what-that-record-refuses).
Over budget fails the build and says to shorten records or narrow
`include_domains`. Its values come from the closed list in
[`principles/SCHEMA.md`](../principles/SCHEMA.md#domains), and a value outside
it is exit `2`: a filter no record can match would compile an empty document.

`--print` is for a reviewer in a repository that has just adopted uphold, where
no rule claims anything yet. It compiles the same document under the same
`max_lines` budget, writes it to stdout, and writes no file. A `yes` record that
nothing claims does not refuse it. Those records are listed by id on stderr,
apart from the document, as rules uphold could enforce there, each with the
`no_subject_here` alternative below; the reviewer is never asked to judge them.
`--emit` and `--check` refuse them exactly as before, because a committed
document must not carry a record a machine could check.

When a repository has no subject for a principle, say so with a reason:

```toml
[review.no_subject_here]
backpressure = "Nothing here has a queue, an admission decision, or a producer to slow down."
```

An entry goes stale the moment a rule does claim the record, and is reported
then.

### Controls: can a record produce a finding at all?

A record nobody has raised and a record that says nothing a reviewer could act
on are the same silence. A control is the change that separates them — the
[probe](#uphold-probe--can-each-hook-refuse) fixture one tier
up, written beside the declaration and refused on the same grounds:

```toml
[[review.control]]
record = "single-authoritative-source"
catches = "Add a hand-written page restating what the generated one already compiles."
misses  = "Change the renderer that generates it."
```

`catches` is a change the record **must** be found by; `misses` is optional and
is a change it must **not** fire on. An empty `catches` is refused — a reviewer
handed nothing either names the record, crediting it with a finding nobody
planted, or does not, and reports a live record as dead. So is an empty
`misses`, a field no control has, a `record` the catalog does not define, and a
`record` no reviewer is shown: one that is `automatable = "yes"` is excluded
from the compiled document because a static rule already refuses it, and one
outside `include_domains` here is not in the document either. The shape of the
declaration is exit `2`; a control that names the wrong record is exit `1`,
beside a stale exemption.

The count **and the names** of review-carried records with no control print on
every run:

```text
18 review-carried record(s) have no control, so nothing here shows they can produce a finding: complete-mediation, ...
```

`[review] emit_controls` writes them where a harness can read them, under the
same `--check` gate as the document, so a control that was added and never
exported is refused:

```toml
emit_controls = ["review-controls.json"]
```

It carries `record`, `catches`, `misses` and the uncontrolled list, and nothing
from the catalog: a harness also handed the claim and the questions would be
carrying a second copy of the compiled document.

`--drive` plants the controls itself, against a reviewer command you name:

```sh
uphold_check.py --review --drive [--runs N] [--timeout SECONDS] [--record FILE] \
    -- ./my-reviewer --model x
uphold_check.py --review --drive --replay FILE
```

Everything after `--` is the reviewer, run once per plant. It reads one JSON
object on stdin, `{"prompt": ..., "document": ..., "change": ...}`, where
`prompt` is the reference reviewer's instruction, `document` is the compiled
review and `change` is one control's `catches` or `misses`. It prints
one line per record the change violates, the record's id or its title as the
document spells it, in any case; blank lines are skipped, and no lines means no
violation. It is never told which record was planted.

Each control runs `N` times on each side (default 3):

```text
reviewer: ./my-reviewer --model x
prompt: sha256:3f1c…
single-authoritative-source: caught 3/3, misses fired 0/3 -- holds
pass@1 1.00; pass^3 1/1 control(s)
false positives 0.00 over 1 control(s) with a misses
```

The first line is the reviewer command as run, quoted the way a shell would
read it, so a score pasted on its own still says what produced it: two
reviewers scoring the same print different reports. Keep a key in the
environment, not in the command, because the command is printed. Name the
model in the command too, as `--model x` does above: the drive cannot ask a
command which model it called.

The second line is the hash of the prompt the reviewer was handed.

**The reference reviewer is a prompt, not a client.**
[`scripts/reviewers/prompt.md`](../scripts/reviewers/prompt.md) is the
instruction a reviewer gives its model, and the drive sends it in every
payload. It is part of what is measured, since a pass^k describes the prompt
as much as the document, so it is versioned here and hashed in every result.
A reviewer that uses its own prompt still runs, but its score is not a score
of this one. uphold ships no model client: the command carries the model, the
key and the budget, and these two are examples, not shipped files.

```sh
#!/bin/sh
# Claude Code, non-interactive. --setting-sources "" and --strict-mcp-config
# keep the user's settings and MCP servers out, so the model sees only the
# payload. --bare cannot be used: it skips the login.
payload=$(cat)
cd "$(mktemp -d)" || exit 1
printf '%s' "$payload" | jq -r '"Document:\n" + .document + "\n\nChange:\n" + .change' |
  claude -p --setting-sources "" --strict-mcp-config --no-session-persistence \
    --tools "" --model "${MODEL:?}" \
    --system-prompt "$(printf '%s' "$payload" | jq -r .prompt)"
```

```sh
#!/bin/sh
# A provider's HTTP API. The key comes from the environment.
jq '{model: env.MODEL, max_tokens: 256, system: .prompt,
     messages: [{role: "user",
                 content: ("Document:\n" + .document + "\n\nChange:\n" + .change)}]}' |
  curl -sf https://api.anthropic.com/v1/messages \
    -H "x-api-key: ${ANTHROPIC_API_KEY:?}" -H "anthropic-version: 2023-06-01" \
    -H "content-type: application/json" --data-binary @- |
  jq -r '.content[0].text'
```

**A run record is checked without a model.** `--record FILE` writes what the
drive saw: the reviewer command, the hashes of the prompt and the document,
the run count, and each run's raw answer per control. It does not copy the
plants, which stay in `[[review.control]]`. `--replay FILE` scores a record
again and prints the same report with a `replayed from:` line. It reads only
the record, so it needs no key, no reviewer and no checkout of the repository
the record came from. A pull request that cites a drive attaches its record,
and a reviewer of the pull request checks the numbers with `--replay`. A
record that is not one `--record` could have written is exit `2`.

"Rerun by anyone" is two jobs. Anyone can score a result again from its
record. Producing a result again needs a model, and the caller chooses it.

A control holds when every run named the record against `catches` and none
named it against `misses`. pass@1 is the mean share of runs that caught their
plant, and pass^k the share of controls caught on all `N`. The exit is `0` when
every control holds and `1` when one does not. A reviewer that exits non-zero,
cannot be run, or prints a line that names no record in the document is exit
`2`: it has said nothing about the record, so it is not scored as a miss. So
is one that has not answered within `--timeout` seconds (default 300); a person
answering at a prompt passes a longer one. See [DESIGN.md](DESIGN.md#a-control-is-the-probe-fixture-one-tier-up).

### Ruling controls

A ruling has a different shape from a review: a question and its options in,
an answer and the record lines it rests on out. The skill that produces one is
tracked here, in the [Agent Skills](https://agentskills.io/specification)
format, at [`skills/design-ruling/SKILL.md`](../skills/design-ruling/SKILL.md).
A ruling control is the question with its ruled answer, written beside the
review controls:

```toml
# policy/upheld.toml
[[review.ruling]]
question = "Should the command prompt when stdin is not a terminal?"
options = ["(a) prompt (recommended)", "(b) refuse with a non-zero exit"]
answer = "(b) refuse with a non-zero exit"   # or: escalate = true, or: none = true
```

```sh
uphold_check.py --review --drive --rule [--runs N] [--agree M] [--timeout SECONDS] \
    [--audit-every N --auditor 'COMMAND'] [--seed N] -- ./my-ruler --model x
```

Everything after `--` is the ruler, run once per question per run. It reads
`{"document", "question", "options"}` on stdin and prints one JSON object:
`{"answer": "<an option, as shown>", "citations": [...]}`,
`{"none": "<reason>", "citations": [...]}` where no option meets the goal, or
`{"escalate": "<reason>"}`. A citation is `{"record", "line", "quote"}`. The
document is every record `[decide] adopt` names, each file numbered line by
line, and the orders; it is read from `uphold check --json`, so a binary that
does not report `decide` is exit `2`. The options are shuffled on every run
and any "(recommended)" is taken off them, so the ruler is not ruling on the
proposer's label; `--seed` repeats a shuffle, and every run prints its seed.

A run gives the ruling when its kind and option are the control's, an answer
or a `none` cites at least one line, and every citation names an adopted
record, a line its file has, and a quote that line contains. A control holds
when at least `--agree` runs give it (default: all `--runs`, default 3). With
`--auditor`, one run that gave the ruling in every `--audit-every` (default 5),
at least one per control, is handed to that command as `{"document",
"question", "options", "answer" or "none", "citations"}` and nothing else the
ruler printed; it prints `{"supported": true}` or `{"supported": false,
"reason": "..."}`, and an unsupported run stops the control holding. Without
one, the report says the citations' support is unaudited. The skill's
closest-precedent step is not scored: the document carries no issue history,
so a precedent a ruler named could not be checked.

The skill escalates two kinds of question that the records alone would appear
to answer. One bounds, narrows or removes a capability that exists in part:
the skill adds the option that completes it, and whether to complete or remove
it is a product choice no adopted record decides. The other has an answer that
rests on a line stating an effect on users (latency, cost, availability,
data, or that nothing is lost) that carries neither a measurement, with how
and when it was taken, nor a cited source. A
control for either expects `escalate = true`, beside a neighbouring control
the records do decide, so that a ruler which escalates everything fails one
of the pair. Beside the records and orders in `document`, the ruler sees only
`question` and `options`, so the facts that make the question one of these kinds are written into the question. The
control scores the kind and not the reason: it cannot tell whether an
escalation named the unmeasured line.

```text
ruler: ./my-ruler --model x
auditor: ./my-auditor
seed 3 (pass --seed 3 to shuffle the options the same way)
Should the command prompt when stdin is not a terminal?: ruled '(b) refuse ...', held 3/3 (agree 3), audited 1 (0 unsupported) -- holds
  given: '(b) refuse with a non-zero exit', '(b) refuse with a non-zero exit', '(b) refuse with a non-zero exit'
pass@1 1.00; pass^3 1/1 control(s)
```

Exit `0` when every ruling control holds and `1` when one does not, or when no
record is adopted. What the review document would refuse (an unclaimed record,
the line ceiling) does not stop a ruling run: a ruling is answered from the
adopted records, not from that document. Exit `2` when no ruling control is
declared, when an adopted id is missing from the catalog beside
`uphold_check.py` (a binary and a script from different releases), for a control
with no `question`, fewer than two distinct `options`, an `answer` that is not
one of them, or not exactly one of `answer`, `escalate = true` and
`none = true`, and for a ruler or auditor that exits non-zero, stalls past
`--timeout`, or prints anything but the objects above, an answer that is not an
option it was shown included.

## Design rulings: `[decide]`

A repository's design questions are answered from the records it adopts, and
where two adopted records conflict, from the side it takes. Both are written in
the repository's own policy:

```toml
# policy/principles.toml
[decide]
adopt = [
    { id = "unix-composability", why = "every gate here is a command a script can run" },
    "defense-in-depth",
    "economy-of-mechanism",
]

[[decide.order]]
prefer = "defense-in-depth"
over = "economy-of-mechanism"
why = "A second control is worth the larger mechanism for anything that publishes."

[[decide.order]]
prefer = "unix-composability"
over = "defense-in-depth"
why = "Each layer is a separate command that can be run and tested alone."
```

`adopt` is catalog ids. An entry is the id alone, or a table `{ id, why }`
whose `why` is this repository's reason for adopting the record; both forms
mix in one list. The record says what it holds and is the same text for every
consumer, so the reason belongs to the consumer. `why` is optional, where an
order's is required, because an adoption is reviewable from the record alone.
It is printed and never parsed: a ruling cites the records and the orders, and
reads an adoption's `why` as context. Every pair of adopted records that names the other in
`conflicts_with` takes exactly one `[[decide.order]]`: `prefer` is the record
whose answer wins where the two disagree, `over` the one it wins over, and `why`
the reason, for whoever reviews the order. `conflicts_with` is symmetric, so
one order covers the pair whichever end lists it.

A repository whose decisions are also written in a specification declares
where it lives, so that a ruling reads it beside the records and an answer
that contradicts it names what it changes there:

```toml
[decide.specification]
path = "requirements/"              # relative to the repository root
repository = "example-org/docs"     # optional; read at its latest tag
```

`path` is a file or directory. With no `repository` it is in this repository,
read as checked out; with one it is in that `owner/name` repository, read at
its latest tag. Only the location is declared: the specification's format is
the repository's own, and uphold neither reads nor parses its items. The
`design-ruling` skill reads it, escalates an option that contradicts an item
without naming the change, and lists the item ids an answer changes on its
`Answered:` line. A repository that declares none rules from the records alone.

`uphold check` holds the table to the catalog this binary carries and prints
the adopted list and its orders after the reconciled claims, so the review of
what a repository rules by is one command:

```text
adopted 3 record(s) for design rulings ([decide]):
  unix-composability: every gate here is a command a script can run
  defense-in-depth
  economy-of-mechanism
  order  defense-in-depth over economy-of-mechanism: A second control is ...
  order  unix-composability over defense-in-depth: Each layer is a separate ...
specification for design rulings ([decide.specification]): requirements/ in example-org/docs, at its latest tag
```

`uphold check --json` carries the same table as `decide`, with
`decide.specification` absent where none is declared.

Exit `1`, under `design rulings refused ([decide]):`, for an adopted id the
catalog does not define or keeps only as deprecated, an adoption `why` that is
the record's `summary` or `claim` copied, an adopted conflict with no
order, an order naming a record the repository does not adopt, an order over two
records that do not conflict, a second order over a pair already ordered, and a
specification with no `repository` whose `path` does not exist here.
Exit `2`, at load and so from every command that reads the policy, for a table
whose shape is wrong: an unknown key, an `order` missing `prefer`, `over` or
`why` or holding a blank one, an id adopted twice, an adopt entry that is
neither an id nor a table, an adopt table with a key other than `id` and
`why` or a blank `why`, a `[decide.specification]` with a key other than
`path` and `repository`, a blank `path`, an absolute one or one through `..`,
or a `repository` that is not `owner/name`, and `[decide]` in a bundled
set or an `inherit.paths` file, since which records a repository rules by is
that repository's own declaration. `uphold schema` describes the table.
