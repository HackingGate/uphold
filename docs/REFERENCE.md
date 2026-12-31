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
- [`uphold supply-chain` — four scanners, one check of its own, one verdict](#uphold-supply-chain--four-scanners-one-check-of-its-own-one-verdict)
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

Hooks, CI jobs and scripts drive `uphold`. Only some of what it prints is
meant for them.

**A contract**, changed only in a release whose notes say so:

- the exit codes: `0` passed, `1` one or more policy violations, `2` the check
  could not be made, a command line this binary could not read included;
- the `policy check error: ` lead on stderr when a command stopped before it
  could check anything: a command line it could not read, a policy that will
  not load, a source it could not reach. A check that ran and could not finish
  reports in its own words with no lead, as `uphold scan` does for paths it
  could not read;
- what `--json` prints on stdout, and the `--junit` documents;
- the subcommand and flag names, and the argv a shimmed command receives.

**Not a contract**: the wording of help and of usage errors, which clap
generates for a person. Match on the exit code and the lead, not on the
sentence.

## Rule shape

One rule is one section, and **the id is the section header**:

```toml
[rule.no-conflict-markers]
regexp = '^<{7} '
message = "resolve the conflict"
files.glob = ["*.md"]
```

Everything about a rule lives inside its section; there is no `id` field. Two
sections with one id are a TOML parse error. Kebab-case ids are legal bare
keys; quote anything else (`[rule."my rule"]`).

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

Both halves are checked at load:

- A rule naming two checks is refused, because one would be read by nothing.
- A rule naming no place is refused, because it runs nowhere.
- `command.before` is refused on a check no shim can consult. The shim
  consults `exec` checkers; the pattern checks `regexp`, `require_regexp` and
  `prose_regexp`; the built-ins that judge arbitrary text
  (`prevent-ai-author`, `prevent-unusual-unicode`, `no-private-repo-names`,
  and the two consultations `text-guards` and `text-literals`); and the
  built-in that judges a **destination** (`prevent-unowned-target`).
- `git.hooks` or `files.*` beside the destination-judging built-in is refused,
  because nothing there hands it a destination.

A pattern rule at this seam may also say **which subjects** it is asked about,
with `subjects` — a list drawn from `text`, `title`, `path`, `ref`, `argv`,
`tool`, `status` — and the filter narrows every kind of checker the same way.
Absent means every subject. `subjects` anywhere but beside `command.before` is
refused, because nothing else hands a rule a subject that has a kind:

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
rule runs at the shim seam only; `seams`, below, can add the others.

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

Absent means the default for the kind:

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

Leaving `text` out, as above, keeps a commit message that only *mentions*
`gh release create` from being refused.

**At the text seam, a pattern rule is handed two subjects**: the text, as kind
`text`, and its first line, as kind `title` (reported as `in subject line`).
The first line is read as `git log --format=%B` prints it, so a blank subject
is judged as blank, and a leading blank line that git's cleanup would drop at
`commit-msg` is not dropped here. Guards and prose rules at that seam read the
whole text as prose.

**At the hook, a pattern rule is handed two subjects**: the call's strings, as
kind `text`, and the tool's name, as kind `tool`. A rule that refuses a call
by what it *is* names `tool` in `subjects`, so a body that only mentions the
command is not refused. Which tool names correspond to which command is
written in the rule's own pattern. A rule naming `argv` is handed the commands
of a shell call as well: see
[`argv_subject`](#judging-the-command-line-itself-argv_subject).

`text-guards` and `text-literals` are the dispatches of `uphold guard --text`
and `uphold scan --text` as built-ins: every text-capable guard the policy
declares, and every literal rule plus the running-host fallback. They are
consulted in-process, where `exec = "uphold guard --text -"` would be answered
by whatever `uphold` PATH reaches. They judge text only, so `command.before`
is the only place a rule may put them; a declaration at a git hook or in a
scan is refused at load.

A text-capable built-in may have `command.before` and no `git.hooks`. A
repository whose own commits cite its issues puts `no-private-repo-names`
there only, so the citations are refused in what is published to a forge and
not in every commit message.

### One command, more than one flag vocabulary

A `[[shim]]` names one `text_flags` for a whole command, but one flag can mean
different things on different verbs. On `gh`, `-c` is a **boolean** on
`pr review` — "Comment on a pull request" — and **takes a value** on
`issue close` — "Leave a closing comment". Name it once for the table and one
of the two is read wrong:

* named — `gh pr review -c -b "body"` reads `-c` as consuming `-b`, and the body
  being published goes unread;
* not named — `gh issue close --comment "text"` publishes with nothing in front
  of it.

A second `[[shim]]` for the same command is refused at load. A table instead
carries entries for the verbs whose grammar differs:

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

`match` takes the same `verb:noun` and `verb:*` spellings the table's own
does. An entry naming a verb the table does not match is refused at load.

**The entry's lists replace the table's** for the verbs it names, rather than
adding to them, as with `allowed_scripts`. A union would read flags the verb
does not accept, such as `issue close --body`.

`text_flags`, `title_flags`, `message_flags`, `file_flags`, `path_flags`,
`skip_flags`, `web_flags`, `argv_subject`, `editor`, `editor_unless` and
`inert_flags` may be overridden. `target_flags` may not, because `-R`/`--repo`
means the same thing on every verb. An entry that leaves `argv_subject` or
`editor` out keeps the table's value; the lists are replaced whether given or
not.

On `gh pr merge`, `-t` is `--subject`, the merge commit's subject. The command
opens an editor only from its interactive prompt ("Edit commit message"), and
the prompt runs only when no merge method and no `--auto` is given and the
terminal can prompt. `--auto` only enables auto-merge, and GitHub composes the
message when it merges later. `--help` and `--disable-auto` merge nothing at
all:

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
flag spelt off and does not count. `inert_flags` lists the flags under which
the command publishes nothing — it prints usage, or turns a setting off — so
under any `editor` no editor opens and nothing is said about a message;
`--disable-auto=false` is spelt off the same way. Any of the three fields on a
table with no `editor_env`, `editor_unless` beside any `editor` but
`interactive`, or `inert_flags` beside `never`, is refused at load.

### Judging the command line itself: `argv_subject`

For a rule about the invocation rather than the text it carries, such as "no
release is cut by hand", `argv_subject = true` on a `[[shim]]` adds one more
subject of kind `argv`: every word after the command's own name, joined by
single spaces (`release create v1.2.0 --notes x` for
`gh release create v1.2.0 --notes x`), beside the flag values.

Two seams hand a rule an `argv` subject: the shim, and `uphold hook` for each
command a harness's `Bash` call would run. Any other tool call hands the
tool's name as a subject of kind `tool` instead (see
[`seams`](#seams--which-published-text-seams-run-a-rule)); `--text`, the git
hooks and the scan receive text and have no `argv` to hand a rule. A rule
meant for it names the kind so the flag values are not asked the same
question:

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

`files.baseline` names a file of repository-relative paths a rule excuses. An
entry that no longer matches is reported as stale.

A baseline holds **debt**, such as eight modules awaiting one migration, where
one reason in the file's header covers every entry, and **exceptions**, the
places a rule is simply wrong, where each entry needs its own reason. So an
entry may be signed:

```text
# the places this rule is wrong
src/cli/top.py | alice | a two-column key/value list; a table reads worse
```

The form is `path | owner | reason`. A `#` at line start is a comment.

Set `baselines_signed = true` at the top of the policy to require it; the
default is off. Unsigned entries are then reported at the same tier as stale
ones.

A signed entry still goes stale.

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

The text is a literal and not a pattern, so it excuses only what it names.
Inside the quotes `\"` and `\\` are the only escapes, and `|` is text. A match
spanning lines cannot be named this way; excuse its path. The entry is refused
on a `path_regexp` or `require_regexp` rule, whose hits carry no matched text,
and beside a path entry for the same path, which already excuses it. Under
`redact_matches` a report prints the entry's text as `[REDACTED_MATCH]`.

### A rule may declare a floor under what it selects

`files.min_selected = N` fails the rule when its selection comes in under `N`
files, naming the floor, the count and the keys that produced the count.

Without a floor, a rule that selects nothing passes, whatever its check:
`policy checks passed` is reported by `regexp`, `require_regexp`, `max_lines`
and `prose_regexp` alike. `require_regexp` is the most exposed, because it
insists that something is there: a `glob` narrowed past the files it was
written for is not reported at all.

|---|---|---|

A missing `include` root is not this case: it refuses the run with exit `2`,
naming the rule and the root. A root that cannot be inspected, such as one
under a directory the user may not search, also exits `2`, with the I/O error.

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

`1` states *this rule still selects something* and is what most rules want; a
repository whose selection must cover four workflow files writes `4`. `0` is
refused at load, because every selection meets it.

**Every check whose selection the scan builds reads it.** It is refused on a
**guard** built-in carrying `[rule.files]`, such as
`prevent-unusual-unicode-in-files` scoped to `docs/`: there the table is a
scope applied to one path at a time, and no count is taken. The three
built-ins the scan does select for — `links-resolve`, `anchors-resolve`,
`commands-resolve` — accept it, and it counts *files* where `require_any_link`
counts links and `require_any_anchor` counts anchors. A `links-resolve` rule
may hold both; a glob typo is caught by the one that counts files.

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
pins members of its own is followed the same way, at every depth.
`git ls-files --recurse-submodules` is not used, because it silently skips
submodules git marks inactive.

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

The direction is one-way: run in a member with no policy of its own, uphold
stops at the member's root rather than loading the superproject's.

`files.reach` is refused on a guard built-in's `[rule.files]`, as
`min_selected` is. `uphold rules --effective --json` carries
`"reach": "pinned"` on a rule that declares it, and nothing on one that does
not.

### A rule may not be about its own declaration

A policy file is a tracked file, so a rule's `regexp` and `require_regexp` are
inside the corpus that rule scans, and an unanchored literal matches the line
it is written on:

| field | must find | a self-match is |
|---|---|---|
| `regexp` | nothing | a finding that is always there, naming the rule instead of the tree |
| `require_regexp` | something | a pass that is always there, exempting the policy file forever |

**A rule that matches its own declaration *and* selects the file that
declaration is in is refused at load.** Both halves are required: a pattern
matching its own text is harmless under a rule that cannot reach `policy/`.
The test reads `include` exactly as the scan does, by path component:
`policy`, `./policy` and `policy/` are one scope, and `.`, `./` and the empty
string are each the whole tree.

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

An anchored pattern such as `^Status:` needs no other cure: the line it is
written on begins with `regexp`. A one-character class written to avoid a
self-match (`^Sta[t]us:`) is unnecessary.

This applies to the policy's own rules only, not to those from a bundled set
or an `inherit.paths` file.

## `uphold scan` — the content policy

Evaluates every rule over the repository's own files, using ripgrep's search
libraries.

Exit codes: `0` clean, `1` violations, `2` the check could not be made. A
reader that closes the pipe (`uphold scan | head`) is not a failure: the rest
of the output is dropped and the exit code is unchanged. A write that fails
for any other reason is `2`, because the report did not reach its destination.

**What "the repository's own files" means is what git tracks.** The globs in
`[rule.files]` are applied to `git ls-files`, not to a directory walk, so a
tracked file that an ignore pattern also matches — in `.gitignore`,
`.git/info/exclude` or the operator's *global* ignore file — is still read. In
a directory git has no index for, the tree is walked with **no** ignore file
consulted, which selects a superset of what would be tracked.

**A submodule is its own repository**, so its content is not among a rule's
files: the gitlink is a pointer, and the scan passes over it. A rule that
declares `files.reach = "pinned"` claims that content too. See
[A rule may reach the content its repository pins](#a-rule-may-reach-the-content-its-repository-pins).

A path a rule selected and could not open — an unstaged deletion, a sparse
checkout, a directory this process may not enter — is **named on stderr and is
exit `2`**, after every other rule has reported. A finding outranks it: `1`
when something was found, `2` when nothing was found and something could not
be read, `0` only when the whole selection was read and was clean.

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

`inherit.sets` names the bundled sets to inherit. There is no `true`
shorthand. Twenty-two are compiled into the binary and mirrored in
[`policy/base/`](../policy/base), each **named by what it refuses**:

| set | refuses |
|---|---|
| `process-residue` | authoring and process residue in committed content — conflict markers, home paths, dated and status metadata, tracker and thread references in documentation, private data paths — and the residue a process leaves in the policy file itself: a rule transcribed out of a set. **Installs `pre-commit` and `manual`**, and the two report different things |
| `code-residue` | a tracker reference in a source, configuration, build or packaging file: the tracker rule of `process-residue` over every file that is not Markdown, reST, plain text or a stylesheet, under its own id. **Installs `pre-commit` and `manual`** |
| `credentials` | credential material a commit scanner does not own — populated environment files, browser profile and session stores. Secret shapes (private keys, service tokens, literal credential values) are gitleaks' job: inheriting it also turns on the gitleaks section of [`uphold supply-chain`](#gitleaks-which-owns-secret-shapes) |
| `unmanaged-pins` | a version pinned where no manifest holds it — a shell install line, a `releases/download/vX.Y.Z` URL, a versioned `curl` or `wget` |
| `host-identity` | the machine the author is standing on — its username, home path, hostname and default route, read at scan time and searched for in content |
| `broken-links` | a markdown link naming a path that does not exist or leaving the repository, and a selection that yields no links at all. Text inside fenced blocks and inline code spans (any backtick-run length) is literal and not read as a link |
| `captured-fixtures` | a test fixture holding a non-ASCII letter, mark, digit or space, or a symbol or punctuation mark that belongs to one writing system or is East Asian wide, as the one signal that a capture from a live upstream survives redaction; symbols and punctuation every script shares pass |
| `doc-claims` | a document whose anchored fact disagrees with the record it names — a value the record does not hold, a key that is not there, a source or captured artifact that is absent |
| `default-token-grant` | a GitHub Actions workflow with no top-level `permissions:` block, whose `GITHUB_TOKEN` is therefore scoped by a repository setting rather than by the workflow |
| `hand-rolled-toolchain` | a host tool installed by hand where a version manager was available — a `curl \| tar` download-and-unpack, and the `$HOME/.local` symlink that puts its output on PATH. Silent on `curl \| sh` (a version manager's own bootstrap), on a host-prerequisite manifest, and on distro packages |
| `comment-facts` | a measurement of your own data stated in a source comment, where no anchor can ever recount it — `# 60 s timeout`, `// ~127 MB of rlib`, `# 3 of 5 done`. Read only on lines whose first token opens a comment, in source files by extension. Lets through a version (`v1.14.1`, `Go 1.25`), a date (`2026-09-04`) and a citation (`ADR 0005`, `issue 101`). It cannot tell your data from a platform constant, an enforced limit or a worked example, so the reader decides. The fix is to drop the measurement, move it to the commit or pull-request body, or give the code a named constant the comment points at; never spell the digits out as words. Its second rule refuses a comment that says only what the next line says — `# the runner is ubuntu-latest` over `runner = "ubuntu-latest"` — by the `trivial_comments` test, over every file kind that check can read, tests excluded; the fix is a why, a constraint or a consequence, or deletion. **Installs no git hook** |
| `commit-message-residue` | authorship markers and unusual characters in the message a commit records — **installs `commit-msg`** |
| `unnamed-removal` | a function the change removes and the commit message does not name — **installs `commit-msg`**. A file the parser could not read is exit `2` unless the diff saw the removal anyway |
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

`invisible-characters` reads the tree at four stages and is the slowest hook,
and `unreviewed-history` runs before every commit. Two sets require a
top-level declaration before they run:

```toml
owner = "your-org"          # at the top of the policy file
visibility = "public"       # ditto

[inherit]
sets = ["unowned-push", "private-names"]
```

Both are top-level fields rather than rule parameters, because a rule arriving
from a set cannot be handed a parameter (see [built-in
parameters](#built-in-parameters)).

`owner_required = true` on the rule makes the omission an exit `2` rather than
a guard that reads the answer off `origin`. `allowed_owners` or
`allowed_repos` satisfy it too.

`visibility_required = true` does the same for the other fact. Left to
themselves, the private-name guards ask the forge whether this tree is public,
which answers `unknown` with no token or no network, and answers about the
visibility a repository has *today*. `visibility = "private"` is a real
answer, not an opt-out: it says the condition does not hold here.

**`stale-visibility` checks the declaration.** Without it, a repository
flipped to public goes on saying `private`, with the private-name guards
standing down over a tree everybody can read. It is a separate set because it
reaches the network.

The rule refuses **one direction only**, because no probe can prove a
repository is private: a `404` is a private repository, a deleted one, a
renamed one, or a request that carried no credentials.

| declared | what the forge says | outcome |
|---|---|---|
| `public` | not asked | passes, and says no request was made |
| `private` / `internal` | `public` | **refused**, naming the flip |
| `private` / `internal` | `private` / `internal` | passes |
| `private` / `internal` | nothing it could be asked | **exit `2`** — never "confirmed private" |
| nothing declared | not asked | **exit `2`** — no claim to check |

A failed lookup never settles the answer: the declaration stays the input, and
the probe only ever refuses.

**Two different "unknowns", and only one of them is `refuse_unknown`'s.** A
forge that *answers* `404` has said that no repository visible to this client
has the name. A forge that could not be asked — no `gh`, no credentials, a
rate limit, no network — has said nothing:

| what happened | outcome |
|---|---|
| forge answers `public` | passes |
| forge answers `private` / `internal` | refused |
| forge answers `404` | reported; refused only under `refuse_unknown` |
| forge could not be asked | **exit `2`** — always, whatever `refuse_unknown` says |

The shim seam's `scope = "public-target"` treats the bottom row the same way;
see [the shims](#uphold-shim--the-shims).

So **`gh` must be authenticated wherever these rules run**, CI included. In a
GitHub Actions job that means `GH_TOKEN: ${{ github.token }}`; the job token
reads this repository and public ones and answers `404` for everything else. A
job without a token exits `2`.

`private-names` does not turn `refuse_unknown` on, because every invented name
in a document or test fixture is a `404`. Turn it on per repository after
naming those in `public_repos`.

**A name on a host that is not GitHub.** `gh` is asked about github.com only;
a name on a GitHub Enterprise host such as `github.acme.com` is not asked of
it. What happens to any other `host.tld/owner/repo` depends on **whose name it
is**:

| the owner segment | outcome |
|---|---|
| a declared `private_owners` owner, or the policy's own `owner` | **exit `2`** — could-not-look, printed beside any finding |
| anybody else | reported as unresolved; refused only under `refuse_unknown` |

Any other `host.tld/a/b` is usually a DOI, a license URL or an article with
the shape of a repository name.

`foreign_hosts` is how a repository says a host is not a forge at all, which
quiets both rows:

```toml
foreign_hosts = ["git.acme-internal.example", "*.sr.ht"]
```

These are host globs, matched case-insensitively. A rule may write its own
list, which **replaces** the policy's top-level one for that rule. Both
**extend** the built-in list, which holds only hosts that serve no
`owner/repo` path for anybody, such as `claude.ai`, whose session links have
that shape.

For `doc-claims`, a document that leans on a value carries a marker naming
where the value lives:

```markdown
<!-- fact-anchor: source=config/services/db.yaml key=read_path states=api -->
#    fact-anchor: source=config/accounts.toml key=sbi.tier states=broker
//   data-anchor: artifact=captures/*/filing.json states=the issuer's own NAV
```

`source` is a repository-relative YAML, TOML or JSON file and `key` a dotted
path into it, where an integer segment indexes a list and a negative one
counts from the end. `states` is the value the prose relies on and **runs to
the end of the marker**, spaces included, with a trailing `-->` or `*/` not
part of it. A null renders as `none`, a boolean lowercase.

`artifact` is a glob, and a `data-anchor` is checked only for **presence**:
the value inside is never compared.

Unlike `broken-links`, this set does **not** set a floor by default. Zero
anchors is a valid state, so `require_any_anchor = true` is opt-in.

`process-residue` rejects GitHub issue and PR URLs and numbered tracker
references in documentation — Markdown, reST and plain text — under
`no-task-tracker-references`. The same pattern over every other tracked file —
source, configuration, scripts, packaging, including systemd `Documentation=`
fields, but not CSS, Sass, Less or Stylus, where a hash and digits is a color
— is `no-task-tracker-references-in-code`, the one rule of the `code-residue`
set. The two exclude each other's files, so a line is under exactly one of
them. Keep the durable explanation in the repository; issues can point to
code, but code must not require an issue to explain it. Captured logs, bug
reports, and benchmark results belong in issues. Benchmark programs and
synthetic fixtures belong in the repository. Git history owns edit dates and
change history; tracked files describe the current contract.

`no-process-history-references`, in the same set and over the same
documentation globs, refuses the narrative form alone — a sentence that says a
point was settled in a discussion, in an issue, a thread or a PR, and names no
record. The record-naming forms, in any case of `issue` and `pr`, belong to
the tracker rule, so no line is reported twice.

The static checks recognize tracker references, authoring-date headers,
changelog filenames, and log filenames. A pasted bug report, benchmark result,
or narrative edit history needs review to find. Both tracker rules retain the
set's test directory and Go test exclusions for synthetic examples, and
exclude `testdata`. Date and log rules exclude `tests/fixtures`,
`test/fixtures`, and `testdata`. Unqualified all-uppercase identifiers are not
treated as repository shorthand, and bare numbers need prose context, an
opening delimiter, or a list separator (a comma, semicolon, or slash) before
them, so standards citations remain valid and a citation list that names its
repository once is read to its end. After a separator, three or six digits
followed by a closing paren, a semicolon, a comma, a percent sign or a
percentage are a color, as in `color-mix(in srgb, #000 20%, white)`, and are
not read. Other legitimate literal uses need a scoped override.

The binary lists what a set contains:

```sh
uphold rules --set process-residue           # the set's rules, one per line
uphold rules --set process-residue --json    # the same set, field for field
uphold rules --sets --json                   # every bundled set, field for field
```

A set ships compiled in, so a pattern edited between two releases changes what
is refused in every repository that inherits it, **with no diff in any of
them**. The JSON form shows it:

```sh
diff <(uphold-1.1 rules --sets --json) <(uphold-1.2 rules --sets --json)
```

The same document is committed here as
[`policy/base/sets.lock.json`](../policy/base/sets.lock.json), and a test
refuses a tree where it has drifted from what the binary would install.

### What a bundled set may install

What a set may install is a ceiling declared in the set:

```toml
[set]
stages = ["pre-commit", "manual"]   # empty (the default) means: no git hook at all
commands = ["gh", "git push"]       # empty (the default) means: no command at all
```

A rule in a bundled set declaring a hook outside that list is refused at load.
Beside the ceiling, a set's top level may carry one default for the policies
that inherit it: `private_owners_file`, with `private_owners_optional`, which
the policy's own top-level line overrides — see [where the owner list
lives](#where-the-owner-list-lives). No other top-level field is adopted from
a set. `commands` is the same ceiling for the shim seam: the `command.before`
lines the set's rules may name, matched **verbatim**: `"git push"` does not
admit `"git"`. The ceiling grants no shim: a set declaring `[[shim]]` is
refused outright, and a repository inheriting a set whose rules name a command
it has no `[[shim]]` for is refused at load with the table to write. A new
guard gets a new set name rather than joining an existing one, because a guard
arriving with a version bump would refuse commits in every inheriting
repository at once. `[set]` in a repository's own policy, or in an
`inherit.paths` file, is refused.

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
content and invalid policy all fail with exit 2, with no fallback to the
latest revision. Each load fetches into a fresh temporary bare repository and
removes it afterwards; network access and Git credentials for private sources
must therefore be available wherever the policy runs. Git's normal credential
helpers and URL rewrites apply. Terminal and askpass credential prompts are
disabled; HTTP transfers below one byte per second for 30 seconds abort. No
checkout, submodules or source repository hooks run.

Only rules are adopted. Remote files may not declare their own `[inherit]`,
`[override]` or `[[shim]]`. The same holds for an `inherit.paths` file, and
any other top-level line in either kind (`owner`, `visibility`,
`private_owners_optional`, `foreign_hosts`, `redact_matches`,
`allowed_scripts`, `baselines_signed`) is refused at load, naming the line.
Org-wide shim inheritance is therefore unsupported. `rules --effective` shows
each remote rule's repository, commit and path; `--json` includes them in its
`remote` object, preserved when an override adjusts the rule. An own rule that
replaces the inherited id has its own provenance instead.

`inherit.disabled_rules` drops an inherited rule, and naming an id nothing
inherited defines is an error. `inherit.paths` merges extra policy files,
repository-relative, after the bundled sets. A path must stay inside the
repository: an absolute path, one that climbs out with `..`, and one that
resolves outside through a symlink are each refused at load with exit 2. A
member that inherited `../policy/rules.toml` would pass inside its
superproject and fail in a standalone clone.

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
every field the override does not name. An override may carry:

| field | effect | refused where |
|---|---|---|
| `files.include`, `files.exclude`, `files.glob` | replaces the set's value | — |
| `command.before_append` | adds commands to the set's `command.before` | the rule stands in front of no command, or already names the entry |
| `allow` | adds allowances to the set's list | the rule's built-in reads no `allow` |
| `require_any_link` | sets the `links-resolve` floor | the rule is not `links-resolve` |
| `message` | replaces the wording | — |

`uphold rules --effective` prints the fields an override changed beside the
rule (`[override: allow, message]`, and `"overridden"` in `--json`), so a
reworded message reads as this repository's. A tightening the set ships later
reaches the adjusted rule on the next pin bump, which it cannot do for a full
copy under the same `id`.

`--json` also names each rule's `files.baseline` as `"baseline"`, where one is
set, so a review gate that reads the rules from a base and the tree from a
head need not parse the policy files itself.

Four shapes are refused at load, each naming the table:

- an override carrying any other key, such as `regexp`, `builtin`,
  `command.scope` or `files.multiline`, with the fields it may carry listed. A
  change to what the rule matches is written as `[rule.<id>]` in full;
- an additive field with nothing to adjust, per the table above, or an empty
  `allow` or `command.before_append`;
- an override of an `id` nothing inherited defines, or one that
  `inherit.disabled_rules` drops;
- an override beside an own `[rule.<id>]` of the same `id`.

An `[override]` table in a bundled set or an `inherit.paths` file is refused
too: it belongs in the policy whose `[inherit]` line brings the rule in.

A rule from a set appears in no file of the repository it runs in, so two
things are printed:

- **A refusal names the set it came from**:
  `guard refused: no-merge-commit [set: unreviewed-history]`.
- **A same-id rule that changes the CHECK is reported at load**, on stderr, as
  a note and not a refusal: replacing a compiled-in `builtin` with a `regexp`
  of your own under the same id still reconciles every claim naming it.

`no-hand-copied-base-rule` (shipped in `process-residue`) refuses a rule
written out by hand under an id a set already ships, from a set the repository
does not inherit. It names the id, the owning set, and what else inheriting
that set would bring. A rule of the same id from a set the repository **does**
inherit is the documented override and stays silent.

It runs at two stages:

| stage | what it reports |
|---|---|
| `pre-commit` | only the ids **this change adds**, against the policy file at `HEAD` |
| `manual` | **every** transcription in the policy — the sweep |

Refusing the *addition* at `pre-commit` lets the hook arrive without refusing
any existing commit.

To see which rules a repository runs, ask the loader:

```sh
uphold rules --effective          # every resolved rule, and where it fires
uphold rules --effective --json   # the same, for a program
```

The JSON is one array of `{"id": ..., "git_hooks": [...], "seams": [...]}`, in
the order the engine resolved them.

`seams` is one or more of `scan`, `guard`, `shim`, `hook`, `text` and
`guard-text`. The loader refuses a rule nothing runs, so it is never empty.

`text` is `uphold scan --text` and `guard-text` is `uphold guard --text`. Only
`guard --text` runs the text guards, such as `citations-linked`. A rule's own
`seams` field still names both commands as `text`.

Two examples:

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
declares is never invoked, and a shim no checker names passes text nothing
read.

```sh
uphold scan                 # the tree
uphold scan --text -        # a commit message, a release note, a PR body
```

`--text` reads text that never becomes a file. It runs the
`forbidden_literals` rules and every
[`prose_regexp`](#prose_regexp--the-sentence-not-the-file) rule that declares
`command.before`, which is how a shape refused in a pull-request body is also
refused in the commit message `uphold-scan-text` reads at `commit-msg`. A
`regexp` rule, unless its
[`seams`](#seams--which-published-text-seams-run-a-rule) names `text`, and a
prose rule that names no command are not run here: they are scoped to paths.

Text that is not UTF-8 is exit `2` naming the offset. The built-in
host-identity rule is added unless one of the declared rules is itself
`forbidden_literals = "running-os-identity"`; any other `forbidden_literals`
rule does not switch it off.

### `comment_regexp` and `trivial_comments` — the comment, not the line

Both parse the file, in Rust, Python and Go, and read comment nodes. `regexp`
reads bytes, so `let marker = "// TODO";` is a hit for a rule about `// TODO`;
here it is a string literal.

Both also read files no grammar here parses: TOML, YAML, shell (`sh`, `bash`,
`zsh`, `fish`), ini and `cfg`, and a dotfile with no extension (`.gitignore`,
`.editorconfig`). In those a comment is a line whose first non-blank character
is `#`, and only that — a `#` after code may be inside a value
(`color = "#fff"`), so a trailing remark is never read. The shebang opening a
script is not a comment. A rule that selects only files of no readable kind is
refused, so a bundled rule names every readable extension in its `files.glob`
and no other.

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

**Documentation comments are excluded from both.** `///` and `//!` are
published output, and acting on a finding there would delete a public item's
documentation. The grammar marks them.

Rust is the only one of the three whose grammar marks them. Python has no such
syntax, and Go's godoc comment is spelled `//` like every other, so in Go
every comment is an ordinary one.

`trivial_comments` is a subset test: a comment fails when every word it
contributes is a word the statements beneath it already name, counting their
string literals. `// Stop and disable dnsmasq` over `systemd::stop("dnsmasq")`
and `systemd::disable("dnsmasq")` fails; the same comment with a reason
attached does not. The code it is judged against runs from the comment to the
next blank line or the next comment. In a `#`-commented file the code is the
one line beneath the comment, its identifiers split on case, underscore and
hyphen and the words of its values counted: `# the runner is ubuntu-latest`
over `runner = "ubuntu-latest"` fails, `# the cheapest runner` over the same
line does not.

Eight shapes are left alone: a trailing comment on the same line as code, one
line of a multi-line comment run, a separator (`---`, `===`, box drawing), a
worked example (containing `=` or `→`), a parenthesized aside, a comment
holding a link, one holding a number with a unit (that is a measurement, and
the `comment-facts` set has the rule for it), and one with more than six
content words. A tree that wants its separators gone writes a
`comment_regexp`.

There is no fixer: a comment worth deleting is usually worth replacing with
the reason the code is that way.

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

Every source is asked once per process, and later texts read its output or its
failure. The built-in sources shell out to `uname` and `ip` on the same terms.

**The default ignore list.** Some literals are never searched for, because
they describe a machine's *kind* rather than its owner. `ignore_literals`
extends the list per rule, and the defaults are:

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
  three characters or all digits
- any hostname segment that names a package the repository locks: a
  `[[package]]` `name` in a tracked TOML lockfile (`Cargo.lock`, `uv.lock`, a
  uv script's `<script>.lock`, `poetry.lock`), because a file that depends on
  the package must name it. The whole hostname, the username and the home path
  are searched for whatever a lockfile holds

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

It is separate from `allowed_scripts`: encoding is a property of the bytes,
script of the decoded text. They compose, so a Shift-JIS file covered by both
is decoded under its declared charset and then script-checked as text.

**Every check reads the declaration, not only `allowed_scripts`.** A selected
file is decoded once — as UTF-8 where it is UTF-8, under a covering `encoding`
rule where one selects it, by its byte-order mark otherwise — and the text is
what `regexp`, `forbidden_literals`, `require_regexp`, `comment_regexp`,
`prose_regexp` and the script check all read. A file whose bytes nothing can
decode goes into the unreadable list: reported beside the findings, exit `2`,
and never a pass. A binary file is the one skip.

### `redact_matches` — the finding without the text

```toml
redact_matches = true    # at the top of the policy file
```

Prints the rule and the location of every hit and **not the matched text**.
Without it, a `forbidden_literals` rule refusing a hostname writes that
hostname into a CI log every time it fires. With redaction enabled, literal
findings omit the source label because it can contain the literal. A malformed
path baseline entry is reported by file, line number and reason without
quoting the entry.

Off by default, because a reader has to reproduce a redacted finding locally
before acting on it. It is a policy field, not a rule one.

### `max_lines` and `max_bytes`, and the baseline that ratchets them

These run over whatever `files.*` selects, Markdown and workflow YAML
included, and take a baseline.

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

Lines are what a reader feels, and longer lines defeat a cap on them; bytes do
not move when a paragraph is rewrapped. A file that should be bounded both
ways gets two rules.

A baseline holds one `path count` per line, in that rule's own unit: bytes
under `max_bytes`, lines under `max_lines`. A listed file is held to **its own
number** instead of the limit and fails when it grows, so what is already
oversized is frozen rather than exempted.

A baselined path the rule no longer selects is reported.

Not to be confused with [`[review] max_lines`](#the-review-tier), which budgets
the compiled review document rather than a file a rule selects.

### `prose_regexp` — the sentence, not the file

A rule about how a **sentence** is written needs the prose, which is a wrapped
paragraph in a document and a run of `//` or `#` lines in a source file.
`prose_regexp` is handed the prose, one **span** at a time — one run of it,
unwrapped onto a single line, carrying the line the run starts at.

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

Two consequences. **A wrapped sentence still matches**: the lines of a
paragraph are joined before the pattern sees them, so `files.multiline` is
refused beside `prose_regexp`. And **a file of any other kind contributes
nothing**, silently, because `files.include = ["."]` over a mixed tree is the
normal thing to write. Give a prose rule a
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

**Doc comments are included**, unlike in `comment_regexp`, because a published
sentence is what a style rule is for.

**The seams.** `files.*` runs it in `uphold scan`. `command.before` runs it at
the shim, where the subject — a pull-request body, an issue title, a branch
name — is read as whole-text prose, so a fenced example in a body is an
example there too. A prose rule standing in front of a command is **also
consulted by `--text`**, for `uphold scan` and `uphold guard` alike, and by
[`uphold hook`](#uphold-hook--the-caller-that-spawns-no-process) over the
strings a pending tool call was about to send. A prose rule with no
`command.before` is left out of both, because it is scoped by `files.*` to
particular paths.

`UPHOLD_ALLOW=<rule-id>` is the waiver for a sentence the rule is wrong about.

### What `allowed_scripts` reads

The Unicode **Script** property (UTS 24) of every alphabetic character.
`Common`, `Inherited` and `Unknown` — punctuation, digits, combining marks —
are never the subject, and declaring them is refused.

Values are **Unicode script names as regex engines spell them**:
`allowed_scripts = ["Hiragana"]` admits exactly what `\p{Script=Hiragana}`
matches. An unknown or miscased name is refused at load with the standard
spelling suggested — `latin` proposes `"Latin"`, `old italic` proposes
`"Old_Italic"`.

`allowed_scripts` at the top level constrains every file no scoped rule
selects. A scoped rule's list **replaces** it for the files that rule selects:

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
into `src/` fails, attributed to this rule. `false` (the default) is the
forward-only check. A script admitted by the top level, or by another rule
selecting that file, stays admitted: Latin above passes everywhere on the
top-level grant.

**A file the check cannot read is reported, never skipped.** Bytes an
`encoding` rule declares are decoded under that declaration and their scripts
judged; bytes nothing declares are exit 2, with the cures named: declare the
charset, exclude the file, or mark it not text in `.gitattributes`.

**What this catches is a script with no business in the text** — a Cyrillic
small a, `U+0430`, sitting inside an otherwise ASCII word and rendering as one
of its letters. It is not a check on which language the prose is written in.

### `commands-resolve` — a command a reader would run

This built-in refuses a documented verb the command does not dispatch on.

```toml
[rule.doc-commands-resolve]
builtin = "commands-resolve"
message = "Name a verb the command dispatches on."
command_sources = ["cmd/{}/*.go", "scripts/{}.rs"]

[rule.doc-commands-resolve.files]
glob = ["*.md"]
```

**`command_sources` is a pattern, not a table of names.** `{}` stands for the
command's name and is captured out of the path. A command's verbs are read
from the files its own pattern selected and no others, so a sibling binary in
the same repository cannot lend it verbs.

**It parses the dispatch; it does not run `--help`.** Running the binary needs
a build and risks executing the verb. `case "sync":` is how the command
accepts the verb, so it cannot be stale without also being broken.

**A command must agree with itself before it judges anyone.** A command judges
documents only when two independent readings of its own sources agree: the
string labels of its dispatch, and the verbs its own usage block names. When
they disagree the command is **counted, named and skipped**, and the count is
printed every run.

```text
doc-commands-resolve: 3 command(s) discovered, 2 judged, 1 skipped
doc-commands-resolve: not judged: session (no dispatch this parse can read)
```

**Zero judged is exit `1`, not a pass.** It means a renamed directory, a typo
in the glob, or a grammar that stopped matching.

A dispatch is read with tree-sitter and recognized by its structure:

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
more directories, a pattern with no `/` matches at any depth, and a leading
`/` anchors it at the repository root. `*/cmd/{}/**/*.go` names both
`tool/cmd/foo/main.go` and `tool/cmd/foo/sub/x.go`.

It **refuses at load** `?`, bracket classes and brace alternation; a `*`
beside the placeholder or a backslash before it; and a leading `!` or `#`,
which selection reads as an exclusion or a comment. A path selected and not
nameable anyway — `cmd/.go` under `cmd/{}.go`, where the `*` matched nothing —
is reported as a failure, never dropped from the count.

What it deliberately does not do:

- **Only code**, a fenced or indented block or an inline span, and only where
  the command is the **first token** of the span. A sentence or an ASCII
  diagram that happens to contain the same two words in a row is not read as
  an invocation.
- **No bundled set ships it.** The rule needs a `command_sources` pattern that
  describes one tree's layout, and a rule arriving from a set cannot be handed
  a parameter.

Known limits:

- A flag that takes a **separate** value hides the verb behind it:
  `fg-registry --workspace here sync` reads `here`. `--flag=value` is
  unambiguous and passes through.
- A binary whose name lives in a manifest rather than in its path is not
  discoverable by a path pattern. `src/bin/{}.rs` works; a single-binary crate
  whose name is set in `Cargo.toml` over `src/main.rs` does not.

## `uphold guard` — the guards

`uphold guard --stage STAGE` runs the guards declared for that stage. A
content rule reads the tree; a guard reads an **act** — the message about to
be recorded, the identity about to be stamped on it, the range about to be
pushed.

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
| `removed-function-named` | a commit that removes a function — a Rust `fn`, a Python `def`, a Go `func` or method — whose message does not name it. It judges **evidence** from the compiled-in providers (the parser over `HEAD` and the index, a pattern over the staged diff, the message), and the refusal names the file, the function and which provider saw it go. A staged file the parser could not read is exit `2` unless the diff pattern found a removal in it, and two parsers disagreeing about one function is a refusal naming both. See [the evidence layer](DESIGN.md#evidence-what-a-provider-reports-and-what-a-policy-may-read) |

Declared like any other rule, in the same file and the same id namespace.
**`git.hooks` is the whole registration.**

`prevent-unusual-unicode` refuses what a reader cannot catch by reading. It is
Unicode Technical Standard #39 (Unicode Security Mechanisms), done by the
`unicode-security` crate, plus the invisible set the file guard bans:

- **A character that draws nothing**, on every line and at every seam: the
  controls other than tab and newline, the zero-width characters, the
  bidirectional overrides and isolates (the "Trojan Source" set,
  CVE-2021-42574), the fillers, a variation selector that selects nothing — the
  same set `prevent-unusual-unicode-in-files` bans in content.
- **A mixed-script confusable**, in a commit's **subject line** only: a word
  (a run of letters and the marks on them) that is not single-script, where a
  letter from its minority script is drawn like a letter of the majority's. A
  Cyrillic small a (U+0430) in a Latin word is refused, and the report names
  `CYRILLIC SMALL LETTER A`, its column and the script it came from. On a tie
  (one letter of each script) the letter drawn like the other script's is the
  one named. The East Asian scripts count as one writing system, as UTS #39's
  augmented sets make them (Han with kana, with Hangul, with Bopomofo), so
  kanji and kana in one word pass. A run of East Asian letters and a run of
  Latin letters are two words where they meet, so an `API` or `README` run
  straight into a Japanese or Chinese subject passes. A skeleton made only of
  characters no script owns (the kanji for "one" skeletons to the katakana
  prolonged sound mark) is not "drawn like" any script.

  The exception at that boundary is U+3007 IDEOGRAPHIC NUMBER ZERO, which is
  Han with a Latin `O` for its skeleton. A run of it is read by two rules in
  order, looking at the nearest letter after the run and before it in the same
  word; marks and letters no script owns (such as the prolonged sound mark
  U+30FC) are skipped. (1) Before a Latin letter it joins that Latin word
  whatever comes before it: `g` + U+3007 + `od`, U+3007 + `K`, and a kanji or
  kana run (a kanji numeral included) + U+3007 + `K` are refused. (2)
  Otherwise it is read with the letter before it when it is drawn as that
  letter's script. After a Latin letter it is Latin, so `TOD` + U+3007 +
  U+4E00 U+89A7, `TOD` + U+3007 + kana, `HELL` + U+3007 U+3007, and `g` +
  U+3007 + a Cyrillic `o` are refused. After a kanji, a kana, a Hangul letter,
  a Cyrillic or Greek letter, a digit, or nothing it stays Han, so kanji
  numerals, `2026` + U+5E74 U+4E00 U+3007 U+6708, and the U+3007 U+3007
  placeholder before kana or kanji pass.

  A U+3007 read as Latin counts as a Latin letter when the word's script is
  decided, so a Cyrillic or Greek letter beside it is named when Latin wins or
  ties that vote. Where Cyrillic or Greek letters are the majority (a
  Cyrillic-spelled `exec` + U+3007 + `t`) U+3007 is not named, as an
  all-Cyrillic lookalike of `execot` is not. The cost is U+3007 meant as a
  numeral or a placeholder right next to Latin letters: U+3007 + `GB`, the
  U+3007 U+3007 placeholder before a Latin word, and a Latin word + U+3007 + a
  counter (`API` + U+3007 + U+4EF6, "API, zero items") are refused. The report
  names U+3007, and `allow = ["U+3007"]` admits it.

A punctuation mark or a symbol is never refused by this rule, in any script or
in none: an accented name, a degree sign in a longitude, `≥` in a quota, an em
dash, a `。` in an English sentence all pass. Lookalikes **within one script or
from no script** are out of its scope too: a fullwidth `c` (U+FF43) and a
mathematical bold `c` (U+1D41C) are Latin, and U+0251 LATIN SMALL LETTER ALPHA
is Latin. Fullwidth forms in a subject are `ascii-only-commit-subject`'s
business.

**The surface decides which checks run.** At `commit-msg` and over a pushed
range the subject gets both checks and the body the invisible check alone. The
subject is the first line with anything on it. At `commit-msg` the file is
read before git's cleanup, and whether a line opening with `core.commentChar`
or `core.commentString` (default `#`) is stripped depends on the cleanup mode
(`git commit -m "#42 Fix"` keeps it, the editor strips it), so where the first
such line opens with the comment character, the first line that does not is
judged as well. Both rules read it that way, so a `commit.template` whose
first non-blank line is a non-ASCII comment is refused under
`ascii-only-commit-subject`, and one whose first non-blank line carries a
lookalike word under `prevent-unusual-unicode`, although the editor would
strip it; either report says why, and a template opening with an ASCII line
passes. A pushed commit's first line is its subject. A **title** a shim
collects is a subject as well: `gh pr merge --subject` is one outright, and a
pull-request title becomes one when the forge squash-merges it, on a branch no
local hook sees. The same holds for a `title` field of `gh api` or `glab api`
(a pull request's, merge request's or issue's title), GitHub's `commit_title`
on a merge, and the subject GitHub composes for `gh pr merge --squash` or
`--merge`, which the shim fetches and judges. A whole commit message, such as
`glab mr merge -m`/`--squash-message` or GitLab's `squash_commit_message` and
`merge_commit_message` fields, is judged as its first line, a subject, and the
rest, prose. An `--input` JSON document is read by those same keys, the reader
the harness hook uses: a `title`, `commit_title` or `subject` value is a
subject, a `squash_commit_message` or `merge_commit_message` value is a
subject then prose, and every other value is prose. The harness hook reads a
tool call's arguments by the same keys: a string under `title`, `commit_title`
or `subject` is a subject, and one under `squash_commit_message` or
`merge_commit_message` is a message, so an MCP merge's commit title gets the
check `gh pr merge --subject` gets. The keys are read in every tool the hook's
matcher sends it, not only the forge tools, so a matcher wider than the
documented one puts a `title`, `subject` or `commit_title` of any other tool
under the lookalike check as well, and a finding names the key. A
pull-request, issue, release or gist body, a comment, anything handed to
`uphold guard --text`, and every other string of a tool call is prose, and the
rule asks it only for characters that draw nothing. **An edit is judged on
what it adds.** `gh issue edit` and `gh pr edit` resubmit the whole body, so
with `--body` or `--body-file` the shim asks the forge for the stored body
(`gh issue view --json body`, `gh pr view --json body`, once for every issue
the edit names) and hands this rule only the lines the edit adds to that body.
Only the body is narrowed, never a title on the same command line, and an edit
with no body flag asks the forge nothing. So a body that already carries a
zero-width space can be edited without `UPHOLD_ALLOW`, and a line the edit
adds or changes is read whole, invisible characters included. A line that
carries a bidirectional embedding, override or isolate (U+202A to U+202E,
U+2066 to U+2069) is read whether the edit changed it or not, because what it
reorders is whatever follows it. Every other rule, whether a pattern, a
program or another guard, is asked about the whole body. A forge that cannot
be asked is exit `2`, and so is an option on that `gh` verb the shim does not
know, because which issue it names cannot then be read off the command line;
either way the edit does not run. The same split holds for paths:
`prevent-unusual-unicode-in-files` asks each **path** for lookalike words as
well as invisibles, and file **content** for invisibles only. A `.gitmodules`
submodule *name* is file content there, not a path, and gets the invisible
check.

Where the text is right and the rule is wrong about one character, `allow`
names it: `allow = ["U+0430"]` admits that codepoint past the lookalike test.
An entry carrying the file guard's glob half is refused at load, because a
message has no path. So is one naming a character that draws nothing: a
zero-width joiner, a bidirectional override, a Hangul filler. The field is
read wherever the rule runs: at `commit-msg`, at the pushed range, and through
the `text-guards` consultation for a pull-request body.

`ascii-only-commit-subject` holds the subject line to printable ASCII (and
tab): an em dash, a curly quote and a fullwidth `！` are refused there, and the
body is not its business. Its `allow` is the same field with the same reading
— `allow = ["U+2014"]` admits the em dash — and the same load-time refusal of
an invisible. It runs at a git hook and not through `text-guards`.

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

`owner` is pinned because repointing origin at a public upstream, the accident
the guard exists to prevent, would also repoint an allow-list derived from it.
Where nothing is pinned the guard still runs off origin, and says so when it
refuses and, with exit `0`, when the derived owner is what allowed the push:

```text
uphold guard: prevent-public-push allowed this push to acme/widget, judged
against acme -- DERIVED FROM ORIGIN, not pinned. […] Pin it with
`owner = "acme"` on the rule.
```

The pin is asked first and the forge second. A destination on the allow-list —
the pinned owner, `allowed_owners`, `allowed_repos` — passes with no network
call. Only a destination the list refused, and only on github.com, is put to
`gh`: whether `gh api user` is the destination's owner, and failing that
whether `gh api repos/<owner>/<repo>` reports `permissions.admin`. Either is
ownership and the run exits `0` with nothing extra printed. This covers what a
pin cannot, since a bundled rule takes no parameter. Ownership is held by the
forge, so editing a remote cannot change it.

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
whose check does not read it is refused at load**.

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
built-in outside this table reads any parameter. `no-stale-visibility` reads
`visibility` and nothing else.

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
bundled set cannot be handed a parameter, so the facts that belong to the
repository are declared once, at the top of the file, and every rule that
needs one reads it from there:

```toml
owner = "your-org"          # read by prevent-public-push and prevent-unowned-target
visibility = "public"       # read by the no-private-repo-names family
private_owners_file = "home:.private-owners"   # or private_owners_from, a command
private_owners_optional = true    # only where this policy is cloned; see below
foreign_hosts = ["doi.org"]       # hosts that are not forges this repository cites
```

A rule's own field wins where both are written. `private_owners_from` beside
`private_owners_file`, at the top of the file or on one rule, is refused at
load.

### Where the owner list lives

`private_owners_file` names a file this binary reads itself, one owner per
line, or one `owner/repo` to declare that repository: its name is then refused
where it is written without its owner, which no other form reads. Leave out a
name that is an ordinary word, since every use of the word would match. `#`
comments and blank lines are dropped, as in a `private_owners_from` command's
stdout. There are three spellings:

| spec | resolves to |
|---|---|
| `xdg:principles/private-owners` | `$XDG_CONFIG_HOME/principles/private-owners`, else `$HOME/.config/principles/private-owners` |
| `home:.private-owners` | `$HOME/.private-owners` |
| `/etc/uphold/private-owners` | itself |

A bare relative path is refused: it would be looked for inside the tree that
publishes.

**A bundled set may ship the file form**, and `private-names` does. A set may
not carry `private_owners_from`, because a command arriving through a set runs
in every inheriting repository on a version bump; a path runs nothing. So the
set's top level carries

```toml
private_owners_file = "xdg:principles/private-owners"
private_owners_optional = true
```

and a policy inheriting it that writes no `private_owners_*` line of its own
reads that file. The policy's own top-level line, in either spelling,
overrides the set's; a rule's own line overrides both for that rule. The set's
`private_owners_optional` covers the set's file only: a source the policy
writes itself answers to the policy's own line. The default appears in
`uphold rules --set private-names` and in `sets.lock.json`. A set carrying the
command form is refused where it is parsed, and so is one carrying
`private_owners_optional` with no file for it to be about.

### Reading a repository fact from a command

`owner_from` and `visibility_from` work like `private_owners_from`: a command
whose stdout is the value, run in the repository root, so a workspace fact is
written once outside the trees that share it.

```toml
owner_from = "cat ${XDG_CONFIG_HOME:-$HOME/.config}/uphold/owner"
visibility_from = "cat .workspace/visibility-cache"
```

**They move a declaration; they do not look one up.** What the command reads
must be a value somebody decided, not the state being guarded: neither an
owner read off `origin`, which repointing `origin` changes too, nor a forge's
answer about today's visibility, which needs a network and a token.

So every way the command can fail to answer is exit `2`:

| what the command does | what happens |
|---|---|
| prints one value | that is the declaration, cached for the rest of the process |
| exits non-zero | exit `2`, naming the fallback it refused to take |
| exits `0` printing nothing | exit `2` — the file reads as a declaration and there is none |
| prints more than one non-empty line | exit `2`. A trailing blank line is not a second value |
| prints a word that is not a visibility | exit `2`, naming the command rather than the file |

There is **no `..._optional`** beside these. An unreadable owner list leaves a
narrower check, but an unreadable owner or visibility would leave the guard
judging against the wrong fact.

Two further refusals, both at load:

- **`owner` beside `owner_from`** (or `visibility` beside `visibility_from`)
  is refused.
- **Neither may arrive by inheritance.** A bundled set or an `inherit.paths`
  file carrying one is refused, as one carrying `private_owners_from` is.
  There is no file form for these two.

The command runs at most once per process, on the first ask, and the answer is
never cached to disk.

**Why the owner list is worth declaring.** A bare `owner/repo` is read as a
name only for declared owners and for this repository's own, because anything
else cannot be told from a relative path. A cross-reference `owner/repo#N` is
the exception: the `#N` tells it from a path, so it goes to the forge whoever
the owner is. An App's bot identity, `<slug>[bot]` or its
`<id>+<slug>[bot]@users.noreply.github.com` address, is resolved to the
account that owns the App (`gh api apps/<slug>`), user or organization alike,
and that account is judged as an owner named on its own. An App the forge
answers with a 404 or with no owner -- or, asked with an installation token
such as CI's `GITHUB_TOKEN`, with the 403
`Resource not accessible by integration` that token gets for a private App --
is an unresolved name, as an unknown repository is: noted on stderr, and
refused only under `refuse_unknown`. Any other `gh` failure is exit `2`,
could-not-look:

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

**A schema id is not a repository name.** It is told from one by what follows
the owner: one or more dotted segments and then a version segment, as in
`acme.widget_state.v1` and the `.schema.json` file that carries it.

**A repository may name itself under a declared owner.** Its own name — the
`origin` it is published to, or at the shim the repository the command names
as its destination — is never a finding, and neither is a `public_repos`
entry.

**One name is one finding.** An owner that is the owner half of an
`<owner>/<repo>` — bare, in a URL, with `.git` or `#N` after it, in any case —
is not also a finding on its own. `<owner>/<repo>-two` is a different name
from an exempt `<owner>/<repo>` and still refused. A declared owner's
`<owner>/<repo>` is never looked up. This is per occurrence: "See
example-org/other-repo. Built at example-org." is refused for the name and for
the owner in the second sentence.

An unreadable source is exit `2`, whichever spelling declared it — a command
that exits non-zero, or a file that is not there — because a rule with no
owners refuses nothing. `private_owners_optional = true` is the one exemption,
for a policy in a repository other people **clone** that names one operator's
source: the failure is reported on stderr, naming the forms that are then not
seen, and the run proceeds. Where the source is a set's default, the notice
names the set. Setting it with no `private_owners_file` or
`private_owners_from` anywhere — not at the top, not on a rule, not in an
inherited set — is refused at load. `visibility` is held to `public`,
`private` or `internal` **at load**.

**Which bytes a guard reads: the index, unless a push says otherwise.** At a
push it reads the pushed commit's whole tree *plus every blob the pushed range
introduces*; see [DESIGN.md](DESIGN.md#which-bytes-a-guard-reads).

**A path is committed text too.** The tree-wide guards read the path as well
as the blob under it: a repository name in a directory name, a zero-width
character in a file name. A tab and a newline are legal inside a file and
never inside a path. At a push the guards also read the **commit messages**
the push publishes, which no earlier seam can reach for a commit written under
`--no-verify`.

**A blob a guard could not read is exit `2`, never a skip.** The only skip is
a binary file — a NUL in the first 8000 bytes. A submodule is enumerated by
path and never read as a blob.

`no-stale-hook-pins` reaches every `.pre-commit-config.yaml` and every
lefthook config in the tree — `lefthook.yml`, `lefthook.yaml`,
`.lefthook.yml`, `.lefthook.yaml`, at any depth, gitignored files and
submodules excluded — and reads lefthook `remotes:` entries as pins alongside
pre-commit `repo:`/`rev:` pairs. A `remotes:` entry with no `ref:` is refused
as unpinned, because it follows the upstream's default branch. A lefthook ref
is also asked whether it is the newest tag; a pre-commit `rev:` is not,
because `prek update --check` answers that and the README carries the
`prek-pins-current` hook that runs it. The run prints how many pre-commit pins
it checked for existence only, so its pass is not read as theirs being
current. `lefthook.toml`, `lefthook.json` and the `-local` overlay files are
**not** read.

What a tree with little or nothing to read gets:

| the tree | the answer |
|---|---|
| a lefthook config and no `.pre-commit-config.yaml` | `0` with a note. That is the documented lefthook-only install path, and any `remotes:` the lefthook config pins *were* read |
| a hook config naming no remote pin — every entry `repo: local` or `repo: meta`, or a lefthook config with no `remotes:` | `0` with a note. These files were read, and what they say is that this repository pins nothing remote |
| no hook configuration of **either** manager, anywhere under the root | `2`: a config renamed, moved above this root, or added to `.gitignore` looks the same |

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
pins, give PATH a per-directory resolver: with [mise](https://mise.jdx.dev),
pin the same version in `mise.toml`. Without one, every repository on a
machine must pin the version of the machine's one binary.

| the tree | the answer |
|---|---|
| every pin of this repository names this binary's version, as `vX.Y.Z` or `X.Y.Z` | `0` |
| a pin of this repository names another version | `1`, naming the file, the pin and this binary's version |
| no hook configuration pins this repository, or one pins it at a sha or a branch | `2`: there was nothing to compare |

Which repository is "this" is the `repository` of the manifest the binary was
built from, so a fork's binary looks for the fork's pin.

A shim link is one file for the whole machine, so it can hand over to the
pinned version. Where the repository's root hook configuration pins one uphold
version, that version is not the link's, the policy declares a shim for the
command, and the `uphold` on PATH answers `--version` with the pinned version,
the link hands the command to it as `uphold shim <command> <arguments>` and
sets `UPHOLD_SHIM_PINNED`, which stops the receiver handing it on. It does so
before it reads the policy, because a link older than the pin cannot read a
policy that names a newer built-in, and one newer than the pin carries another
catalog than the one `ruling-citations-resolve` reads. In every other case the
link judges the command itself: no pin or two that disagree, a `rev:` that is
not `X.Y.Z`, no `uphold` on PATH but the link's own file, or one of a third
version. The shim reads the root's `.pre-commit-config.yaml` and lefthook
files only, where the guard reads the tree.

The pre-push delegate `uphold hooks --install` writes is read here as well,
from the directory `core.hooksPath` names (`.githooks` when it names none). It
is a pin with no `rev:` whose upstream is the binary: a copy whose effective
lines are not the ones this binary writes — an older release's text, or a hand
edit — is **behind**, and it is refused (exit `1`) with the file named and
`hooks --install --check` pointed at. A copy without the marker
`hooks --install` writes is refused the same way, whatever its lines, with the
move that replaces it. A tree with no delegate is not refused. The comparison
is the one `hooks --identity` makes.

### Overriding one

```sh
UPHOLD_ALLOW=prevent-ai-author git commit
```

The id shows in a shell history and in a CI log what was switched off. There
is no rule field for it, because a bypass written into the policy file would
be permanent.

### Recording what a run decided

```sh
uphold guard --stage manual --junit .test-evidence/check-guards/uphold.xml
UPHOLD_JUNIT=/abs/path/pre-push.xml git push
UPHOLD_JUNIT=/abs/dir gh pr create --body-file body.md
```

`--junit FILE` is for a caller who owns the command line; a relative value
means the caller's directory. `UPHOLD_JUNIT` is for one who does not, such as
a `git push` whose hook definition the repository pins. The flag wins when
both are given, and with neither nothing is written.

Three seams evaluate rules, and each writes the same document. The suite name
says which one ran:

| the seam | the suite | the flag |
|---|---|---|
| a stage | `uphold guard <stage>` | `--junit` |
| the shim | `uphold shim <command>` | none |
| a harness hook | `uphold hook <harness>` | `--junit` |
| `uphold guard --text` | `uphold guard --text` | `--junit` |

The shim has no flag because its argv is the command it stands in front of.

The run writes one JUnit XML document: one `<testsuite>` with
`package="uphold"`, and one `<testcase>` per rule the seam evaluated. An
Allure reader files a testcase by its `classname` and the suite by its
`package`; it reads no `<properties>`, so those are for a machine reader. An
Allure publisher reading `.test-evidence/` consumes the file unchanged.

### A file or a directory

`UPHOLD_JUNIT` and `--junit` name either.

- **A file** is created or replaced, never appended, so a file holds one
  stage.
- **An existing directory** gets one file per invocation, named
  `<suite>-<id>.xml`, where `<id>` is unique to the invocation.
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

The fifth outcome is a rule that is not asked about this invocation: its
scope, such as a public destination, did not hold, or the call is one it is
not about, such as a read, or a shell command that publishes nothing. It is
written rather than left out; a rule a stage never declared is absent.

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
- **Consultations write their inner rules, not themselves.** Each inner rule
  that `text-guards` or `text-literals` ran gets its own testcase and the
  consultation gets none.
- **Opened first.** The file is opened before the first rule runs, so a path
  that cannot be written is exit `2` with nothing judged. A seam that declares
  no rules writes a suite with zero tests, which tells "ran, nothing declared"
  from "never ran".
- **The hook writes on every invocation.** Absence would otherwise mean
  "passed or never ran". Retention is the caller's.
- **The variable's path is absolute.** Git runs a hook from the top of the
  working tree, so a relative value is exit `2` naming it. The flag may be
  relative.
- **An empty value is exit `2`**, for the flag and the variable alike.
- **A rule that could not look ends the run.** It gets an `error`, the rules
  after it get no testcase, the file is still written, and the exit is `2`. A
  failure before the first rule runs, such as a push that was told nothing or
  a policy that will not load, leaves the file absent and exits `2`.
- **`--stage manual` writes like any other stage.**
- **`UPHOLD_ALLOW=all` at the shim** runs the command unchecked before the
  policy is read, so it knows no rules. It writes a suite with zero tests and
  the suite property `allowed=all`.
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

`--junit` leaves stdout, stderr and the exit code unchanged. Signing, storing
and publishing the file belong to whatever runs the gate.

## `uphold shim` — the shims

A pull-request body typed into a CLI goes straight to a public API without
passing a single hook. So does an issue title, a release note, a branch name,
and a commit message written under `--no-verify`.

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

The links live together in `~/.local/uphold/shims`, or where `--dir` says, so
the whole seam is one PATH entry. With no names, `--install` links the
commands this repository's `[[shim]]` tables declare; it never overwrites a
file it did not write, and `--uninstall` removes only links that land on this
binary. Link installation is machine-wide, while the policy discovered from
the working directory determines each invocation's behavior.

**Installed and reached are different facts.** Both `--install` and `--status`
end by walking PATH for each name and exit `1` when the shell would reach
something else first, naming what wins —
`SHADOWED gh (/usr/local/bin/gh comes first)`.

**The shell hook** works as direnv does, for whoever does not want the links
on PATH outside a participating tree: they are added on entering a tree that
declares a policy and removed on leaving it. It runs `uphold shim --path` once
per prompt, which asks whether a policy is *discoverable* and does not parse
it. When the binary the hook names is gone the hook says so, once per prompt.

**Where nothing declares the command, the command simply runs**: no policy in
this directory (save the one `gh` case below), or a policy that declares a
shim for some other command. A policy that exists and cannot be *read* exits
`2`. Asked for by name — `uphold shim faux …` — an undeclared command is an
error.

**With no policy in reach, `gh` is judged by its destination.** One invocation
is not simply run: a `gh` verb that publishes text, read with the `gh` table
`uphold init` writes. Its destination comes from `--repo`/`-R`, the
`repos/<owner>/<repo>` path of `gh api`, or `origin`, and the forge is asked
whether it is public. If it is, the text is checked by `no-private-repo-names`
against the user-level owner list,
`$XDG_CONFIG_HOME/principles/private-owners` (else
`$HOME/.config/principles/private-owners`) — the file the `private-names` set
reads by default — and by `text-literals` for the running host's identity, and
what either finds is refused with exit `1`. Where that file is missing the
invocation exits `2`, naming it. Everything else runs with nothing printed — a
`gh` call that publishes nothing (`gh issue view`, a bodyless `gh api` GET), a
destination the forge calls private, and every command other than `gh`. A
destination that cannot be resolved or asked about runs, with a line on stderr
saying it is not a pass. An alias for a publishing verb is not expanded here,
since that costs a process on every `gh` call on the machine. A built-in alias
such as `gh pr new` is read as the verb it stands for.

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

`title_flags` is `text_flags` for the subject a forge shows above the body: a
format rule with `subjects = ["title"]` is never asked about a body, and a
title given alone is not taken as a supplied body, so the shim still installs
itself as the editor and reads the body. `message_flags` names flags whose
value is a whole commit message, such as `glab mr merge --squash-message`: the
first line is judged as a title, the rest as a body, and the flag counts as
the body given.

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

A letter or an option the verb's grammar does not have is exit `2`, naming it,
because which word after it is text is not known. That includes an option a
newer `gh` or `glab` adds. A test compares each grammar with the help pages
checked in under `tests/fixtures/forge-help`, whose directory names carry
their version. The grammar alone decides where an option ends; the table
decides only what a value it names is. Where a table or a `[[shim.verbs]]`
entry names a switch as taking a value — a workspace's `-d` as a description,
on `gh pr create` where `-d` is `--draft` — the command sends no value with
it, so the table's reading is dropped for that word on that verb and the next
word is read for what it is. The other way round, a value-taking option the
table names as a switch (a web, skip or inert flag), would leave the value
unread, and is exit `2` wherever the option is used.

The verb, the noun and each subcommand are found where the command's parser
finds them (cobra's `stripFlags`): an option the level above does not know as a
switch takes the word after it. So `gh pr -d 1 close -c X` is `pr close`, read
with that verb's grammar, its `[[shim.verbs]]` entry and what the forge holds of
it, and `1` is its selector.

A word of that path the parser takes as a built-in alias is read as the verb
it stands for before anything is matched: `gh pr new`, `gh issue new`,
`gh release new` and `gh gist new` are `create`, `glab mr new` and
`glab issue new` are `create`, `glab mr comment` and `glab issue comment` are
`note`, and `glab mr accept` is `merge`. The `match` list, a `[[shim.verbs]]`
entry, a rule's `command.before` and the grammar all see the verb's own name.
The command is handed the words it was given.

On a verb with no grammar — one a table matches beyond those above, such as a
consumer's `repo:create` — a word the table does not name whole is skipped
whole, never split. That reads `-Bmain`, `-lbug` and `-Hfeat` as the single
options they are, so the text after them is read. It also means a short-option
cluster or an attached value is **not read** there: `-st X`, `-bText`,
`-b=Text` and their like are passed to the command unchecked, and an unnamed
option that takes a value shifts the reading of the words after it. Spell each
option as a word of its own there. The built-in aliases are not read there
either, so an alias the table does not name is not checked.

Two option values publish text that is not the value as written, and on a verb
with a grammar both are read whatever the table names:

- **`--attach`.** `gh` writes an attached image into the text as
  `![alt](url)`. The alt is what follows the `#` after the longest prefix of
  the value that names a file. Where there is no such `#`, it is the file's
  name without its extension, with each `.` a space. `glab` uploads the file
  under its own name, which GitLab writes into the reference (`-` is uploaded
  as `upload`). The alt and the file's name are judged as prose on both.
- **Release assets.** On `gh release create` and `gh release upload`, each
  operand after the tag is a file it uploads. An operand holding a `#` is `file#label`, split at the first
  `#` past its start. The label and the file's name, which the release lists
  the asset by, are judged as prose. Any other operand is a pattern `gh`
  expands itself. One holding `*`, `?`, `[` or `\` names files the command
  line does not, so it is exit `2`; let the shell expand it.

The tag operand of `gh release create` and the `--tag` value of
`gh release edit` are also judged as prose, because they can publish a new tag
name. A rule limited to titles does not read them. The tag operand of `edit`
or `upload` selects an existing release, not a new tag name.

An alt text or a label is judged whenever it is not empty, including one made
only of characters Rust's `trim` removes (U+000B, U+0085).

`target` is `forge-repo` or `git-remote`, both built-in resolvers. `scope` is
`public-target | public-registry | always`, with
`scope = { command = { command = "..." } }` as the escape hatch — exit `0` to
be in scope. `collect = "git-refs"` replaces the argv walk for `git`, whose
published text is positional: each refspec is read as git resolves it --
`HEAD` and `@` as the current branch, a glob as every ref it matches under the
destination's name, `:` as every local branch -- and a push that types none
reads `remote.<name>.push`, then `push.default=matching`, then the current
branch, and under `push.default=upstream` the branch it merges from as well.
Any prefix git accepts of `--all`, `--branches`, `--tags` or `--mirror` lists
every ref under it; `remote.<name>.mirror` is read as `--mirror`, and
`--follow-tags` or `push.followTags` as every tag. An option of `git push` is
read as git reads it: by any unambiguous prefix, and `-uf` as `-u -f`. With
`target = "git-remote"` the same collector names the destination: the
repository word, else `--repo=`, else `branch.<b>.pushRemote`,
`remote.pushDefault`, `branch.<b>.remote`, and `origin`, read through
`git remote get-url --push --all`. A push with more than one destination --
push urls that are not one repository, or a `remotes.<name>` group -- is exit
`2`, as is one whose remote differs between the two readings of an option
nothing here names. A push whose url names origin's repository keeps origin as
its destination, declared `visibility` included; one that goes anywhere else
is a named destination and is asked of the forge it names. A url with no
host -- a path or a `file://` url -- is no forge and not public, so
`public-target` does not hold for it; a word that is no remote, no url and no
path is exit `2`; a host no forge client here answers for is a visibility that
could not be established, which `unresolved` decides.
`collect = "head-status"` keeps the `gh` table's argv walk and adds, on a
merge, the state of each commit status its `contexts` names on the head commit
(see [A merge whose head commit did not
pass](#a-merge-whose-head-commit-did-not-pass)).

For `gh`, an explicit repository flag takes precedence over `GH_REPO`, which
takes precedence over the current origin. An environment-selected destination
is checked for ownership and visibility as its own repository. Host-qualified
GitHub destinations bind visibility and ownership probes to that host;
unsupported enterprise hosts are refused. An explicit host takes precedence
over `GH_HOST`. Repository placeholders in API endpoints can still be expanded
by `gh` for visibility and text checks, but an ownership rule requires a
concrete destination and refuses unresolved placeholders.

**`public-target` asks this repository before it asks anybody else.** Where
the policy declares a top-level `visibility`, it settles the question offline:
`public` is in scope, `private` and `internal` are out of it, and nothing is
spawned. A declaration is about one repository, so it is read only where no
`target_flags` value is present and the destination came from `origin`; for
`gh`, neither `GH_REPO` nor `GH_HOST` may override the local context. A named
destination always goes to the forge, including `gh -R this-owner/this-repo`,
because `--hostname` or `GH_HOST` can make `owner/repo` a repository on a
different forge. The declaration is not read in a tree whose `origin` cannot
be read.

**A scope that could not be evaluated is not a scope that said no.** Where the
question reaches a forge and gets no answer (`gh` unauthenticated, a rate
limit, no network, or a repository with no `origin`), the answer is **exit `2`
before the command runs**, naming what could not be asked.
`unresolved = "run"` on the table opts out: the command runs and the shim says
on stderr that no checker did. The field is refused at load on a table that
cannot reach `public-target` through its own `scope` or the `command.scope` of
any rule naming the command.

**Forge failures are classified.** The refusal says whether it met a 404, an
unauthenticated `gh`, a rate limit or a `gh` that is not installed, at the
shim seam, `no-stale-visibility` and `prevent-public-push` alike:

```text
uphold shim: the forge did not say whether acme/widget is public, so whether the
`public-target` checks apply here could not be established. The forge is
rate-limiting this client; the budget resets in about 15 minutes. This is not an
answer about the repository -- it is the same silence for a public one and a
private one.
```

For a rate limit, the reset time is read from the one endpoint GitHub exempts
from that limit, so asking does not consume more of it. Each case is exit `2`,
never a pass and never cached.

**An alias is expanded before the `match` list is consulted.**
`git -c alias.p=push p origin HEAD:refs/heads/x`, a persisted
`[alias] p = push`, `gh alias set` and `glab alias set` all present a verb no
list contains. Only where nothing matched, the shim asks the real command what
the word expands to (`git config --get alias.<word>`, `<command> alias list`)
and matches again against the expansion, with the global options left in front
of it. A `gh` or `glab` alias is read with its arguments put in, as each
command does it: every `$1`, `$2`, … in the expansion's text is replaced by
that argument before the text is split into words, and once the expansion
holds no `$` the remaining arguments follow it. So with `pc` set to
`pr comment $1 -b "$2"`, `gh pc 5 X` is read as a comment whose body is `X`.
An expansion that still asks for an argument after that is refused by the
command, and is exit `2` here. The text is then split into words as both
commands split it, by `google/shlex`'s rules: a `#` that opens a word comments
out the rest of its line, so with `hash` set to `pr comment $1`,
`gh hash '5 #c -R' -b X` is read as `pr comment 5 -b X`, as `gh` runs it; a
`#` inside a word or inside quotes is a letter; and a backslash takes the next
character as a letter, inside double quotes too. A backslash in an argument is
read that way, not refused. An unclosed quote, or a backslash at the end of
the text, is refused by the command, and is exit `2` here. `git`'s aliases
take no arguments and are split as git splits them, and one holding a
backslash or a carriage return, where git's splitter and this one differ, is
exit `2`.

`gh alias list` prints the YAML its config holds the aliases in, and it is
decoded as YAML: a quoted expansion
(`note2: 'pr comment $1 --body "Note: $2"'`), a block scalar (`ml: |-` and the
indented lines under it) and a quoted name are each read as `gh` reads them.
Output that is not a map of names to expansions is exit `2`. `glab alias list`
prints a table. A continuation row from a wrapped or multiline expansion, or a
row the shim cannot read, makes the lookup exit `2`. Run the command the alias
stands for instead. An alias's name is split into words as `gh` splits it, so
one set with `gh alias set 'pr say' …` is found where `gh` runs it, at
`gh pr say`, and its arguments are the words around both. A name of three
words or more whose first two the invocation spells is exit `2`, and so is an
invocation two aliases name. `gh` runs an expansion through its own root
command again, so an expansion that names another alias runs that one too:
with `a2` set to `pr comment 5 -b` and `a1` to `a2 $1`, `gh a1 X` comments
`X`. A `gh` expansion is expanded again until it names no alias. `git` also
follows chains of aliases, keeping global options and command-line
configuration overrides at every link. For either command, an alias met twice
on the way is a loop, and a chain more than eight aliases long is not
followed; both are exit `2`. `glab` is expanded once here; it runs an
expansion that names another alias as no command.

A **shell alias** (`!…`) and a lookup that failed are exit `2`, since what a
shell runs may well be a push. A `match` hit looks nothing up.

**`git push` reads its refspecs under both readings of the grammar.** The
matcher tries an unclassifiable option both ways and matches under either; the
positional collector does the same, because an option in front of the refspecs
shifts every one of them by one. Where the two readings disagree about which
names are being published — `git --attr-source HEAD push origin` reads
`origin` under one and the current branch under the other — the answer is exit
`2`.

**`--all`, `--mirror` and `--tags` name no refspec and publish many.** They are
enumerated with `git for-each-ref` and every name is checked. A leading `+` is
the force marker and is stripped, so `+fix/acme-outage` is checked as
`fix/acme-outage`.

**A rule may carry its own scope.** `command.scope` on a rule overrides the
table's for that rule alone, in the same vocabulary:

```toml
[rule.no-published-host-identity]
builtin = "text-literals"
command.before = ["gh", "git push"]
command.scope = "always"     # this rule reads every egress the shim collects
```

A private-name check belongs only where the destination is public. Host
identity is worth refusing whatever the destination, a private forge
repository included. Each distinct scope is evaluated once per invocation, the
editor checkpoint stays open when any rule's scope holds, and the editor pass
consults only the rules whose scope held.

**A rule reached through a consultation is judged under its own effective
scope.** `text-guards` scoped `always` runs the guards the policy declares,
and each of those that names this command in its own `command.before` is asked
under its own `command.scope`, or the table's where it wrote none. A guard
that does not name this command, such as one standing at a git hook, is
consulted without a scope. A scope that could not be told is exit `2` on this
path too.

`editor_env` names the variable the command consults for its editor —
`GH_EDITOR` for `gh`, `GLAB_EDITOR` for `glab`. The shim sets it to itself
before exec'ing, so it can read what was typed (see [the checker
contract](#the-checker-contract)); without it, the shim can only say it did
not see the body. Whether a verb opens that editor at all is `editor`'s to say
(see [`[[shim.verbs]]`](#one-command-more-than-one-flag-vocabulary)).

The shim finds the subcommand by walking argv for the first two words that are
neither an option nor an option's *value*, honoring `--`, `--flag=value`, and
its own `text_flags`/`file_flags`/`skip_flags` as value-taking.
`gh --repo owner/name issue create` matches `issue:create`.

**`gh api` and `glab api` are matched when the call carries a body.**
`gh api -X PATCH repos/OWNER/REPO/pulls/N -F body=@file` publishes what
`gh pr edit` does, so the tables list `api:*` on both `gh` and `glab`.

`api` differs from the other verbs in two ways. **It is read with its own
grammar**: `-F` is `--body-file` on `gh pr create` and `--field` on `gh api`,
so the table's flag lists answer for neither and the `api` walk reads
`-X`/`--method`, `-f`/`-F`/`--field`/`--raw-field`, `--input`, and the
value-taking options around them. **And only the write half is checked**: a
call carries a body when `-X`/`--method` names something other than `GET`, or
when any field or `--input` is present. A GET with no fields is unmatched and
unexamined.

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

`prevent-unowned-target` and a `public-target` scope read that destination as
they read a `--repo`, so `gh api -X POST repos/other-owner/their-repo/issues
-f title=…` is refused by the destination guard. A path naming no repository
(`gh api graphql`, `gh api user`) falls through to the table's own `target`
resolver. "JSON" means a document that starts with `{`, `[` or `"`.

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
  Instead, every source the command may read the names from is judged, under
  the field's key, as one subject: each `remote.<name>.url` and
  `remote.<name>.pushurl`, each url `git remote -v` prints (with `insteadOf`
  applied), each saved resolution (`remote.<name>.gh-resolved`,
  `glab-resolved`, `glab-resolved-base`, `glab-resolved-head`), and for `gh`,
  `GH_REPO`. Each is judged as written and percent-decoded. A finding in any
  of them refuses, so a remote holding a name the rule refuses blocks the
  placeholder even where the command would have picked another. `glab api`
  reads no `GITLAB_REPO`.

  The shim does not read `glab`'s per-host `subfolder` configuration or
  `GITLAB_SUBFOLDER`. For an instance installed below the domain root, the
  source judged for `:group` or `:namespace` can therefore include an
  installation prefix that `glab` removes.

A placeholder that asks for a branch where none is checked out, or for a
repository where there is no source to read, is exit `2`. `glab`'s `:id`,
`:user` and `:username` are filled only by asking the forge (the project's
number and the account's own name), and are judged as written.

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

Plain `gh`, with no token in the environment, writes as whoever
`gh auth login` stored. `prevent-actor-mismatch` declares that writes run as
one GitHub App:

```toml
[rule.gh-writes-run-as-the-app]
builtin = "prevent-actor-mismatch"
actor = "example-app[bot]"        # the App's bot login, `<slug>[bot]`
command.before = ["gh"]
command.scope = "always"
```

**Opt in.** No bundled set carries it. A person's own repository, written
under that person's login, should not declare it.

**Which invocations it judges.** The writes the `gh` table's `match` list
names, and no others. A `gh api` call is a write when it carries a field or
`--input` or names a method other than `GET`, the same reading that decides
whether its text is checked, so `gh api graphql -f query=...` is judged
whether the query reads or writes. A read — a bodyless `GET`, `gh pr view`,
any verb the table does not name — is never judged. A write verb the table
does not name, such as `gh pr ready`, is judged once it is added to `match`.

**How it decides**, in this order, and the first answer settles it:

| what `gh` would send to github.com | answer |
|---|---|
| no `GH_TOKEN`, no `GITHUB_TOKEN` (empty counts as unset, as it does to `gh`) | refused, exit `1`, offline: `gh` would use its stored login, which is a person's. `gh`'s own credential store is never read |
| a token starting `ghp_`, `github_pat_`, `gho_` or `ghu_` | refused, exit `1`, offline: a personal token, a fine-grained one, an OAuth token, or a user-to-server token that acts as the person who authorized the App |
| a token of no prefix GitHub issues | refused, exit `1`, offline |
| an installation token, `ghs_` | `gh api graphql --hostname github.com` asks for the `viewer`'s login, which for an installation token is the App's bot login: the declared one runs, exit `0`; any other is refused, exit `1`, naming the App the forge reported |
| an installation token, and the forge could not be asked or answered without a login | exit `2`: who the token belongs to is unknown, and the command does not run |

`GH_TOKEN` is read before `GITHUB_TOKEN`, as `gh help environment` documents.
The probe is `gh` itself, so the answer is about the credential the write will
use. The token reaches it through the inherited environment and **never on a
command line**; `GH_DEBUG` and `DEBUG` are taken off the probe, and nothing
this rule prints carries the token. The comparison ignores case, as GitHub
logins do.

**One host.** `actor` names an App on github.com. A write that reaches another
host is exit `2`: `gh` sends a different token there (`GH_ENTERPRISE_TOKEN`), to
a different forge with different Apps. The host is read the way `gh` reads it:
for `gh api`, `--hostname`, then `GH_HOST`, then github.com — never the
checkout's remote, which `gh api` does not consult; for every other verb, the
destination's own host, then `GH_HOST`, then github.com.

**First.** The rule is asked before anything else that reaches the forge, the
`[[shim]]` table's own `public-target` scope included, because that scope asks
the forge with the credential in question.

**At load**, each of these is refused: no `actor`; an `actor` that is not
`<slug>[bot]` — a user login, a slug with a space or a `/`, or a commit
author's `<id>+<slug>[bot]@users.noreply.github.com`, whose refusal names the
login it carries; `git.hooks` or `files.*`; a `command.before` entry that is
not `gh` or a `gh` command line; and any `command.scope` other than `always`,
written on the rule. A `public-target` scope would stand the rule down at
every private repository.

**A refusal** names what was attempted (`gh pr merge`, `gh api` — never the
arguments), what was found (a personal login, an unidentified token, or the
App the forge reported), what is declared, and how to comply: run the command
with an installation token of the declared App in `GH_TOKEN`, as the wrapper
the repository's instructions name mints one, or change `actor` where the App
itself changed. It ends the run before any other forge lookup, with the line
`Nothing was published. Fix the credential, or override once with
UPHOLD_ALLOW.` `UPHOLD_ALLOW=<rule-id>` stands this rule down for one
invocation and is recorded as a bypass like any other.

**What it does not cover.** It stands in front of `gh` where the shim does. A
write made in the forge's web interface, through another client, or with the
real `gh` invoked by its full path does not pass it; holding those to the App
is a server-side ruleset's job.

### A merge with no subject

A merge handed an empty subject lands as a commit with nothing but the forge's
` (#N)` as its subject. Text guards pass it, because they judge what text says
and an empty string says nothing.

`no-empty-merge-subject` is one pattern rule in `published-text`, reached from
three seams:

```toml
[rule.no-empty-merge-subject]
require_regexp = '^\s*(?:[^\s(]|\((?:[^#]|$|#(?:[^0-9]|$|[0-9]+(?:[^0-9)]|$|\)\s*\S))))'
subjects = ["title"]
seams = ["shim", "hook", "text"]
command.before = ["gh pr merge", "gh api"]
command.scope = "always"
```

**The id is a contract.** To check that the rule is in force,
`uphold rules --effective --json` lists it with
`"seams": ["shim", "hook", "text", "guard-text"]`, and a policy that does not
inherit `published-text` does not have it.

**Blank** is empty or whitespace (Unicode `\s`) once one trailing ` (#N)` is
taken off, because that suffix is what the forge appends to a squash subject.
A character that draws nothing is not whitespace and passes; it is
`prevent-unusual-unicode`'s to judge.

| seam | the subject it judges |
|---|---|
| the shim, `gh pr merge` | the verb's title flags (`-t`, `--subject`, as the `[[shim]]` table names them), and the subject the forge would compose where none is sent. An **exactly empty** `--subject ""` is not judged, because `gh` does not send it (cli/cli v2.102.0, `pkg/cmd/pr/merge/http.go:68`) and the forge writes the pull request's title. A subject of whitespace is sent, and refused |
| the shim, `gh api` | every title field the call sends: `commit_title` on `repos/{owner}/{repo}/pulls/{number}/merge` in every field form (`-f`, `--raw-field`, `-F`, `--field` with a `@file` read whole, a top-level string of `--input`), sent as written, so an exactly empty one is an empty subject; and a GraphQL `commitHeadline` (on `mergePullRequest`, or `enablePullRequestAutoMerge`) written in the query as a string or block string, escapes decoded, or as a `$variable` given by `-f`/`-F` or an `--input` document's `variables`. A blank `title` on any `gh api` call is refused too, as the forge refuses it |
| `uphold hook`, an MCP tool call | every string under a title key the call carries (`commit_title`, `title`, `subject`, at any depth), and the first line of one under `squash_commit_message` or `merge_commit_message` (see [what it reads](#what-it-reads-out-of-the-call)), so the GitHub MCP server's `merge_pull_request` is judged on its `commit_title`. An **exactly empty** `commit_title` is not judged, because the server does not send it (github/github-mcp-server v2.0.2, `pkg/github/pullrequests.go:1743`; github/go-github v92.0.0, `github/pulls.go:514`, `omitempty`) and the forge writes the pull request's title. A `commit_title` of whitespace is sent, and refused. An empty `title` is not dropped, because the same server's `update_pull_request` sends one as written (`pkg/github/pullrequests.go:1039`), and neither is an empty message, which no GitHub MCP tool takes |
| `uphold guard --text` and `uphold scan --text` | the first line of the text, so `git log -1 --format=%B \| uphold guard --text -` gets the verdict the merge would have got |

**Never judged:** the body, by any route — `--body ""`, an empty
`--body-file`, an empty `commit_message` through `gh api` or an MCP tool —
because an empty squash body is how GitHub's list of the branch's commits is
left out; and a subject left off, which the forge writes as the pull request's
title. A `commitHeadline` inside a variable holding the whole `input` object
(`mergePullRequest(input: $input)`) is not read. A merge made in the web
interface, by another API client, by the real `gh` run by its full path, or by
an MCP tool the harness hook is not configured in front of, passes neither the
shim nor the hook; `--text` judges such a commit after the fact. The hook
reads title keys in every call its matcher sends, so a matcher wider than the
documented one holds a blank `title` or `subject` of any other tool to this
rule as well.

The refusal is a pattern rule's: the rule id, the subject kind and where it was
found, and the rule's message, ending at the shim with `Fix the text`, and at
the hook as the harness's `deny` document, naming the tool and the key.
`UPHOLD_ALLOW=no-empty-merge-subject` stands it down for one invocation.

### A merge whose head commit did not pass

Where the forge has no branch protection to require a commit status,
`gh pr merge` merges a pull request whose gate failed or never ran.
`collect = "head-status"` on the `gh` table reads that status before the merge
runs, and a pattern rule decides which states may merge:

```toml
[[shim]]
command = "gh"
match = ["pr:merge", "api:*"]
collect = "head-status"
contexts = ["gate/{name}"]
```

**What is read.** On a merge, and only on a merge, the shim asks the forge for
the pull request's head commit and the [combined
status](https://docs.github.com/en/rest/commits/statuses) of that commit,
which is the latest status per context, page by page up to the count the forge
gives. Every question goes to the same `gh`, under the same environment, as
the merge. The statuses are asked for on the host the pull request answered
from: `--hostname` with the host of its url for `gh pr merge`, and the same
absolute prefix for a REST call written as a whole URL. Three doors merge. Two
are read:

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
`status` subjects as well. `command.scope = "always"` keeps the rule asked on
a private repository.

**No context, no read.** A table with no `contexts`, or none at all, collects
no `status` subject and asks the forge nothing. The read is also skipped
unless some rule in front of the invocation names `status` in its `subjects`,
is not switched off with `UPHOLD_ALLOW`, and has a scope that holds; a rule
with no `subjects` list does not count.

**A read that fails is exit `2`.** A `gh` that cannot be run or exits non-zero
(no network, no credential, a rate limit, a pull request that does not exist),
an answer that is not JSON or lacks the head commit, the repository, the
status count or a status's context and state, a state outside the four, and
pages that run out before the count the forge gave each refuse the merge with
exit `2`, naming the question and the cause.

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

The quote identifies the item by its exact text, as a [W3C Web Annotation
TextQuoteSelector](https://www.w3.org/TR/annotation-model/#text-quote-selector)'s
`exact` does, so a bump that only moves an item, or changes other items, needs
no edit to the bodies that cite it. The link text is not read.

`ruling-citations-resolve`, in `published-text`, reads every body `gh`
publishes. An answer is a line opening `Answered:`, optionally as a list item,
outside a code fence, either under a heading whose title contains "question"
and before the next heading at that level or above, or in a [MADR
4.0](https://adr.github.io/madr/) record's decision: from its
`Considered Options` heading through the `Decision Outcome` heading at the
same level after it, up to the next heading at that level or above. That span
is one question. Each link on it to `principles/<id>.toml` -- a URL, a
Markdown link target, or a bare path with a `#` fragment -- is refused, exit
`1`, when it is not
`https://github.com/HackingGate/uphold/blob/HEAD/principles/<id>.toml`. A link
at a revision or a line is refused as a copy of the pin, and the message names
the link to write. It is refused as well when the catalog has no record
`<id>`, and when the first double-quoted text after the link, before the next
one, is missing or is in no string the record's TOML holds, as parsed. A quote
no longer found means the text the answer rested on changed, so the question
needs a new ruling. Every failing citation is listed under the question that
holds it, named by the nearest heading above the answer, or by its line where
the section has none. Requirement ids the answer changes in a declared
specification (`[decide.specification]`) follow the last record quote, in
backticks, and are not citations this rule reads.

The issue's labels are not read, and no forge is asked. A body with no answer
passes without a pin being read, and so does an answer that links no record.

The catalog checked against is the one compiled into the running binary, which
is the catalog at `v<its version>`. Every revision a `.pre-commit-config.yaml`
or lefthook `remotes:` entry here pins for this repository must be that one; a
pin at any other revision, a branch or a commit included, is exit `2`, and so
is a citation where nothing here pins uphold. Run the uphold the repository
pins.

### A design question's standard

A ruling picks among the options a question offers, so the question names the
standard they follow, on one line under it:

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

The labels are not read, as for `ruling-citations-resolve`. The whole body is
judged, so an edit to an older issue is refused until each of its questions
carries the line. A section that holds text and no question in any of those
shapes, such as a bullet that does not open `Q<n>`, is not judged: the rule
names the section count on stderr, says it judged nothing in them, and lets
the command run, with a pass in its record. Whether the standard named is the
right one is the ruler's question; `citations-linked` checks that a numbered
standard's link is to that standard. `UPHOLD_ALLOW=questions-name-a-standard`
stands the rule down for one invocation.

### Citations of standards and identifiers

`citations-linked`, in `published-text`, reads every body `gh` publishes, the
text a tool call carries at `uphold hook`, and the text given to
`uphold guard --text` (not `uphold scan --text`, which runs no guard), and
refuses, exit `1`, a citation with no link, a citation whose link is not one
of its family's links to that document, and a cited section whose link does
not name that section. Every failing citation is listed with the links it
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
its name, so the prefix is checked; the unnumbered `#contrast-minimum` the
same page also carries is refused. A PEP's or a Unicode report's anchors are
names, so a cited section asks only that the link name one. The version a WCAG
citation states must be the one linked; an undated link to it is accepted, as
an undated PEP or Unicode link is. WCAG 2.0 is not in the table: its pages
name a success criterion's anchor without its number. An ISO or IEEE link is
held to the catalogue's host and path only, because the catalogue numbers its
pages itself (ISO 8601-1:2019 is `/standard/70907.html`). A section not cited
leaves the fragment free. An arXiv citation that states a version must link to
that version; one that does not may link to any.
`https://www.rfc-editor.org/rfc/rfc<n>`, with no `.html`, is not an RFC link
here: it answers with a redirect to the RFC's info page, where a fragment
names nothing.

A citation's link is the Markdown link whose text it is, inline or by reference
(`[RFC 9110 §10.2.3][retry]` with `[retry]: https://…`), or else the first
bare URL after it and before the next citation in the same paragraph. An id
inside a URL is the URL's, not a citation of its own, and fenced code,
indented code and inline code are not read.

A family cited only by name ("the HTML spec") is not in the table, and a
repository cannot add a row. `UPHOLD_ALLOW=citations-linked` stands the rule
down for one invocation.

### The stand-downs

Four paths through this seam **run the command with nothing checked, exit `0`,
and say so on stderr**. `This is not a pass.` on a terminal is one of them.

| what happened | what runs | what is printed |
|---|---|---|
| **two or more options nothing can classify sit before the subcommand**, and the readings disagree about which word it even is | the command | which option, that the subcommand could not be established, and that no checker ran |
| `UPHOLD_ALLOW=all` | the command | that it ran unchecked, every time |
| `unresolved = "run"` and a scope that could not be evaluated | the command | what could not be asked, and that no checker ran |
| `UPHOLD_SHIM_INNER` is set | the command | that it ran unchecked, and by which marker, every time |

With **one** unclassifiable option, both readings are asked, and both missing
is a conclusion. That case is silent.

The second is asked **before** the policy is read, which is what makes it the
way out of a policy file that will not parse — see [when the policy itself will
not load](#when-the-policy-itself-will-not-load). An empty `UPHOLD_ALLOW=`
switches nothing off, and `UPHOLD_ALLOW=<rule-id>` stands one rule down rather
than the seam.

The fourth keeps uphold from shimming its own probes. To resolve a destination
or ask whether it is public, uphold runs `git remote get-url origin` and
`gh api repos/<owner>/<repo> --jq .visibility`, and PATH answers `git` and
`gh` with the shim. A `match` entry that covered a probe would make an
unbounded process loop.

So uphold sets `UPHOLD_SHIM_INNER=<depth>` on every `git`, `gh` and `glab` it
spawns for its own probes, and a shim that sees it resolves the real command —
walking PATH past its own file, the same walk the final exec does — and hands
over without judging.

It is never set on the exec that runs the command a person typed, so a
`git push` that fires a hook that re-enters this tool arrives unmarked and is
checked. Exported by hand it is `UPHOLD_ALLOW=all` under another name, and it
is printed on stderr every time. uphold captures its probes' output, so a
notice on a terminal is one the person set themselves.

The value is a depth, and past `2` the seam refuses with exit `2` and names
the loop instead of running anything.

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
pass, **1** to refuse, **2** to say it could not look.

**A checker need not be asked about text at all.** A shim resolves from an
invocation the **subjects** it is about to publish and the **destination** it
was told to publish them to. Every kind above judges a subject; a rule whose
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

A repository whose tables also stand in front of `glab` shadows the id with
the same built-in and `command.before = ["gh", "glab"]`, because the set's
`commands` ceiling admits only `gh` and `git push`.

A target-judging checker is consulted **once per invocation**, even where the
invocation collected no subject at all:
`gh issue create --repo other-owner/their-repo` with an empty body still
publishes somewhere.

It is **the same rule body** as `prevent-public-push` at `pre-push`, with the
same parameters: `owner`, `owner_required`, `allowed_owners`, `allowed_repos`.

`command.scope = "always"` is the scope to write here, not `public-target`: a
private repository belonging to somebody else is still not yours. The
destination is read off `--repo`/`-R` or off the remote, and no forge is
asked.

**A destination that could not be resolved is exit `2`.** No `--repo` on the
command line and no remote to read one off is a could-not-look, not a pass.

**A checker must read stdin to the end.** One that exits 0 having consumed
part of a long subject — a bare `grep -q`, a `head -c` — is exit `2` rather
than a pass. A refusal after a short read still stands. Both shipped checkers
(`uphold guard --text -`, `uphold scan --text -`) read to EOF.

**`before` is what the checker is asked about, and nothing else.** The match
is the command, then its subcommand words in order — `"gh pr create"` catches
`gh -R acme/x pr create`.

**The editor is a checkpoint.** With no body on the command line, no `--web`,
and a command about to open an editor, the text has not been written yet. The
shim sets the command's own editor variable (`editor_env`, above) to itself:
the command opens *this binary* as the editor, the binary runs the real
editor, reads the file back when it closes, and consults the same checkers
over what was actually typed. A refusal exits 1, which is what makes `gh` or
`glab` abandon the publication; an editor that itself fails is exit `2`, not a
pass.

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

The re-entry is routed by a WORD on the command line. The editor variable is
set to `<this binary> shim --as-editor <command>`, and `--as-editor` is what
tells the re-entered process that it is the editor. Two environment variables
carry the data it then needs, both set by the shim on the command it execs:
`UPHOLD_SHIM_EDITOR_REAL` (the user's actual editor command line) and
`UPHOLD_SHIM_EDITOR_ARGV` (the original argv words, quoted as a shell would
quote them). The editor pass splits the words back exactly and reads them the
way the argv pass did: they decide which `command.before` rules apply, and a
target flag among them decides which repository the forge is asked about. A
value that does not split back is refused with exit 2 before the editor opens,
rather than read as no words at all. A process that inherits either variable
does nothing with it, because only argv routes.

The shim will not hand off to a link that lands on another `uphold`: with two
copies on `PATH`, such as a `cargo install` beside a packaged one, each would
read the other as "the real `git`" and exec it back.

A third file the walk can meet is **another tool's shim** that resolves the
command the same way, by walking `PATH`. mise installs a link named for every
tool it knows (`~/.local/share/mise/shims/gh` points at `mise` whether or not
any mise tool provides `gh`) and walks `PATH` skipping only its own directory.
With that directory ahead of the uphold shim's, each would hand the command to
the other without bound.

So the exec of the real command is marked too. `UPHOLD_SHIM_HANDED` names the
shim's own pid, the command's name, and the file identities the walk has
handed that command to. An exec keeps the pid, so a `gh` that arrives carrying
its own pid under its own name is the hand-off having come back around: it is
not checked a second time, and the walk it makes steps past every file the
marker lists. That pass prints one line on stderr with the path it stepped
past, unless the shim is sure it would check nothing in the invocation
(`gh pr list`). It is not sure where the subcommand could not be found, where
a policy or alias could not be read, or on a pass that also carries
`UPHOLD_SHIM_INNER`. A walk that steps past a file and then finds no command
prints the path either way.

The marker is believed only where that walk meets a file it lists before any
other candidate; one that lists nothing the walk steps past is judged like any
other invocation. A caller that writes the marker itself, listing the identity
of the file the walk meets first, runs the command unchecked, but never
silently where the shim would have checked it. That caller could as well run
the real binary by its absolute path.

A hook that the real command runs, which runs `gh` again, is a fork and
arrives under a pid of its own, so it is judged like any other invocation. The
name is part of the key because a wrapper exec'd as `gh` that then execs `git`
keeps the pid, and that `git` has not been checked. The alias probe is marked
`UPHOLD_SHIM_INNER` like every other probe. No shim manager is named here: the
loop is detected.

Where `current_exe()` cannot be resolved there is nothing to install as the
editor, and the invocation is refused with exit `2`.

### When the policy itself will not load

A policy that exists and cannot be read is fatal for every command the shim
stands in front of, the `git checkout` that would restore the file included.
The way out is:

```sh
UPHOLD_ALLOW=all git checkout policy/principles.toml
```

`UPHOLD_ALLOW=all` is asked **before** the policy is read, and the shim says
on stderr that the command ran unchecked, every time. An empty `UPHOLD_ALLOW=`
switches nothing off.

## `uphold hook` — the caller that spawns no process

```sh
uphold hook claude-code   # the pending call arrives as JSON on stdin
uphold hook codex         # Codex uses the same PreToolUse protocol
```

An agent reaching a forge through an MCP server sends the body over HTTPS from
inside its own process, so there is no command for the shim to stand in front
of. `hook` is that seam without the process: the harness hands over the
pending call and reads a verdict back.

It consults the literal rules, the text-capable guards, **the `prose_regexp`
rules that stand in front of a command**, and the `regexp` and
`require_regexp` rules whose
[`seams`](#seams--which-published-text-seams-run-a-rule) names `hook`. A
refused rule is reported with its `message`, which tells the agent what to do
instead. A prose rule that names no command is left out, as it is at every
`--text` seam.

**Known limit: a commit message under `message`.** The GitHub MCP server's
`create_or_update_file`, `push_files` and `delete_file` take the commit
message under `message`, and its first line becomes a commit subject no local
`commit-msg` hook sees. This seam reads that string as prose, so a lookalike
letter in it passes while a character that draws nothing is refused. `message`
is too generic a key to read as a subject. A pushed range checked with
`uphold guard` still reads the subject after the fact.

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

The `Bash`, `WebFetch` and `WebSearch` calls are judged through a compiled-in
`[[hook]]` table that says these calls publish nothing to a forge:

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
`no-running-os-identity-metadata`, except on a `Bash` call, and at this seam
only `no-running-user-email`, which reads `running-user-email`. The second
refuses the running user's own address, not every email-shaped string. A
refusal and its `--junit` record name the rule and where the address was
configured, never the address or the line it was on. Each string the call
carries, except a title or commit subject, is also read through up to four
layers of percent-encoding (RFC 3986 section 2.1), so `owner%40example.test`
and `owner%2540example.test` are found.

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
document. The hook checks text in the pending arguments; it does not execute
the tool or resolve file paths in its arguments. The inline example matches
the GitHub MCP server, whose reads and destinations the compiled-in `[[hook]]`
table below already describes. Codex hosted tools such as web search do not
run these local tool hooks.

The `.*` is required. A matcher of `mcp__github` holds only exact-match
characters, so it is compared as a string and matches no tool.

The example matcher does not match a GitHub server installed through a
plugin, whose tools are named `mcp__plugin_<plugin>_github__…`: those calls
never reach the hook. The compiled-in `[[hook]]` table below would judge them,
so widening the matcher is the operator's change to make.

**Which calls arrive is the harness's decision; which of them are judged, and
where they publish, is the policy's.** A `[[hook]]` table says which of a
server's tools publish and where to, as the next section describes. Tool-name
rules also run when arguments contain only numbers, booleans, nulls, or empty
containers. Such calls have no argument-text subject; an explicitly supplied
empty string still has one.

The hook does not infer a destination host or repository from arbitrary tool
argument names: a `[[hook]]` table points at them. Destination ownership
(`prevent-unowned-target`) remains a command-adapter check; raw `scan --text`
and `guard --text` input supplies no destination (`guard --text --repo`
names one for scopes and the private-name exemption, not for ownership). A missing required argument
surface is an unread subject and exits `2`, rather than being treated as a
call with no prose.

### Which calls are judged, and where they go: `[[hook]]`

A tool call that publishes is judged as the shim would judge the same act made
through `gh`, under each rule's scope at the repository it publishes to. A
read passes. Which calls publish, and where to, is a `[[hook]]` table:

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
takes names and not patterns, so a write the server adds later is judged.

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
  skipped, out of scope. A name that only ends in a listed one is judged in
  full.
- **A judged call** has its destination read at `owner` and `repo` and asked
  of `forge`, once per call. `forge = "github"` is github.com, and is asked of
  github.com whatever `GH_HOST` names. A rule with a `command` section is
  judged under its own `command.scope`, else the table's scope; with
  `shim = "gh"` that is the repository's own `[[shim]]` for `gh`. A
  `public-target` scope at a private destination stands the rule down, as at
  the shim. The destination's own name is exempt from `no-private-repo-names`,
  as at the shim.
- **A rule with no `command` section** — a git-hook guard reached as a text
  guard, a literal rule — has no scope a table speaks for, and always runs. So
  `no-private-repo-names` from `private-names` still refuses a private name
  bound for a private repository, at the hook and through `gh` alike, because
  it judges against this repository's declared visibility.
- **A judged call without its destination** — no string at `owner` or `repo`,
  or one that is not a repository name (one path segment each) — and **a call
  no table names** are unresolved for every rule whose scope needs a
  destination. `unresolved` decides: `refuse` (the default, and the only
  answer for a call no table names) exits `2` before the call is made; `run`
  lets it through with those rules stood down and says on stderr that this is
  not a pass. A server whose calls should be judged with every rule in scope
  gets a table naming its tools and nothing else, since `scope` defaults to
  `always`.

The load refuses a table whose `tools` is not a regular expression, a `skip`
entry that is not a tool's name, an `owner` or `repo` that is not a JSON
pointer — or is the empty one — a `target = "forge-repo"` without all of
`forge`, `owner` and `repo` (or those without the target),
`target = "git-remote"` (a tool call has no remote),
`scope = "public-registry"`, `shim` beside `scope` or `unresolved`, a `shim`
naming a command no `[[shim]]` in the repository stands in front of, and
`unresolved` where no scope its calls reach can fail to answer. `forge` is
`github` alone. A table in an `inherit.paths` file is refused, as a shim there
is. A rule the hook judges with `command.scope = "public-registry"` loads, but
at the hook that scope is unresolved, and the refusal names the rule. A
pattern or prose rule takes `seams = ["shim"]` to stay off the hook.
`publishes = false` beside `skip`, `target`, `forge`, `owner`, `repo`, `shim`,
`scope` or `unresolved` is refused. See [Shell and web
tools](#shell-and-web-tools).

### What runs where there is no policy

Every other seam requires a policy and exits `2` without one. A tool call is
often made from a directory with no policy, such as a workspace superproject
or a scratch directory, so here:

- The **host-identity rules run anyway**, except on a [shell
  command](#shell-and-web-tools), with the fallback `scan --text` uses.
- The **guards and the prose rules do not run**, because no file declares
  them, and stderr says so.

### The exit code is the harness's, not uphold's

Here the harness owns the protocol. Claude Code and Codex read a refusal out
of a JSON document on stdout at exit `0`. Exit `1` means a failure *of the
hook* and would let the call through, so the refusal travels in the document:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",
 "permissionDecisionReason":"uphold refused what mcp__github__create_pull_request ..."}}
```

It is printed to stderr as well, for a person running `uphold hook` by hand.
`2` keeps its meaning for the things that are uphold's own: a harness name the
binary does not describe, an event that is not JSON, an event carrying nothing
at all where the subject pointer says it should be, and a policy that does not
load. The policy is loaded before the subject is read, so a broken one is `2`
on every call, including one carrying no strings; no policy found is not a
broken one, and loads as empty.

Codex also treats exit `2` with a reason on stderr as blocking the pending
call, so uphold's could-not-look failures block there as well.

**Absent is not empty.** A subject that is present and holds no strings is a
call carrying only numbers and flags: read, and clean. A subject that is a
bare string rather than an object is judged as text.

### What it reads out of the call

Every string anywhere under the harness's input pointer, at any depth. There
is no list of field names per tool to go stale.

A key decides only which check a string gets. A string whose nearest key is
`title`, `commit_title` or `subject` is judged as a subject, and one under
`squash_commit_message` or `merge_commit_message` as a subject on its first
line and prose below it — the closed list the shim reads `gh api` and
`glab api` fields by. A string under any other key is prose. Every checker
other than the guards still reads the call's strings joined.

### Adding a harness

The shapes are data, one row per harness: a pointer to what the call is
called, a pointer to what it is about to send, the refusal document, where in
it the report goes, and which exit code that harness reads as blocked. A name
the table does not carry is refused and the known ones are listed.

### The end of a turn: `[stop]`

Both plugins' `SessionStart` and `Stop` entries for `uphold hook` (see
[configuring it](#configuring-it)) hold the end of a turn to the commands a
repository names:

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
  already failing does not block, and is named in `systemMessage`. With no
  baseline, because `SessionStart` is not configured or the id was unusable,
  every failing command blocks and the reason says so. A baseline still being
  written is waited for, up to 300 seconds from when it started (a killed one
  is not waited on again), so the `Stop` entry's `timeout` covers that wait
  plus one run of the gate.

A turn's end is blocked once. When `stop_hook_active` says this stop follows a
block, a gate still red is named in `systemMessage` and the turn ends. A
command that cannot be started is exit `2`; at `Stop` that sends stderr to the
agent as the reason, so a broken gate fails closed, once: on a stop that
follows a block it is named in `systemMessage` instead. With no policy, or no
`[stop]`, nothing runs, and stderr says no gate was checked. `--junit` is not
written for these two events. The gate judges the session's working directory,
so work done in a separate `git worktree` is checked only if the session runs
there.

## `uphold audit --for-publication`

Every guard asks whether the target is public **now**, so content written into
a private repository is allowed at write time. Making the repository public
republishes the tree, every commit message, and every issue and comment at
once, and no seam has a trigger for it.

```sh
uphold audit --for-publication
```

It is not a hook. It judges under the visibility the repository is *about to
have*, using the repository's own `no-private-repo-names` rule with that one
field overridden.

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

What it reads is **every blob reachable** from `HEAD`, from `origin`'s
branches and from the retained pull-request refs — not `HEAD`'s tree. A name
committed and deleted before `HEAD` is still served by the forge. On the forge
side it reads issue and pull-request **titles** as well as bodies, plus review
bodies and review-thread comments, and a listing that comes back at the
request cap is reported as truncated.

Two surfaces survive a history rewrite: `refs/pull/<n>/head`, which is fetched
explicitly and scanned, and comment **edit history**, which no API exposes.

Where a fetch of `refs/pull/*/head` brings back nothing,
`git ls-remote origin 'refs/pull/*/head'` separates "the forge retains none",
which leaves the run able to exit `0`, from "the fetch matched nothing", which
is a surface that went unread.

The reachable blobs are read by **one** `git cat-file --batch`, and a run over
more than a couple of thousand objects prints its progress on stderr.

An object the batch names without content — the ordinary case in a shallow or
partial clone — is reported as a surface this run could not read, and so is
exit `2`.

Each blob is decoded the way the guards decode it: a byte-order mark is
honored, so a UTF-16 file is searched as the text it holds. A blob that is
neither text nor binary — Latin-1, or a UTF-16 mark over bytes that do not
decode as UTF-16 — is reported as a surface this run could not read, is left
out of the count of surfaces read, and so is exit `2`. It is still searched
for what its bytes spell in ASCII, so a name written in it is reported too,
and that finding makes the exit `1`: a violation outranks an unread surface,
and both are printed. A binary blob is still searched, where the guards skip
it.

The edit history is a **standing caveat**, not an unreadable surface. It is
stated in the body of every report and is *not* counted as something this run
failed to read. Exit `1` for something found, `2` where a surface this run
tried to read could not be read, `0` when every surface a flip would republish
was read and was clean — subject to the standing caveats, which the clean line
says.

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

**There is no heuristic malware scanner.** The window between a malicious
release being published and OSV learning of it is closed at install time, by
the package manager's own release-age setting, which refuses a version younger
than a chosen number of days (bun's `minimumReleaseAge`, uv's `exclude-newer`
with a relative duration, Dependabot's `cooldown`). A `[[supply_chain.waive]]`
row naming guarddog is ignored and named on stderr; delete it.

The scanners come from the host's own toolchain; none is built or fetched
here. A tool that is not on PATH is **could not look**: reported by name, exit
`2`.

Each of the four also has a **version floor**. Several sections read a
scanner's own output to learn that it did not look, and each reader was
measured against one release. Before a scanner runs it is asked its version
(`--version`; `cargo deny --version` and `cargo vet --version` for the two
cargo subcommands), and the first `major.minor.patch` it prints is compared
with the floor:

| scanner | floor |
|---|---|
| osv-scanner | `2.5.1` |
| zizmor | `1.30.0` |
| cargo-deny | `0.20.2` |
| cargo-vet | `0.10.2` |

A release below its floor is **could not look** for that section, exit `2`,
naming the tool, the version found and the floor. So is a version command that
fails, and one whose answer holds no version this can read. The floors live in
`src/supply.rs`. Newer releases are accepted.

**A floor raised in an uphold release can newly exit `2`** on a host whose
scanner is older than the new floor, with no change to the tree being scanned.
The release notes name every floor that moved, so upgrade the scanner in the
same step as uphold.

Per section: `vendor/`, `upstream/`, `target/`, `node_modules/` and `.git/`
are never descended into, because vendored and third-party manifests are out
of scope. cargo-deny runs once per crate or workspace root against the root
`deny.toml` (no `deny.toml`, and the section says so and stands down);
cargo-vet runs only where a `supply-chain/` store exists; the git pins check
reads each `uv.lock` through `uv export` and each `package.json` directly (see
[below](#git-pins-git-sources-urls-and-paths)). A section with nothing to read
says so.

**No scanner writes a lockfile into the tree it scans.** cargo-deny, the
`cargo metadata` below and cargo-vet run with `--locked`, so a lock that is
missing or out of step with its manifest is the tool's refusal rather than a
file resolved and written for the scan. `uv export` runs with `--frozen`: it
reads a `uv.lock` as it is and writes nothing; whether the lock is in step
with its `pyproject.toml` is for `uv lock --check`. A crate root with no
`Cargo.lock` beside it is asked of the locks that are here before cargo-deny
is pointed at it, by `cargo metadata --locked` of each crate that has one,
nearest enclosing first:

- a **workspace member** of a crate whose lock lists it is run on its own,
  through that lock;
- a **path dependency** that is not a member, such as a vendored
  path-dependency crate without its own lockfile, is not run alone. The
  versions that ship are judged by the run of the crate whose lock pins it,
  and the line says so: `<manifest>: checked through <parent manifest>`. It is
  counted in `N crate(s) checked`;
- **anything else** is not checked, which is could-not-look (exit `2`):
  `NOT CHECKED: <manifest>: no Cargo.lock: cargo-deny would resolve versions
  nobody builds`. Where a lock that might pin it could not be asked, the reason
  names that lock and what cargo said.

zizmor is handed the repository's own `zizmor.yml` where one exists, and a
**bundled default** (`ref-pin`) where none does. `--config` is always named
explicitly, because zizmor handed several paths finds no config and falls back
to its hash-pin default.

Each scanner's own exit code decides; findings are shown, never re-judged.
The one filter applied is cargo-deny's headline lines, dropping the four
classes that describe `deny.toml` rather than a dependency.

Three hook ids ship it in `.pre-commit-hooks.yaml`. The dependency sections
never run at `pre-commit`, because each reaches the network.
`uphold-supply-chain` at `pre-push` scans the range; `uphold-supply-chain-all`
at `manual` carries `--all`, since one entry cannot vary its arguments by
stage. Pin the first for the push gate and the second for a schedule — only
the full sweep can find an advisory published against a dependency no commit
touched. `uphold-supply-chain-staged` at `pre-commit` carries `--staged`
([below](#gitleaks-which-owns-secret-shapes)). All three are absent from
`hooks/lefthook.yml`, because a command there would arrive in every consuming
repository with a `ref:` bump and refuse every push on a machine without the
scanners. A lefthook consumer opts in by writing the command in its own file.

### A scheduled sweep in CI

`uphold-supply-chain-all` exits `2` on a runner that lacks a scanner the tree
needs, and as a `manual`-stage id it runs only when something asks for that
stage. In the recipe below [mise](https://mise.jdx.dev/) installs the scanners
and the job runs the manual stage weekly.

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

`latest` satisfies each floor above. gitleaks is pinned for the reason given
[below](#gitleaks-which-owns-secret-shapes). A lefthook consumer writes the
same job with `lefthook run` and a named group holding
`uphold supply-chain --all`.

Pin `uphold-supply-chain` itself only at `pre-push`. At any other stage there
is no pushed range, and every run is exit `2`. `uphold check` refuses a
`.pre-commit-config.yaml` that pins it anywhere else, naming the stage and the
id for the sweep, and the no-range refusal names both ids.

### gitleaks, which owns secret shapes

The sixth section is **gitleaks**, the only secret-shape check: token formats,
a per-rule entropy threshold, and path and regex allowlists, maintained
upstream. The `credentials` set covers what a commit scanner does not:
`no-env-secret-values` reads populated env files, and
`no-browser-profile-artifacts` reads paths. A claim in `policy/upheld.toml`
for secret shapes names `uphold-supply-chain` or `uphold-supply-chain-staged`.

It reads **commits**, not files: each pushed range at `pre-push`, and every
commit under `--all` or for a branch the remote does not have. It never reads
the working tree, which holds ignored files such as a populated `.env`. Nor
does it read **git notes**: a pushed `refs/notes/*` ref is a declared gap in
every section, because it carries no manifest, and gitleaks reads the
cache-key hashes in a signed gate record as API keys.

It runs only where the policy **inherits `credentials`**; elsewhere the
section says it was not asked. A missing gitleaks is exit `2`.

It is the one scanner **pinned to a version**, `8.30.1`, because its verdict is
the rule list compiled into it: two versions are two gates over one commit. A
gitleaks reporting any other version — a `go install` build reports none — is
exit `2`, naming the version wanted.

A `.gitleaks.toml` at the root is handed over with `--config`; without one, a
bundled default
([`policy/gitleaks.default.toml`](../policy/gitleaks.default.toml)) extends
gitleaks' own rules and allowlists test trees (`tests/`, `test/`,
`*_test.go`). `--config` is always explicit, so a `GITLEAKS_CONFIG` variable
cannot change the gate. A `.gitleaksignore` at the root holds the fingerprints
of accepted findings.

gitleaks answers `1` both for findings and for a scan it could not finish, so
it is run with `--exit-code=3`: `3` is a finding (exit `1`), and any other
non-zero code is could-not-look (exit `2`). Findings print with `--redact`.

**`--staged`** runs gitleaks alone over the index (`gitleaks git --staged`),
for the `pre-commit` id `uphold-supply-chain-staged`. It sees a secret while
unstaging is still the fix, before it is in local history. The same conditions
apply: only where the policy inherits `credentials`, the same pin, the same
config and exit codes, and a missing gitleaks is exit `2`. `--staged` with
`--all` or `--base` is a usage error. A staged finding has no commit, so its
fingerprint is `file:rule:line`; gitleaks matches that form in
`.gitleaksignore` for a commit scan too, so one line accepts a finding at both
stages.

### The range

The command scans **what a range changed**, not the tree. At `pre-push` the
range is the one the push guard already reads — git's ref lines on stdin, or
the `PRE_COMMIT_FROM_REF` / `PRE_COMMIT_TO_REF` pair pre-commit and prek
export in their place. `--base REV` names one by hand (`REV..HEAD`); `--all`
scans every manifest. **No range and no flag is exit `2`**, naming both flags.

The scanners open files in the working tree, so each changed file a scanner
would read is compared with the copy the range ends at. One that differs on
disk, or is missing from it — another branch checked out, an uncommitted edit —
is exit `2`, naming the file: check out the commit being scanned, or put the
edit aside.

The changed set is filtered to `Cargo.toml`, `Cargo.lock`, `uv.lock`,
`pyproject.toml`, `package.json`, `package-lock.json`, `.github/workflows/**`
and the unscanned CI configuration below, so a push carrying only a
`.circleci/config.yml` is told the file went unscanned. A range holding none
of them runs none of the first five sections and says so in one line; where
gitleaks is not asked for either, that is the whole run and it exits `0`. Per
scanner: osv-scanner is handed the changed lockfiles by path; zizmor the
changed workflow files; cargo-deny each crate root whose `Cargo.toml` or
`Cargo.lock` moved, and the crate whose lock pins a moved path dependency;
cargo-vet only where a `Cargo.lock` moved and a store exists; the git pins
check each directory with a `uv.lock` whose `uv.lock` or `pyproject.toml`
moved (one with no `uv.lock` is named and left out, as the whole-tree walk
leaves it out) and each changed `package.json`; gitleaks each pushed range as
`--log-opts=FROM..TO`, whatever files it touched.

A **submodule pointer** that moved is expanded inside the submodule and its
paths prefixed. Where the submodule's object store lacks either commit the
range cannot be read, so every manifest under it is in scope and the run says
so; a branch the remote does not have widens the same way, for the push that
introduces everything. A submodule that is **not checked out** is exit `2`.

### CI configuration nothing here scans

zizmor parses GitHub Actions and nothing else, so a pipeline defined for any
other vendor is read by no scanner here. Where a run finds one it says so, by
name:

```text
== zizmor -- workflow security
   .circleci/config.yml is CI configuration no scanner here reads -- a declared gap, not a scanner that failed
   1 workflow directories
```

The files named are anything under a `.circleci/` directory at any depth, and
`.gitlab-ci.yml`, `.gitlab-ci.yaml`, `azure-pipelines.yml` or `Jenkinsfile`.

The line is a declaration and does not change the exit code.

[checkov][checkov], the one scanner found that reads a CircleCI config, is not
used because it fails open: on a YAML parse error it exits `0` with
`"parsing_errors": 0`.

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
`owner_from` answers. It is never read off `origin`. A policy that declares no
owner has no first-party git source.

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

How each scanner's exit code, stdout and stderr are read:

- **osv-scanner** separates them itself: `0` clean, `1` a vulnerability, `127`
  a path, lockfile, config or query it could not read, `128` inputs that
  yielded no package. Only `1` is a finding.
- **zizmor** answers `11` through `14` by highest severity present, so any
  other non-zero code audited nothing. Its dangerous case is exit `0`: handed
  one unparsable workflow among good ones it skips that one, audits the rest
  and reports no findings, and its SARIF asserts `executionSuccessful: true`.
  The `failed to parse input:` line on stderr is the only witness, and it is
  read.
- **cargo-deny** returns a bitmask — `1` advisories, `2` bans, `4` licenses,
  `8` sources — so a matched RUSTSEC advisory and a database it could not
  fetch share the `1`. A run that reached its checks prints the per-check
  summary on stdout; one that did not leaves stdout empty.

### cargo-vet and exit 255

cargo-vet answers `255` for two different facts. Dependencies that carry no
audit exit `255` and name them, which is a finding. A run that could not
happen at all — no store to read, a store that does not parse, a lockfile
`--locked` refuses — also exits `255`. Every non-zero code is read as a
verdict, so a run that could not start reports as out of step.

The output tells the two apart: a vetting failure prints `Vetting Failed!` to
stdout and leaves stderr empty, while a run that could not start prints
`ERROR` to stderr and leaves stdout empty, and
`cargo vet --output-format=json` separates them too. The section does not read
these.

## `uphold hooks --identity` — across repositories

```sh
uphold hooks --identity ../repo-a ../repo-b ../repo-c
```

This command reads several repositories, because only a comparison shows that
copies of a hook declaration stopped agreeing. `uphold check` reconciles each
of them green.

There are four findings:

| finding | means |
|---|---|
| `forked` | one id, two declarations — different `args:`, a different `entry:`, a different glob |
| `pinned apart` | one id, one upstream, two revisions. Everybody runs the check; some run an older one |
| `absent` | an id **most** of the set declares and one does not |
| `drifted` | the pre-push delegate `hooks --install` writes, in a repository where it is no longer the text **this binary** writes |

`absent` is reported only where a majority declares the id, because a
repository with no Go in it has no business declaring `gofmt`.

The same id in a `.pre-commit-config.yaml` and in a `lefthook.yml` is one
check written in two formats; the two are never compared against each other. A
lefthook command under two hook names is two declarations, not one that
disagrees with itself.

The pre-push delegate is read as a declaration too, under the id `pre-push`
and the manager `git`, from the directory `core.hooksPath` names (or
`.githooks` when it names none) — so a tree that keeps its hooks elsewhere is
read where git reads it. Its body is the file's *effective lines*: the shebang
and every line that is not a comment, with a line ending in `\` joined to the
next and whitespace runs collapsed, so a copy that wraps one command at a
different word is the same declaration. Two copies that match each other are
compared with the binary as well, because both can hold the text an older
release wrote. `drifted` is reported per repository, and `no-stale-hook-pins`
refuses the same drift at pre-push. `hooks --install --check` shows the
difference.

Exit `0` when every declaration agrees, `1` on a divergence, `2` when a named
directory is not a repository.

### Waivers

`policy/hooks.toml`, in the repository the command is run **from**.

```toml
[[waive]]
id = "uphold-guard-push"
findings = ["absent"]        # or omit: covers all four
repos = ["uphold"]           # or omit: every repository in the comparison
reason = "the hooks repository cannot pin itself"
```

One file holds both halves: the waivers this command reads and the `[[probe]]`
fixtures `uphold probe` drives. Both readers refuse a misspelled field of
their own.

`reason` is required and an empty one is refused, as is a waiver naming a
finding that does not exist. A waiver that matches nothing in the repositories
named on the command line is **reported**.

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

The file that needs this is `pre-push`. As of prek 0.3.13, prek computes the
pushed range as `<local sha> --not --remotes` and, when that range comes back
empty, skips the whole pre-push stage — `always_run: true` included.
Repointing `origin` at somebody else's remote is a URL edit, not a commit, so
the push that publishes the entire history can have an empty range. The
written `pre-push` runs `uphold guard --stage pre-push` unconditionally,
reading the destination off argv, and only then delegates to the runner.

git itself does run the hook for an empty range (checked with git 2.55.0): a
push whose every ref is already up to date starts the pre-push hook with the
remote's name and url on argv and **nothing** on stdin. `uphold probe` drives
that push with `push = "empty"` (below).

The other three files are delegates. `core.hooksPath` makes git look for
**every** hook in the named directory, so a directory holding only `pre-push`
would silently switch the other stages off.

It fails closed: the written `pre-push` refuses (exit `2`) when `uphold` or
the runner is not on PATH; a file in the directory this command did not write
is refused, never replaced; a `core.hooksPath` already pointing elsewhere is
refused, never repointed; and a `default_install_hook_types` naming a hook
type outside the four is refused, because that type would otherwise stop
firing. lefthook is refused by name: it installs and owns its own hooks. A
push whose every ref lands under `refs/notes/` runs the guard and not the
runner, because it carries no tree. When no `core.hooksPath` is set,
installation also checks the default hooks directory Git resolves, including
the shared directory of linked worktrees. Existing executable hooks there are
named and refused before any files or configuration change; migrate their
behavior before retrying. Executable `.sample` files and non-executable files
are inert.

**`--check`** writes nothing and says, for each of the four files, whether it
is absent, written by this command and matching this binary, written by this
command and **not** matching (an older install, or edited since — rerunning
`--install` rewrites it), or not written by this command — with the diff
wherever the lines differ — and whether `core.hooksPath` actually points git
at the directory. Exit `0` only when all four match and git runs them; `1`
otherwise. On Unix, executable access is checked for the invoking user,
including the applicable permission class and ACLs.

## `uphold probe` — can each hook refuse?

```sh
uphold probe                       # runner detected from the config and PATH
uphold probe --runner lefthook     # or named
```

A hook that **cannot fail** reports the same green tick as a hook that keeps
finding nothing. For example, an entry declared as `gofmt -l .` can never exit
non-zero, because `gofmt -l` *prints* its findings and exits 0.

So each probe drives one hook to both verdicts, in a throwaway `git worktree` at
HEAD — never the tree you are standing in:

1. plant the fixture it must refuse, run that hook **alone**, expect non-zero;
2. put the clean fixture in its place, run it again, expect zero.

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

`expect` pins the refusal to the *rule* the probe is about. Without it, a
planted fixture that trips a **neighboring** rule in the same hook reads as a
demonstrated gate. An empty `expect` is refused.

For `timeout_seconds` the nearest declaration wins — `--timeout` for one run,
the probe's own field, then the file's — and with none of the three the run
waits without limit. `timeout_seconds = 0` is refused wherever it is written.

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
a rule that reads **tracked** files sees every plant. This includes fixtures
matched by `.gitignore`. A staging failure is exit `2`, with git's diagnostic.
A fixture path must name a file within the worktree: absolute paths, parent
traversal and `.git` metadata are refused, as are paths through symlinks.
These checks apply before planting and before removing a fixture.

### `push = "empty"` — the range the delegate exists for

```toml
[[probe]]
id = "empty-range"                 # the report's name for it; no runner declares it
push = "empty"                     # the only value
refuses = "someone-else/widget"    # a destination, not a file
allows = "acme/widget"             # the owner the policy pins
expect = "prevent-public-push"
```

One probe is not a `<runner> run <id>`. The pre-push delegate
`uphold hooks --install` writes exists for a push whose range is **empty** —
prek skips its whole pre-push stage over one — and a runner run can never
reach that case. So `push = "empty"` drives `git push` itself: a throwaway
bare remote is made, brought to the worktree's tip with a push that skips the
hooks, and then pushed to again **through** the hooks git runs, so there is
nothing to send. The remote is named on the command line for that one push and
never added to the repository's config.

The fixture is a **destination**, because an empty range carries no content.
`refuses` and `allows` each name one, as `owner/repo`: the bare remote is made
under a directory of that name, so the url git hands the hook parses to the
same `owner/repo` the guard would read off a forge url. A value that is not
one owner, one slash and one repository is refused at load, and so is a `path`
or a `stage` beside `push`.

The six verdicts are the runner probe's. A tree with no delegate — nothing
installed, or a directory `core.hooksPath` does not point at — reports
**ACCEPTED what it is declared to refuse**, because that push went through.
Set `expect`: the delegate refuses every push when `uphold` is not on PATH,
and that refusal does not name the guard.

The count of declared hooks with **no** probe is printed every run. A probe
naming a hook nothing declares is refused (a `push` probe names none), and so
is an empty `refuses`.

Exit `0` when every probed hook behaved, `1` when one could not fail or
refuses everything, `2` when there is no runner to drive them with. `probe`
runs the repository's own hooks, which means the programs it already trusts on
every commit.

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
claim's rule id is not compared, so a rename lands in one change: the hook and
the claim that names it move together.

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

A claim the base could not reconcile enforced nothing there and is not
required here. A base that declares no claims keeps nothing, and says so. A
base with no policy, an unreadable declaration, or a reconcile that could not
look is exit `2`.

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
commit message (`uphold-scan-text`, or the same command under lefthook), and
the hook where a tracked `.claude/settings.json`, `.codex/hooks.json` or
inline `[hooks]` in `.codex/config.toml` runs `uphold hook`. A pinned hook id
counts without asking whether `pre-commit install` ran, and a shim table
counts without asking whether the link is on PATH. Hook trust in Codex and
user-level settings are outside this declaration check. A settings file that
cannot be parsed in its JSON or TOML format is exit `2`, including when
another settings file declares a valid hook.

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

No behavioral evidence is saved or reused. Demonstration establishes only the
exercised cases at that snapshot, not universal correctness, coverage of every
seam, or independence from the author of the fixtures. The snapshot does not
capture external inherited policies, runner dependencies, machine
configuration, or remote services; the report is evidence of this invocation
only.

The Python review and OSCAL consumers read this JSON contract. They reject
unknown schema versions, malformed or inconsistent reports, unexpected process
statuses, and any unavailable evidence. Review accepts an evaluated refusal
and retains the claims that reconciled. OSCAL requires a clean report. Neither
consumer parses the human report's wording.

`--coverage` finds a rule firing under no claim, which a reconcile cannot see.
It reports and does not refuse: `0`, or `2` where a tier's configuration could
not be read, with a count of `?` rather than `0`. See
[DESIGN.md](DESIGN.md#coverage-is-not-the-reconcile).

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

Prints a JSON Schema (draft 2020-12) for `principles.toml`, and for the
bundled sets and `inherit.paths` files, which are read by the same
deserializer. It is derived from the structs that read the file, so an unknown
key is refused by both, and a key's description is the doc comment on its
field. The command takes no arguments; exit `0`.

The schema states the shape only. A rule that carries two checks, a `[set]`
header outside a bundled set, an `owner` beside an `owner_from`, and a regular
expression that does not compile are refused after the read, with the rule's
id in the message; `uphold scan` or `uphold rules --effective` is what says it
loads.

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
`uphold` is pinned to.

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

A compiled entry is `claim`, `applies_when` and `review_questions`.
`[review] max_lines` (default 900) budgets that compiled document, and is a
different field from the [rule
one](#max_lines-and-max_bytes-and-the-baseline-that-ratchets-them) of the same
name: see
[DESIGN.md](DESIGN.md#why-the-review-tier-is-not-what-that-record-refuses).
Over budget fails the build and says to shorten records or narrow
`include_domains`. Its values come from the closed list in
[`principles/SCHEMA.md`](../principles/SCHEMA.md#domains), and a value outside
it is exit `2`: a filter no record can match would compile an empty document.

`--print` is for a repository that has just adopted uphold, where no rule
claims anything yet. It compiles the same document under the same `max_lines`
budget, writes it to stdout, and writes no file. A `yes` record that nothing
claims does not refuse it. Those records are listed by id on stderr, apart
from the document, as rules uphold could enforce there, each with the
`no_subject_here` alternative below. `--emit` and `--check` refuse them.

When a repository has no subject for a principle, say so with a reason:

```toml
[review.no_subject_here]
backpressure = "Nothing here has a queue, an admission decision, or a producer to slow down."
```

An entry goes stale the moment a rule does claim the record, and is reported
then.

### Controls: can a record produce a finding at all?

A control is a change a record must find, the
[probe](#uphold-probe--can-each-hook-refuse) fixture one tier up. It tells a
record nobody has raised from one no reviewer could act on:

```toml
[[review.control]]
record = "single-authoritative-source"
catches = "Add a hand-written page restating what the generated one already compiles."
misses  = "Change the renderer that generates it."
```

`catches` is a change the record **must** be found by; `misses` is optional
and is a change it must **not** fire on. An empty `catches` is refused. So is
an empty `misses`, a field no control has, a `record` the catalog does not
define, and a `record` no reviewer is shown: one that is `automatable = "yes"`
is excluded from the compiled document because a static rule already refuses
it, and one outside `include_domains` here is not in the document either. The
shape of the declaration is exit `2`; a control that names the wrong record is
exit `1`, beside a stale exemption.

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

It carries `record`, `catches`, `misses` and the uncontrolled list, and
nothing from the catalog.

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
read it. Keep a key in the environment, not in the command, because the
command is printed. Name the model in the command too, as `--model x` does
above: the drive cannot ask a command which model it called.

The second line is the hash of the prompt the reviewer was handed.

**The reference reviewer is a prompt, not a client.**
[`scripts/reviewers/prompt.md`](../scripts/reviewers/prompt.md) is the
instruction a reviewer gives its model, and the drive sends it in every
payload. It is part of what is measured, so it is hashed in every result. A
reviewer that uses its own prompt still runs, but its score is not a score of
this one. uphold ships no model client: the command carries the model, the key
and the budget, and these two are examples, not shipped files.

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

A control holds when every run named the record against `catches` and none
named it against `misses`. pass@1 is the mean share of runs that caught their
plant, and pass^k the share of controls caught on all `N`. The exit is `0`
when every control holds and `1` when one does not. A reviewer that exits
non-zero, cannot be run, or prints a line that names no record in the document
is exit `2` and not scored as a miss. So is one that has not answered within
`--timeout` seconds (default 300); a person answering at a prompt passes a
longer one. See
[DESIGN.md](DESIGN.md#a-control-is-the-probe-fixture-one-tier-up).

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
and any "(recommended)" is taken off them; `--seed` repeats a shuffle, and
every run prints its seed.

A run gives the ruling when its kind and option are the control's, an answer
or a `none` cites at least one line, and every citation names an adopted
record, a line its file has, and a quote that line contains. A control holds
when at least `--agree` runs give it (default: all `--runs`, default 3). With
`--auditor`, one run that gave the ruling in every `--audit-every` (default
5), at least one per control, is handed to that command as `{"document",
"question", "options", "answer" or "none", "citations"}` and nothing else the
ruler printed; it prints `{"supported": true}` or
`{"supported": false, "reason": "..."}`, and an unsupported run stops the
control holding. Without one, the report says the citations' support is
unaudited. The skill's closest-precedent step is not scored, because the
document carries no issue history.

The skill escalates two kinds of question that the records alone would appear
to answer. One bounds, narrows or removes a capability that exists in part:
the skill adds the option that completes it, and whether to complete or remove
it is a product choice no adopted record decides. The other has an answer that
rests on a line stating an effect on users (latency, cost, availability, data,
or that nothing is lost) that carries neither a measurement, with how and when
it was taken, nor a cited source. A control for either expects
`escalate = true`, beside a control the records do decide, so that a ruler
which escalates everything fails one of the pair. Beside the records and
orders in `document`, the ruler sees only `question` and `options`, so the
facts that make the question one of these kinds are written into the question.
The control scores the kind and not the reason.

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
the line ceiling) does not stop a ruling run. Exit `2` when no ruling control
is declared, when an adopted id is missing from the catalog beside
`uphold_check.py` (a binary and a script from different releases), for a
control with no `question`, fewer than two distinct `options`, an `answer`
that is not one of them, or not exactly one of `answer`, `escalate = true` and
`none = true`, and for a ruler or auditor that exits non-zero, stalls past
`--timeout`, or prints anything but the objects above, an answer that is not
an option it was shown included.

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
mix in one list. That `why` is optional, where an order's is required. It is
printed and never parsed, and a ruling reads it as context. Every pair of
adopted records that names the other in `conflicts_with` takes exactly one
`[[decide.order]]`: `prefer` is the record whose answer wins where the two
disagree, `over` the one it wins over, and `why` the reason, for whoever
reviews the order. `conflicts_with` is symmetric, so one order covers the pair
whichever end lists it.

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
its latest tag. uphold neither reads nor parses its items. The `design-ruling`
skill reads it, escalates an option that contradicts an item without naming
the change, and lists the item ids an answer changes on its `Answered:` line.
A repository that declares none rules from the records alone.

`uphold check` holds the table to the catalog this binary carries and prints
the adopted list and its orders after the reconciled claims:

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
the record's `summary` or `claim` copied, an adopted conflict with no order,
an order naming a record the repository does not adopt, an order over two
records that do not conflict, a second order over a pair already ordered, and
a specification with no `repository` whose `path` does not exist here. Exit
`2`, at load and so from every command that reads the policy, for a table
whose shape is wrong: an unknown key, an `order` missing `prefer`, `over` or
`why` or holding a blank one, an id adopted twice, an adopt entry that is
neither an id nor a table, an adopt table with a key other than `id` and `why`
or a blank `why`, a `[decide.specification]` with a key other than `path` and
`repository`, a blank `path`, an absolute one or one through `..`, or a
`repository` that is not `owner/name`, and `[decide]` in a bundled set or an
`inherit.paths` file. `uphold schema` describes the table.
