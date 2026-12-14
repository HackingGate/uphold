//! Which files a rule looks at.
//!
//! The old engine answered this twice. Line mode handed `--glob` flags to
//! ripgrep and let ripgrep decide; redacted mode re-implemented the same
//! question in Python with `fnmatch`, plus a documented retry that stripped a
//! leading `**/` because `fnmatch` does not model a glob matching zero leading
//! directories. The two were kept "aligned" by hand, which is the arrangement
//! where a rule quietly means something different depending on an unrelated
//! top-level flag.
//!
//! There is one implementation now, and it is ripgrep's: the `ignore` crate's
//! `Override`, which is the exact type ripgrep builds its own `--glob` handling
//! on, including the rule that the LAST matching glob wins.
//!
//! What the globs are applied TO is git's index. A content rule is a claim
//! about what this repository carries, and what it carries is what git tracks:
//! a tracked file that some ignore pattern also matches -- a `.gitignore` line,
//! a `.git/info/exclude` entry, or the operator's own global ignore file, which
//! is not in the repository at all -- is still tracked, still pushed, and still
//! read by everyone who clones it. Git ignore rules do not apply to a file git
//! already tracks; a walker's do, so a walk cannot see that file, and a rule
//! that cannot see a file reports it clean. Where there is no index to read,
//! the tree is walked with no ignore rules consulted at all, which selects a
//! SUPERSET of what is tracked -- over-reporting is the direction a checker is
//! allowed to fail in, and hiding a file is not.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Once;

use ignore::WalkBuilder;
use ignore::overrides::{Override, OverrideBuilder};

use crate::config::{Reach, Rule};
use crate::error::{Fatal, Result};

/// Paths this repository declares are NOT TEXT in `.gitattributes`.
///
/// `-text` is git's own way of saying so, and a repository that tracks captured
/// artifacts has a real use for it: a page kept byte-for-byte in the encoding
/// its venue served, where the bytes are the evidence. Content rules are about
/// text somebody here wrote, so these are skipped -- and counted, because "we
/// did not check these" and "these were clean" must never look the same on the
/// way out.
///
/// The second half of the answer is the reason it could not be given. An empty
/// list means the repository declares nothing `-text`; a `Some` reason means the
/// question was never answered, and the two must not arrive looking alike --
/// `index_bytes` in this same module carries a note saying exactly that about
/// `None` and an empty list, and this function used to break the rule its
/// neighbour states. The consequence of folding them was not a missed finding
/// but an invented one: a declared binary file stops being excluded, so an
/// `encoding` or `allowed_scripts` rule reports on bytes nobody wrote as text.
/// That is the safe direction to fail in and still an unmeasured claim.
pub(crate) fn not_text_paths(root: &Path) -> (Vec<String>, Option<String>) {
    let Some(listed) = index_bytes(root) else {
        // No git, or no repository. The declaration is optional, and its absence
        // means nothing is declared -- not that something failed.
        return (Vec::new(), None);
    };
    if listed.is_empty() {
        return (Vec::new(), None);
    }
    match declared_not_text(root, &listed, false) {
        Ok(found) => (found, None),
        Err(reason) => (
            Vec::new(),
            Some(format!(
                ".gitattributes: {reason}, so which paths this repository declares are not \
                 text is unknown. Every tracked path was treated as text, which means a \
                 declared binary file was searched by the content rules rather than skipped."
            )),
        ),
    }
}

/// Which of `listed` (NUL-separated paths) git reads as `-text` in `directory`,
/// or why it could not say.
///
/// `elsewhere` is a repository other than the hooked one -- a pinned member --
/// which is asked with the hooked repository's environment taken away, for the
/// reason [`crate::git::try_run_elsewhere`] gives. That function cannot be used
/// itself because this question travels over stdin.
fn declared_not_text(
    directory: &Path,
    listed: &[u8],
    elsewhere: bool,
) -> std::result::Result<Vec<String>, String> {
    let mut command = crate::shim::inner_tool("git");
    if elsewhere {
        crate::git::elsewhere(&mut command);
    }
    let Ok(mut child) = command
        .args(["check-attr", "--stdin", "-z", "text"])
        .current_dir(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Err(String::from("git check-attr could not be started"));
    };
    let (Some(mut sink), Some(mut source)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(String::from("git check-attr gave no pipe to speak to"));
    };

    // The two pipes move at the same time, on two threads, and that is not a
    // style preference. `check-attr` answers each path as it reads it, so on a
    // repository with a few thousand tracked files it fills its stdout pipe --
    // 64 KiB on Linux -- long before it has read the last path off stdin. A
    // parent that writes the whole list before reading a byte is then blocked
    // in `write_all` on a full stdin pipe while the child is blocked writing to
    // a stdout pipe nobody is draining, and neither ever moves again: the check
    // hangs with no output, no exit code, and nothing in a log to say why.
    let mut answered: Vec<u8> = Vec::new();
    let drained = std::thread::scope(|scope| {
        scope.spawn(move || {
            // Whatever git makes of the list, the handle is dropped when this
            // closure ends, and closing stdin is what tells `--stdin` the list
            // is finished.
            sink.write_all(listed).ok();
        });
        source.read_to_end(&mut answered)
    });
    // Reaped either way. The child holds a slot in the process table until
    // somebody waits for it, and its status is the only thing that separates a
    // complete answer from a truncated one.
    let finished = child.wait();
    if drained.is_err() {
        return Err(String::from("its answer could not be read to the end"));
    }
    match finished {
        Ok(status) if status.success() => {}
        Ok(status) => {
            return Err(format!(
                "git check-attr exited {}",
                status.code().unwrap_or(-1)
            ));
        }
        Err(error) => {
            return Err(format!("git check-attr could not be waited for: {error}"));
        }
    }

    // `check-attr -z` emits path, attribute, value as three NUL-separated fields.
    let fields: Vec<&[u8]> = answered.split(|byte| *byte == 0).collect();
    let mut found = Vec::new();
    for chunk in fields.chunks(3) {
        let [path, _, value] = chunk else {
            continue;
        };
        if *value == b"unset" {
            found.push(String::from_utf8_lossy(path).into_owned());
        }
    }
    Ok(found)
}

/// Every path in git's index, NUL separated, exactly as git wrote them.
///
/// `None` where there is no index to read: no git on PATH, or a directory that
/// is not a repository. That is a different answer from `Some` of an empty
/// list, which is a repository tracking nothing -- and the two must not fold
/// together, because one of them means this tool could not ask the question.
fn index_bytes(root: &Path) -> Option<Vec<u8>> {
    let listed = crate::shim::inner_tool("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    listed.status.success().then_some(listed.stdout)
}

/// The same listing, decoded. A path git cannot spell in UTF-8 keeps a lossy
/// name rather than disappearing: the readers downstream open it by that name
/// and report the failure, where dropping it here would report nothing at all.
fn index_paths(root: &Path) -> Option<Vec<String>> {
    Some(
        index_bytes(root)?
            .split(|byte| *byte == 0)
            .filter(|field| !field.is_empty())
            .map(|field| String::from_utf8_lossy(field).into_owned())
            .collect(),
    )
}

/// Every file a `files.reach = "pinned"` rule may select, read once per run.
///
/// The pins are the gitlinks the index records -- mode `160000` in
/// `git ls-files -s`, the same entries [`from_index`] passes over as another
/// repository's content -- and each is asked for its own index by running
/// `git ls-files` inside it, with the hooked repository's environment taken
/// away. Not `git ls-files --recurse-submodules`: that follows git's
/// active-submodule filter, so a mount marked `submodule.<name>.active = false`
/// would be left out without a word, and a rule claiming the pinned content
/// would pass over content it never read. The pin is the claim; git's
/// activity setting is not.
///
/// A member that pins members of its own is followed the same way, because a
/// pin is a claim at every depth: the superproject pins the member's commit,
/// and that commit pins its own members.
///
/// Nothing a member declares about policy is read -- not its principles file,
/// not its excludes. The member's index and its `.gitattributes` are read
/// because they are git's answer to what the member tracks and what it
/// declares not text, and the selection is judged by the superproject's rule.
#[derive(Debug, Default)]
pub(crate) struct Pinned {
    /// The superproject's own tracked paths and every pinned member's, the
    /// member's under its mount path.
    tracked: Vec<String>,
    /// Every mount, at every depth, as a superproject-relative path.
    mounts: Vec<String>,
    /// What the members declare not text, under their mount paths. The
    /// superproject's own declarations are `not_text_paths`'.
    not_text: Vec<String>,
    /// A member whose `.gitattributes` could not be asked, with the reason --
    /// carried to every selection a pinned rule builds, and so to exit 2.
    unmeasured: Vec<String>,
}

impl Pinned {
    /// Read the pins under `root`.
    ///
    /// `Ok(None)` where there is no index to read, which is the answer
    /// [`index_bytes`] gives: a pinned rule there walks the tree like any
    /// other. A pin whose mount cannot be read -- not checked out, marked
    /// inactive, or an index git will not list -- is a `Fatal`, because a rule
    /// that claims the pinned content and could not read part of it has not
    /// looked.
    pub(crate) fn read(root: &Path) -> Result<Option<Self>> {
        let Some(listed) = staged_index(root, false) else {
            return Ok(None);
        };
        let mut pinned = Self::default();
        pinned.gather(root, "", &listed)?;
        Ok(Some(pinned))
    }

    /// What the members declare not text, under their mount paths.
    pub(crate) fn not_text(&self) -> &[String] {
        &self.not_text
    }

    /// The mount that holds `relative`, the deepest one where mounts nest, and
    /// the path relative to that member's own root. `None` for a path of the
    /// superproject's own.
    pub(crate) fn mount_of<'path>(&self, relative: &'path str) -> Option<(&str, &'path str)> {
        self.mounts
            .iter()
            .filter_map(|mount| {
                relative
                    .strip_prefix(mount.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .map(|rest| (mount.as_str(), rest))
            })
            .max_by_key(|(mount, _)| mount.len())
    }

    /// One repository's index: its files under `prefix`, and each pin followed.
    fn gather(&mut self, root: &Path, prefix: &str, listed: &[u8]) -> Result<()> {
        let (files, pins) = split_index(listed);
        if !prefix.is_empty() {
            self.ask_not_text(root, prefix, &files);
        }
        self.tracked
            .extend(files.iter().map(|file| under_mount(prefix, file)));
        let inactive = inactive_pins(&root.join(prefix), !prefix.is_empty(), &pins)?;
        for pin in &pins {
            let mount = under_mount(prefix, pin);
            let member = open_mount(root, prefix, pin, &mount, inactive.contains(pin))?;
            self.mounts.push(mount.clone());
            self.gather(root, &mount, &member)?;
        }
        Ok(())
    }

    /// A member's own `-text` declarations, asked inside the member.
    fn ask_not_text(&mut self, root: &Path, mount: &str, files: &[String]) {
        if files.is_empty() {
            return;
        }
        let mut listed: Vec<u8> = Vec::new();
        for file in files {
            listed.extend_from_slice(file.as_bytes());
            listed.push(0);
        }
        match declared_not_text(&root.join(mount), &listed, true) {
            Ok(found) => self
                .not_text
                .extend(found.iter().map(|path| under_mount(mount, path))),
            Err(reason) => self.unmeasured.push(format!(
                "{mount}/.gitattributes: {reason}, so which paths the repository pinned at \
                 {mount} declares are not text is unknown. Every path it tracks was treated \
                 as text, which means a declared binary file was searched by the content \
                 rules rather than skipped."
            )),
        }
    }
}

/// `path` under `prefix`, with git's separator whatever the platform's is.
fn under_mount(prefix: &str, path: &str) -> String {
    if prefix.is_empty() {
        path.to_owned()
    } else {
        format!("{prefix}/{path}")
    }
}

/// `git ls-files -z -s` in `directory`: the index with each entry's mode, which
/// is where a gitlink is told apart from a file. `None` where git said no.
fn staged_index(directory: &Path, elsewhere: bool) -> Option<Vec<u8>> {
    let mut command = crate::shim::inner_tool("git");
    if elsewhere {
        crate::git::elsewhere(&mut command);
    }
    let listed = command
        .args(["ls-files", "-z", "-s"])
        .current_dir(directory)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    listed.status.success().then_some(listed.stdout)
}

/// One `git ls-files -z -s` listing, split into the paths it tracks as files
/// and the paths it pins, each sorted and once. A path in conflict is listed
/// once per stage by git, and is one path here.
fn split_index(listed: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut files: BTreeSet<String> = BTreeSet::new();
    let mut pins: BTreeSet<String> = BTreeSet::new();
    for entry in listed.split(|byte| *byte == 0) {
        let entry = String::from_utf8_lossy(entry);
        // `<mode> <object> <stage>\t<path>`: the tab is the one separator a
        // path cannot be confused with, since git quotes nothing under `-z`.
        let Some((meta, path)) = entry.split_once('\t') else {
            continue;
        };
        if meta.split(' ').next() == Some("160000") {
            pins.insert(path.to_owned());
        } else {
            files.insert(path.to_owned());
        }
    }
    (files.into_iter().collect(), pins.into_iter().collect())
}

/// The index of the member pinned at `pin` in the repository at `parent`, or
/// why it cannot be read.
///
/// Refused in the shape `uphold supply-chain` refuses a moved submodule that is
/// not checked out: the mount by name and the command that fixes it. A mount
/// git marks inactive is refused even where a checkout is present, because
/// that is the mount `--recurse-submodules` would have skipped without a word,
/// and `git submodule update --init <path>` is what marks it active again.
fn open_mount(
    root: &Path,
    parent: &str,
    pin: &str,
    mount: &str,
    inactive: bool,
) -> Result<Vec<u8>> {
    let remedy = if parent.is_empty() {
        format!("git submodule update --init {pin}")
    } else {
        format!("git -C {parent} submodule update --init {pin}")
    };
    let member = root.join(mount);
    if !crate::git::is_checked_out(&member) {
        return Err(Fatal::new(format!(
            "the repository pinned at {mount} is not checked out, so the files a \
             `files.reach = \"pinned\"` rule claims cannot be read. Run `{remedy}`. A rule \
             that claims the pinned content and cannot read part of it has not looked"
        )));
    }
    if inactive {
        return Err(Fatal::new(format!(
            "the repository pinned at {mount} is checked out and git marks it inactive \
             (`submodule.<name>.active`, or a `submodule.active` that does not match it), so \
             the files a `files.reach = \"pinned\"` rule claims are not ones this checkout \
             keeps current. Run `{remedy}`, which marks it active. A rule that claims the \
             pinned content and cannot read part of it has not looked"
        )));
    }
    staged_index(&member, true).ok_or_else(|| {
        Fatal::new(format!(
            "git ls-files failed inside the repository pinned at {mount}, so the files a \
             `files.reach = \"pinned\"` rule claims cannot be listed. Run `{remedy}`. A rule \
             that claims the pinned content and cannot read part of it has not looked"
        ))
    })
}

/// Which of `pins` git counts inactive in the repository at `container`.
///
/// `git submodule status` marks an inactive submodule `-`, which is git's own
/// reading of `submodule.<name>.active`, `submodule.active` and the URL
/// fallback together, rather than a second reading of the three here. Asked
/// once for the repository, because each call costs a process that walks
/// every submodule's state, and asked per pin only where the whole question
/// was refused -- git refuses it outright when any one gitlink has no
/// `.gitmodules` entry -- or a pin's line could not be found in the answer.
fn inactive_pins(container: &Path, elsewhere: bool, pins: &[String]) -> Result<BTreeSet<String>> {
    let mut inactive = BTreeSet::new();
    if pins.is_empty() {
        return Ok(inactive);
    }
    let listing = submodule_status(container, elsewhere, None)?;
    for pin in pins {
        let flag = match listing
            .as_deref()
            .and_then(|listing| status_flag(listing, pin))
        {
            Some(flag) => Some(flag),
            None => submodule_status(container, elsewhere, Some(pin))?
                .as_deref()
                .and_then(|alone| status_flag(alone, pin)),
        };
        if flag == Some('-') {
            inactive.insert(pin.clone());
        }
    }
    Ok(inactive)
}

/// `git submodule status`, for the repository or for one pin in it. `None`
/// where git refused, which for a gitlink with no `.gitmodules` entry is the
/// answer: it has no activity setting to read, and is not inactive -- its
/// checkout is read or refused on whether it is there.
fn submodule_status(
    container: &Path,
    elsewhere: bool,
    pin: Option<&str>,
) -> Result<Option<String>> {
    let mut args = vec!["submodule", "status"];
    if let Some(pin) = pin {
        args.extend(["--", pin]);
    }
    if elsewhere {
        crate::git::try_run_elsewhere(container, &args)
    } else {
        crate::git::try_run(container, &args)
    }
}

/// The flag `git submodule status` gave `pin`: ` `, `-`, `+` or `U`.
///
/// A line is `<flag><object> <path>`, followed by ` (<describe>)` for a
/// checkout. The path is matched whole against the pin, so `sub` does not
/// answer for `sub2`, nor `sub (x` for `sub`.
fn status_flag(listing: &str, pin: &str) -> Option<char> {
    let described = format!("{pin} (");
    listing.lines().find_map(|line| {
        let mut characters = line.chars();
        let flag = characters.next()?;
        let (_, path) = characters.as_str().split_once(' ')?;
        (path == pin || path.starts_with(&described)).then_some(flag)
    })
}

/// The files one rule searches, chosen once, at build time.
///
/// Chosen at build time because every way choosing them can fail -- an
/// `include` that points outside the tree, a directory the walk could not read
/// -- and a list of file names has no way to say anything but "these". A short
/// list that lost a subtree on the way in is exactly "could not look" wearing
/// "looked and found nothing"'s clothes, and this tool exists to keep those two
/// apart.
///
/// The two failures are carried differently, and the difference is what a
/// reader can do about them. An `include` outside the repository is a policy
/// that cannot mean anything, so it is a `Fatal` from `build` and the run stops
/// -- there is no partial answer to report. A path that could not be READ is a
/// fact about this tree rather than about the policy, so it rides out beside
/// the files as `unreadable`: every other rule still runs and still reports,
/// and the caller prints the list and exits 2. Failing the whole run at the
/// first unreadable path would hide every finding the remaining rules had.
#[derive(Debug)]
pub(crate) struct Selection {
    files: Vec<String>,
    unreadable: Vec<String>,
}

impl Selection {
    pub(crate) fn build(root: &Path, rule: &Rule, not_text: &[String]) -> Result<Self> {
        if rule.reach() == Reach::Pinned {
            let pinned = Pinned::read(root)?;
            return Self::build_over(root, rule, not_text, pinned.as_ref());
        }
        let overrides = overrides_for(root, rule, not_text)?;
        let roots = search_roots(root, rule)?;
        // An index if there is one, and a walk only where there is not.
        let (files, unreadable) = index_paths(root).map_or_else(
            || by_walking(root, &roots, &overrides),
            |tracked| from_index(root, &roots, &overrides, &tracked),
        );
        Ok(Self { files, unreadable })
    }

    /// The selection of a `files.reach = "pinned"` rule, over pins the caller
    /// read once for the whole run rather than once per rule.
    ///
    /// The globs are the superproject's and are applied to superproject-relative
    /// paths, so gitignore's rooting holds across the mounts: a leading-slash
    /// exclude is anchored at the superproject's root, and a bare name matches
    /// at any depth, inside a mount as well. `None` is a tree with no index,
    /// which is walked as a repository rule's is.
    pub(crate) fn build_over(
        root: &Path,
        rule: &Rule,
        not_text: &[String],
        pinned: Option<&Pinned>,
    ) -> Result<Self> {
        let Some(pinned) = pinned else {
            let overrides = overrides_for(root, rule, not_text)?;
            let roots = search_roots(root, rule)?;
            let (files, unreadable) = by_walking(root, &roots, &overrides);
            return Ok(Self { files, unreadable });
        };
        let mut declared = not_text.to_vec();
        declared.extend(pinned.not_text.iter().cloned());
        let overrides = overrides_for(root, rule, &declared)?;
        let roots = search_roots(root, rule)?;
        let (files, mut unreadable) = from_index(root, &roots, &overrides, &pinned.tracked);
        unreadable.extend(pinned.unmeasured.iter().cloned());
        Ok(Self { files, unreadable })
    }

    /// Repository-relative paths, sorted, deduplicated.
    ///
    /// Sorted because a report whose order depends on directory iteration is a
    /// report that diffs against itself between runs, and deduplicated because
    /// overlapping `include` roots would otherwise search a file twice and
    /// report it twice.
    pub(crate) fn files(&self) -> Vec<String> {
        self.files.clone()
    }

    /// Paths this selection knows about and could not open, each with the
    /// reason. Never empty for a reason that is not worth exit 2.
    pub(crate) fn unreadable(&self) -> &[String] {
        &self.unreadable
    }
}

/// The rule's globs, as ripgrep would read them.
fn overrides_for(root: &Path, rule: &Rule, not_text: &[String]) -> Result<Override> {
    let mut builder = OverrideBuilder::new(root);
    for glob in &rule.files().glob {
        builder
            .add(glob)
            .map_err(|error| Fatal::new(format!("rule {:?}: glob {glob:?}: {error}", rule.id)))?;
    }
    for glob in &rule.files().exclude {
        builder.add(&format!("!{glob}")).map_err(|error| {
            Fatal::new(format!("rule {:?}: exclude {glob:?}: {error}", rule.id))
        })?;
    }
    // LAST, because the last matching glob wins: an exclusion placed first is
    // undone by any later glob the file happens to match. The old engine
    // carried the same ordering and the same comment, found by a test that
    // reported a file as skipped and searched it anyway. Everything below
    // this line is unconditional, which is why it goes here and not above.
    // Escaped, because these are PATHS and not patterns. The globs above are
    // author-written and their metacharacters are meant; these come back from
    // `git check-attr` and are literal names, so a tracked file called
    // `page[1].html` or `data{1,2}.bin` was read as a character class or an
    // alternation. Each way it went wrong is worse than the last: the class did
    // not match its own name, so a file declared not-text was searched AND
    // listed as skipped in the same report; the alternation matched two files
    // nobody declared, removing them from every rule silently; and an unclosed
    // class was a parse error that took the whole run to exit 2.
    for path in not_text {
        let literal = globset::escape(path);
        builder
            .add(&format!("!{literal}"))
            .map_err(|error| Fatal::new(format!("not-text path {path:?}: {error}")))?;
    }
    // The object store is not repository content. It holds every version of
    // every file, so a rule that fired on a line somebody deleted years ago
    // would report a violation with no working-tree fix. git never lists it in
    // the index either; the glob is what keeps the walk honest where there is
    // no index to read.
    builder
        .add("!.git/**")
        .map_err(|error| Fatal::new(format!("{error}")))?;
    builder
        .build()
        .map_err(|error| Fatal::new(format!("rule {:?}: {error}", rule.id)))
}

/// The glob a `command_sources` pattern selects its files by: the placeholder
/// widened to `*`, one path segment of anything.
pub(crate) fn command_glob(pattern: &str) -> String {
    pattern.replacen("{}", "*", 1)
}

/// The command name a `command_sources` pattern captures out of a path it
/// selected, read by the same glob engine that selected it.
///
/// The regex is not translated from the pattern by hand. A hand translation is
/// a second reader of the glob grammar, and this one was: it spelled `**/` as
/// one directory or more where the matcher reads zero or more, and anchored a
/// slashless pattern at the root where the matcher lets it match at any depth,
/// so a source selected under `*/cmd/{}/**/*.go` or `{}.go` could not be named
/// and dropped out of the count. Instead the pattern is put through the line
/// normalization of the gitignore builder that [`overrides_for`] hands it to,
/// compiled by globset with that builder's options, and the regex globset
/// produces is the one the name is read with -- with the one literal that
/// stood for the placeholder swapped for a capture of one segment.
///
/// Editing globset's output is sound only where that literal came through as
/// itself, so it is checked rather than assumed. The same pattern, widened to
/// `*` as it is for selection, must compile to the identical regex with
/// `[^/]*` where the capture is. Anything that made the placeholder something
/// other than a wildcard of its own -- a neighbouring `*` that turns it into
/// half of a `**`, a backslash that makes it an escaped `*`, a bracket class
/// around it -- changes that regex and is refused with the reason, not
/// captured from.
///
/// `Err` carries the reason, for a caller to put beside the rule and pattern.
pub(crate) fn command_name_pattern(
    pattern: &str,
) -> std::result::Result<regex::bytes::Regex, String> {
    // Alphanumeric, so globset renders it as the same run of letters in its
    // regex, and absent from the pattern, so it cannot be confused with text
    // the author wrote. No two candidates can start at the same place in the
    // pattern, so one more candidate than the pattern has characters always
    // leaves one absent.
    let sentinel = (0..=pattern.len())
        .map(|attempt| format!("uphold{attempt}command"))
        .find(|candidate| !pattern.contains(candidate.as_str()))
        .ok_or_else(|| "no placeholder spelling is absent from the pattern".to_owned())?;
    let selected = selection_regex(&command_glob(pattern))?;
    let named = selection_regex(&pattern.replacen("{}", &sentinel, 1))?;
    // Counted with overlaps, so an occurrence that began in the text before
    // the placeholder cannot be the one replaced.
    let occurrences = (0..named.len())
        .filter(|&start| {
            named
                .get(start..)
                .is_some_and(|rest| rest.starts_with(&sentinel))
        })
        .count();
    if occurrences != 1 || named.replacen(&sentinel, "[^/]*", 1) != selected {
        return Err(
            "the placeholder, widened to `*` to select the files, does not read as a \
             wildcard of its own: beside another `*` it becomes half of a `**`, after a \
             backslash an escaped `*`, and inside brackets one character of a class"
                .to_owned(),
        );
    }
    // `regex::bytes`, because globset's regex opens with `(?-u)`, which the
    // `str` engine refuses. The path it is asked about is a `&str`'s bytes.
    let matcher = regex::bytes::Regex::new(&named.replacen(&sentinel, "([^/]+)", 1))
        .map_err(|error| error.to_string())?;
    if matcher.captures_len() != 2 {
        return Err("the placeholder does not capture exactly one path segment".to_owned());
    }
    Ok(matcher)
}

/// The regex globset compiles one selection glob to, as [`overrides_for`]'s
/// builder would.
///
/// The normalization is `GitignoreBuilder::add_line`'s, in the `ignore` version
/// Cargo.lock pins: trailing whitespace is dropped unless escaped; a leading
/// `\!` or `\#` loses its backslash; a leading `!` makes the line an exclusion
/// and a leading `#` a comment, neither of which selects a file by this
/// pattern; a leading `/` anchors at the root and is removed; a trailing `/`
/// is removed (it also restricts the line to directories, which selects no
/// file, so the name is never asked of one); a line with no `/` left is
/// prefixed with `**/` unless it already starts that way; and a trailing `/**`
/// gains `/*`. The glob is then built with a literal separator, backslash
/// escapes, case-sensitively, and with an unclosed class refused, as
/// `OverrideBuilder` sets it. The unit tests ask the override matcher itself
/// about the same paths, so a version of `ignore` that changes any of this
/// fails there rather than here.
fn selection_regex(glob: &str) -> std::result::Result<String, String> {
    const EXCLUDED: &str = "selection reads a line starting with `!` as an exclusion and one \
         starting with `#` as a comment, so this pattern would select every file it does not \
         describe";
    if glob.starts_with('#') {
        return Err(EXCLUDED.to_owned());
    }
    let mut line = if glob.ends_with("\\ ") {
        glob
    } else {
        glob.trim_end()
    };
    let mut anchored = false;
    if let Some(escaped) = line
        .strip_prefix('\\')
        .filter(|rest| rest.starts_with(['!', '#']))
    {
        line = escaped;
    } else if line.starts_with('!') {
        return Err(EXCLUDED.to_owned());
    } else if let Some(rooted) = line.strip_prefix('/') {
        line = rooted;
        anchored = true;
    }
    if let Some(directory) = line.strip_suffix('/') {
        line = directory.strip_suffix('\\').unwrap_or(directory);
    }
    let mut actual = if anchored || line.contains('/') || line.starts_with("**/") || line == "**" {
        line.to_owned()
    } else {
        format!("**/{line}")
    };
    if actual.ends_with("/**") {
        actual.push_str("/*");
    }
    globset::GlobBuilder::new(&actual)
        .literal_separator(true)
        .case_insensitive(false)
        .backslash_escape(true)
        .allow_unclosed_class(false)
        .build()
        .map(|built| built.regex().to_owned())
        .map_err(|error| error.to_string())
}

/// Whether one repository-relative path is a file this rule selects.
///
/// The same two tests [`from_index`] applies to every tracked path -- under an
/// include prefix, and not matched by an exclusion -- asked about one path
/// instead of all of them. It exists so a caller that already knows the path it
/// cares about does not have to walk the tree to find out, and so that answer
/// comes from this module rather than from a second reader of `files.*` that
/// would be free to disagree with it.
///
/// The not-text list is deliberately empty. Its entries come from
/// `git check-attr` and describe files declared binary; a caller asking about a
/// path it is about to read as text has already answered that question.
pub(crate) fn selects(root: &Path, rule: &Rule, relative: &Path) -> Result<bool> {
    // An entry that leaves the tree selects nothing here. The scan refuses it,
    // and this caller is asking about a path inside the tree, which no such
    // entry can name.
    if !include_prefixes(rule)
        .iter()
        .filter_map(|(_, prefix)| prefix.as_deref())
        .any(|prefix| prefix.as_os_str().is_empty() || relative.starts_with(prefix))
    {
        return Ok(false);
    }
    let overrides = overrides_for(root, rule, &[])?;
    Ok(!overrides.matched(relative, false).is_ignore())
}

/// The repository-relative roots one rule searches under, each beside the
/// entry it was read from.
///
/// Split out of [`search_roots`] so [`selects`] can ask the same question
/// without the side effects that belong to a real search: the warning about an
/// include that is not there, and the refusal of one that leaves the tree. Both
/// are reports about a scan that is happening, and neither is true of a caller
/// that only wants to know whether a path is in scope.
///
/// Both read every entry through [`include_prefix`] and through nothing else.
/// Each once compared the entry to `"."` as a string on its own, and the two
/// readings parted on `./policy`: the scan joined it to the root and found the
/// policy directory, and the scope test kept the `./` as a leading component no
/// repository-relative path begins with, so it answered "not selected" for
/// every path. That answer is what the self-match check at load asks for, so a
/// `require_regexp` naming its own text exempted the policy file from itself
/// under `include = ["./policy"]` and was refused under `["policy"]`.
fn include_prefixes(rule: &Rule) -> Vec<(&str, Option<PathBuf>)> {
    let include = rule.include();
    if include.is_empty() {
        return vec![(".", Some(PathBuf::new()))];
    }
    include
        .iter()
        .map(|spec| (spec.as_str(), include_prefix(spec)))
        .collect()
}

/// One `files.include` entry as the repository-relative path it names, with
/// the empty path for the whole tree; `None` where it names a place outside it.
///
/// Read by component, so every spelling of one directory is one path:
/// `policy`, `./policy`, `policy/` and `./policy/.` are all `policy`, and `.`,
/// `./` and the empty string are all the root. Any `..` is outside, even one
/// that climbs back in -- `policy/../policy` is refused rather than resolved,
/// because resolving it would need the tree to say what `policy` is, and the
/// answer to "does this include leave the repository" must not depend on what
/// exists. An absolute path is outside for the same reason a policy about this
/// repository cannot mean one.
fn include_prefix(spec: &str) -> Option<PathBuf> {
    let mut prefix = PathBuf::new();
    for part in Path::new(spec).components() {
        match part {
            Component::Normal(name) => prefix.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(prefix)
}

/// The roots one rule searches under, refusing any that leaves the repository.
fn search_roots(root: &Path, rule: &Rule) -> Result<Vec<PathBuf>> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for (spec, prefix) in include_prefixes(rule) {
        // Refused, and refused here rather than survived downstream. A
        // selection reports repository-relative paths, so a root outside the
        // repository has no name to report a hit under: every file found there
        // was dropped for lack of one, the rule saw an empty selection, and an
        // empty selection reads as `policy checks passed`. The two ways to
        // write it are an absolute path and one that climbs out with `..`, and
        // neither is a thing a policy about this repository can mean.
        let Some(prefix) = prefix else {
            return Err(Fatal::new(format!(
                "rule {:?}: `files.include` names {spec:?}, which is outside {}. An include \
                 names a path inside the repository, relative to its root -- a root outside it \
                 selects files this rule cannot name, and reports them as nothing at all.",
                rule.id,
                root.display()
            )));
        };
        let search_root = if prefix.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };

        // An `include` root that is not there searches nothing, and a rule whose
        // directory was renamed away selects no files and reports `policy
        // checks passed` -- indistinguishable from a rule that looked everywhere
        // and found nothing.
        //
        // Refused rather than reported: a line on stderr beside an exit of 0
        // goes unread once the run is green. A root that is only sometimes there
        // is configuration for a tree this repository does not have, and
        // dropping it from `include` says so in the policy file.
        //
        // The default root is the repository itself, so this can only fire on an
        // `include` somebody wrote.
        //
        // `try_exists`, not `exists`: a root that could not be looked at, say
        // under a directory this user may not search, is not a root that is
        // absent, and reporting it as moved would send the reader to the wrong
        // fix. Both refuse the run; only `Ok(false)` says the root is not there.
        match search_root.try_exists() {
            Ok(true) => {}
            Ok(false) => {
                return Err(Fatal::new(format!(
                    "rule {:?}: `files.include` names {spec:?}, which does not \
                     exist -- that root selected no files. If the directory moved, \
                     this rule is not running.",
                    rule.id
                )));
            }
            Err(error) => {
                return Err(Fatal::new(format!(
                    "rule {:?}: `files.include` names {spec:?}, which could not be \
                     inspected: {error}. Whether it exists is unknown, so the rule \
                     cannot say what it selected.",
                    rule.id
                )));
            }
        }
        roots.push(search_root);
    }
    Ok(roots)
}

/// Select from what git tracks: the files, and the paths that could not be read.
fn from_index(
    root: &Path,
    roots: &[PathBuf],
    overrides: &Override,
    tracked: &[String],
) -> (Vec<String>, Vec<String>) {
    if tracked.is_empty() {
        // Said once per run, not once per rule: this is one fact about the
        // repository, and repeating it under every rule in the policy would
        // bury the findings beneath it. Said at all, because "git tracks
        // nothing here" and "every rule looked and found nothing" are the two
        // facts this tool exists to keep apart.
        static SAID: Once = Once::new();
        SAID.call_once(|| {
            eprintln!(
                "git tracks no files under {} -- every content rule selected nothing. Stage or \
                 commit the files the policy is about; an untracked file is not something this \
                 repository carries.",
                root.display()
            );
        });
        return (Vec::new(), Vec::new());
    }

    // `search_roots` has already refused anything outside `root`, so each root
    // has a repository-relative name; the empty one is the repository itself
    // and covers every tracked path.
    let prefixes: Vec<&Path> = roots
        .iter()
        .filter_map(|search_root| search_root.strip_prefix(root).ok())
        .collect();

    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut unreadable: Vec<String> = Vec::new();
    for path in tracked {
        let relative = Path::new(path);
        if !prefixes
            .iter()
            .any(|prefix| prefix.as_os_str().is_empty() || relative.starts_with(prefix))
        {
            continue;
        }
        if overrides.matched(relative, false).is_ignore()
            || excluded_with_a_directory(overrides, relative)
        {
            continue;
        }
        match std::fs::symlink_metadata(root.join(path)) {
            Ok(entry) if entry.is_file() => {
                found.insert(path.clone());
            }
            // A gitlink is another repository's content, and a symlink is a
            // pointer rather than text somebody wrote here -- the walk yielded
            // neither, and reading one would either fail or report the target's
            // text under the link's name.
            Ok(_) => {}
            // The index names it and the tree does not have it, so this rule
            // cannot read a file the repository still carries. Collected rather
            // than dropped, because dropping it is the whole defect: the rule
            // would search everything else, find nothing, and report a tree it
            // never finished reading as clean. The wording carries the cures,
            // because the reader of this line is holding a working tree and
            // three of the four causes are things they can act on.
            Err(error) => unreadable.push(format!(
                "{path}: {error} -- git tracks it and the working tree does not have it, which \
                 is an unstaged deletion, a sparse checkout, or a directory this process may \
                 not enter. Stage the deletion, restore the file, or exclude the path from the \
                 rules that select it."
            )),
        }
    }
    (found.into_iter().collect(), unreadable)
}

/// Select by walking the tree, for a directory git has no index for.
/// Whether a directory above `path` is excluded, as the walk would find it.
///
/// The walk asks each directory before entering it, so `exclude = ["vendor"]`
/// or `["vendor/"]` prunes everything under `vendor/` there. The index lists
/// files only, and asking only the file's own path matched neither glob: the
/// same rule left `vendor/` out of a tree with no index and searched it in
/// every repository. Each parent is asked as a directory, which is what the
/// walk asks; a directory no glob names is no match, whatever the whitelist.
fn excluded_with_a_directory(overrides: &Override, path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .filter(|parent| !parent.as_os_str().is_empty())
        .any(|parent| overrides.matched(parent, true).is_ignore())
}

fn by_walking(root: &Path, roots: &[PathBuf], overrides: &Override) -> (Vec<String>, Vec<String>) {
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut unreadable: Vec<String> = Vec::new();
    for search_root in roots {
        if !search_root.exists() {
            continue;
        }
        let mut walker = WalkBuilder::new(search_root);
        walker
            .overrides(overrides.clone())
            // Dotfiles ARE repository content. ripgrep skips them by
            // default and the old engine inherited that, so the security
            // base set's `.env` rules -- whose globs are `.env`, `.env.*` --
            // could not match the files they name, while `path` and
            // `require` rules, which enumerated through `git ls-files`
            // instead, saw them. One engine has to pick, and skipping
            // `.github/workflows` and `.env` is not a policy anyone would
            // write down; it is a terminal-ergonomics default arriving
            // where it was never meant to decide anything.
            .hidden(false)
            // No ignore file of any kind is consulted. This walk runs where
            // there is no index to contradict one, so nothing an ignore file
            // hides here could be tracked -- and what an ignore file hides is
            // precisely what a rule would then report as clean without ever
            // opening it. The operator's global ignore file is the sharpest
            // case: it is not in the repository, so nothing a reviewer can
            // read explains why a rule stopped covering a file.
            .ignore(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .parents(false);
        for entry in walker.build() {
            match entry {
                // A subtree nobody searched: a directory the process cannot
                // read, a symlink loop, an ignore file that would not parse.
                // Collected here and reported by the caller, which is exit 2 --
                // the run could not look. Dropping any one of them on the floor
                // leaves a tree half of it could not enter looking exactly like
                // a small repository, and the rules over it saying `policy
                // checks passed` at exit 0.
                Err(error) => unreadable.push(error.to_string()),
                Ok(entry) => {
                    if !entry.file_type().is_some_and(|kind| kind.is_file()) {
                        continue;
                    }
                    match entry.path().strip_prefix(root) {
                        Ok(relative) => {
                            found.insert(relative.to_string_lossy().into_owned());
                        }
                        // `search_roots` refuses an `include` that leaves the
                        // tree, so nothing should reach this arm. A path that
                        // does is still a file this selection walked and cannot
                        // name, and dropping it quietly is the defect the
                        // refusal exists to end.
                        Err(_) => unreadable.push(format!(
                            "{}: sits outside {} and has no repository-relative name",
                            entry.path().display(),
                            root.display()
                        )),
                    }
                }
            }
        }
    }
    (found.into_iter().collect(), unreadable)
}

/// Strip the `./` the old engine's file listing could emit.
///
/// `rg --files` echoed the search roots it was given, so one file was
/// `TEST_SCENARIOS.md` under `include = ["src"]` and `./TEST_SCENARIOS.md` under
/// the default `include = ["."]`. A baseline keyed the obvious way matched
/// nothing, and the ratchet silently did not apply -- every grandfathered file
/// reported as a fresh violation, whose natural "fix" is to raise the limit and
/// switch the rule off for everyone. Nothing here emits the `./` form any more;
/// this stays because baselines written against the old engine still carry it.
pub(crate) fn normalize_rel(path: &str) -> &str {
    let mut normalized = path.trim();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use crate::config::{Check, CheckKind, Files};

    /// A directory of this test's own, named for what the test is about so a
    /// leftover on a failure says which one left it.
    fn workspace(label: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = crate::fixture::scratch(&format!(
            "selection-{label}-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::remove_dir_all(&root).ok();
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn repository(label: &str) -> PathBuf {
        let root = workspace(label);
        crate::fixture::git(&root, &["init", "-q", "-b", "main"]);
        crate::fixture::git(&root, &["config", "user.name", "Test"]);
        crate::fixture::git(&root, &["config", "user.email", "test@example.test"]);
        root
    }

    fn write(root: &Path, relative: &str, contents: &str) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
    }

    fn rule(files: Files) -> Rule {
        let mut rule = Rule::synthetic("selection-test", Check::empty(CheckKind::Regexp));
        rule.files = Some(files);
        rule
    }

    fn selected(root: &Path, files: Files) -> Vec<String> {
        Selection::build(root, &rule(files), &[]).unwrap().files()
    }

    fn unreadable(root: &Path, files: Files) -> Vec<String> {
        Selection::build(root, &rule(files), &[])
            .unwrap()
            .unreadable()
            .to_vec()
    }

    #[test]
    fn a_tracked_file_an_ignore_rule_hides_is_still_selected() {
        // The rule that made this invisible is git's own: ignore patterns do
        // not apply to a file git already tracks. A walker's do, so a tracked
        // file matched by any pattern -- a `.gitignore` line here, and the
        // operator's own global ignore file in the case that named this -- was
        // searched by no content rule and reported as clean.
        let root = repository("tracked");
        write(&root, ".gitignore", "hidden.txt\n");
        write(&root, "hidden.txt", "content\n");
        write(&root, "stray.txt", "content\n");
        crate::fixture::git(&root, &["add", "-f", ".gitignore", "hidden.txt"]);

        let files = selected(
            &root,
            Files {
                glob: vec!["*.txt".to_owned()],
                ..Files::default()
            },
        );
        assert!(files.contains(&"hidden.txt".to_owned()), "{files:?}");
        // And the other half of "what git tracks": a file nobody staged is not
        // something this repository carries, so no rule speaks about it.
        assert!(!files.contains(&"stray.txt".to_owned()), "{files:?}");
    }

    #[test]
    fn a_tracked_path_the_working_tree_does_not_have_is_named_and_not_dropped() {
        // The other end of selecting from the index: git says the repository
        // carries this file and the tree cannot produce it, so the rule reads
        // some of what is tracked and not the rest. Named -- a rule that
        // searched the remainder and found nothing would otherwise report a
        // tree it never finished reading as clean. It rides out beside the
        // files rather than ending the run, because the rest of the tree still
        // has an answer and the caller is what turns this list into exit 2.
        let root = repository("deleted");
        write(&root, "a.txt", "content\n");
        write(&root, "gone.txt", "content\n");
        crate::fixture::git(&root, &["add", "-f", "a.txt", "gone.txt"]);
        std::fs::remove_file(root.join("gone.txt")).unwrap();

        let selection = Selection::build(&root, &rule(Files::default()), &[]).unwrap();
        let notes = selection.unreadable();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes.iter().any(|note| note.contains("gone.txt")),
            "{notes:?}"
        );
        // And the file that IS there was still selected: the point of carrying
        // the failure alongside is that the rest of the rule still runs.
        assert_eq!(selection.files(), vec![String::from("a.txt")]);
    }

    #[test]
    fn an_include_names_a_path_inside_the_repository_or_the_rule_is_refused() {
        // Both spellings of leaving the tree. Each one selected files whose
        // paths could not be made repository-relative, so every hit was dropped
        // on the way out and the rule reported `policy checks passed` over a
        // search that produced findings.
        let root = repository("outside");
        write(&root, "a.txt", "content\n");
        crate::fixture::git(&root, &["add", "a.txt"]);

        for spec in ["../elsewhere", "/etc"] {
            let error = Selection::build(
                &root,
                &rule(Files {
                    include: Some(vec![spec.to_owned()]),
                    ..Files::default()
                }),
                &[],
            )
            .unwrap_err();
            assert!(error.to_string().contains("outside"), "{error}");
            assert!(error.to_string().contains(spec), "{error}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_directory_the_walk_cannot_enter_is_named_and_not_a_short_list() {
        use std::os::unix::fs::PermissionsExt;

        // No repository here on purpose: this is the walk that runs where there
        // is no index to read, and the walk is where an unreadable directory
        // arrives as an error nobody was collecting.
        let root = workspace("blocked");
        write(&root, "visible.txt", "content\n");
        write(&root, "locked/buried.txt", "content\n");
        let locked = root.join("locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        // A process that can read it anyway -- root, or a filesystem that does
        // not carry the mode -- is not the situation under test, and asserting
        // into it would report the harness rather than the code.
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let notes = unreadable(&root, Files::default());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            notes.iter().any(|note| note.contains("locked")),
            "the subtree nobody could enter went unnamed: {notes:?}"
        );
    }

    #[test]
    fn a_not_text_path_holding_glob_metacharacters_excludes_only_itself() {
        // These paths come back from `git check-attr` and are literal NAMES,
        // but they were handed to the glob builder as patterns. Three ways it
        // went wrong, all in this one fixture's shape:
        //
        //   `data{1,2}.bin` read as an alternation, so `data1.bin` and
        //   `data2.bin` -- neither declared not-text -- were removed from every
        //   content rule and named in no report.
        //
        //   `page[1].html` read as a character class, which does not match its
        //   own literal name, so the file DECLARED not-text was searched while
        //   the same run listed it as skipped.
        //
        //   `capture[1.bin` is an unclosed class, a parse error that took the
        //   whole run to exit 2 with no rule having reported anything.
        let root = repository("not-text-metacharacters");
        write(&root, "data{1,2}.bin", "declared\n");
        write(&root, "data1.bin", "not declared\n");
        write(&root, "data2.bin", "not declared\n");
        write(&root, "plain.txt", "not declared\n");
        crate::fixture::git(&root, &["add", "-f", "-A", "."]);

        let declared = vec!["data{1,2}.bin".to_owned()];
        let files = Selection::build(&root, &rule(Files::default()), &declared)
            .unwrap()
            .files();

        assert!(
            !files.iter().any(|path| path == "data{1,2}.bin"),
            "the declared path was searched anyway: {files:?}"
        );
        for undeclared in ["data1.bin", "data2.bin", "plain.txt"] {
            assert!(
                files.iter().any(|path| path == undeclared),
                "{undeclared} was excluded by a path nobody declared: {files:?}"
            );
        }
    }

    #[test]
    fn a_not_text_path_with_an_unclosed_class_is_not_a_parse_error() {
        // Exit 2 for the whole repository, because one tracked file had a `[`
        // in its name.
        let root = repository("not-text-unclosed");
        write(&root, "capture[1.bin", "declared\n");
        write(&root, "plain.txt", "not declared\n");
        crate::fixture::git(&root, &["add", "-f", "-A", "."]);

        let declared = vec!["capture[1.bin".to_owned()];
        let files = Selection::build(&root, &rule(Files::default()), &declared)
            .expect("an unclosed class in a FILENAME is not a malformed glob")
            .files();

        assert!(
            !files.iter().any(|path| path == "capture[1.bin"),
            "{files:?}"
        );
        assert!(files.iter().any(|path| path == "plain.txt"), "{files:?}");
    }

    #[test]
    fn several_thousand_tracked_paths_are_read_without_deadlocking() {
        // The proof for the pipe. The path list this fixture builds is several
        // times the 64 KiB a pipe holds, and so is what `check-attr` answers
        // with, since it replies to each path as it reads it. Both directions
        // overflow, so a parent that wrote the whole list before reading a byte
        // stopped here and never came back.
        let root = repository("many");
        write(&root, ".gitattributes", "*.bin -text\n");
        write(&root, "capture.bin", "bytes\n");
        for index in 0..3000 {
            write(
                &root,
                &format!("tracked/fixture-with-a-name-long-enough-{index:05}.txt"),
                "content\n",
            );
        }
        crate::fixture::git(&root, &["add", "-f", "-A", "."]);

        // On a thread with a deadline, because a test that proves a deadlock is
        // gone has to FAIL when it is not, and a test that hangs reports
        // nothing at all -- it stops the suite with no failing test named.
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            sender.send(not_text_paths(&root)).ok();
        });
        let (declared, unmeasured) = receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("`git check-attr` did not answer: the pipes deadlocked");

        assert!(unmeasured.is_none(), "{unmeasured:?}");
        assert!(declared.contains(&"capture.bin".to_owned()), "{declared:?}");
        assert!(
            !declared.iter().any(|path| path.starts_with("tracked/")),
            "{declared:?}"
        );
    }

    // -- files.reach = "pinned" ----------------------------------------------

    /// A superproject pinning `sub`, whose own tracked files are `files`.
    fn superproject(label: &str, files: &[(&str, &str)]) -> PathBuf {
        let member = repository(&format!("{label}-member"));
        for (relative, contents) in files {
            write(&member, relative, contents);
        }
        crate::fixture::git(&member, &["add", "-f", "-A", "."]);
        crate::fixture::git(&member, &["commit", "-q", "-m", "member"]);
        let root = repository(label);
        write(&root, "README.md", "root\n");
        crate::fixture::git(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                &member.display().to_string(),
                "sub",
            ],
        );
        crate::fixture::git(&root, &["add", "-f", "-A", "."]);
        root
    }

    fn pinned(files: Files) -> Rule {
        rule(Files {
            reach: Some(Reach::Pinned),
            ..files
        })
    }

    #[test]
    fn the_index_splits_into_files_and_pins_and_a_conflict_is_one_path() {
        let listed = b"100644 aaaa 0\ta file.txt\0\
                       160000 bbbb 0\tsub\0\
                       100644 cccc 1\tboth.txt\0\
                       100644 dddd 2\tboth.txt\0\
                       120000 eeee 0\tlink\0\
                       no tab here\0";
        let (files, pins) = split_index(listed);
        assert_eq!(files, ["a file.txt", "both.txt", "link"]);
        assert_eq!(pins, ["sub"]);
    }

    #[test]
    fn a_path_under_an_include_root_is_selected_and_one_outside_it_is_not() {
        let root = repository("selects");
        let scoped = rule(Files {
            include: Some(vec!["src".to_owned()]),
            ..Files::default()
        });
        assert!(selects(&root, &scoped, Path::new("src/a.rs")).unwrap());
        assert!(!selects(&root, &scoped, Path::new("docs/a.md")).unwrap());
        assert!(selects(&root, &rule(Files::default()), Path::new("a.md")).unwrap());
    }

    #[test]
    fn every_spelling_of_one_include_is_one_scope_to_the_scan_and_the_scope_test() {
        // The scan and the scope test each read `include` on their own, and
        // they disagreed on `./policy`: the scan searched the policy directory
        // and the scope test said no path was under it. The scope test is
        // what the self-match check at load asks, so the policy file was
        // searched by a rule that had been told it could not reach it.
        let root = repository("spelling");
        write(&root, "policy/rules.toml", "x\n");
        write(&root, "src/a.rs", "x\n");
        crate::fixture::git(&root, &["add", "policy/rules.toml", "src/a.rs"]);
        let policy = Path::new("policy/rules.toml");
        let source = Path::new("src/a.rs");

        for spec in ["policy", "./policy", "policy/", "./policy/", "./policy/."] {
            let files = Files {
                include: Some(vec![spec.to_owned()]),
                ..Files::default()
            };
            let scoped = rule(files.clone());
            assert!(selects(&root, &scoped, policy).unwrap(), "{spec:?}");
            assert!(!selects(&root, &scoped, source).unwrap(), "{spec:?}");
            assert_eq!(
                search_roots(&root, &scoped).unwrap(),
                [root.join("policy")],
                "{spec:?}"
            );
            assert_eq!(selected(&root, files), ["policy/rules.toml"], "{spec:?}");
        }

        // The whole tree has as many spellings, and none of them is the one
        // string the old comparison knew.
        for spec in [".", "./", "", "./."] {
            let files = Files {
                include: Some(vec![spec.to_owned()]),
                ..Files::default()
            };
            let scoped = rule(files.clone());
            assert!(selects(&root, &scoped, policy).unwrap(), "{spec:?}");
            assert!(selects(&root, &scoped, source).unwrap(), "{spec:?}");
            assert_eq!(
                search_roots(&root, &scoped).unwrap(),
                [root.as_path()],
                "{spec:?}"
            );
            assert_eq!(
                selected(&root, files),
                ["policy/rules.toml", "src/a.rs"],
                "{spec:?}"
            );
        }
    }

    #[test]
    fn an_include_that_climbs_out_and_back_is_refused_by_the_scan_and_selects_nothing() {
        // `policy/../policy` names `policy` only if `policy` is a directory
        // and not a link elsewhere, which is a question about the tree. The
        // answer to "does this leave the repository" is not allowed to depend
        // on one, so any `..` is outside. The scope test does not refuse --
        // refusing is the scan's report to make -- but it must not answer yes
        // for an entry the scan will not search.
        let root = repository("climb");
        write(&root, "policy/rules.toml", "x\n");
        crate::fixture::git(&root, &["add", "policy/rules.toml"]);
        for spec in ["policy/../policy", "./../policy", "/etc"] {
            let scoped = rule(Files {
                include: Some(vec![spec.to_owned()]),
                ..Files::default()
            });
            let error = search_roots(&root, &scoped).unwrap_err();
            assert!(error.to_string().contains("outside"), "{spec:?}: {error}");
            assert!(
                !selects(&root, &scoped, Path::new("policy/rules.toml")).unwrap(),
                "{spec:?}"
            );
        }
    }

    #[test]
    fn a_status_line_answers_for_its_own_pin_and_no_other() {
        let listing =
            "-1111 sub\n 2222 sub2 (heads/main)\n+3333 a b (v1.0-2-g3333)\nU4444 odd (x\n";
        assert_eq!(status_flag(listing, "sub"), Some('-'));
        assert_eq!(status_flag(listing, "sub2"), Some(' '));
        assert_eq!(status_flag(listing, "a b"), Some('+'));
        assert_eq!(status_flag(listing, "odd (x"), Some('U'));
        assert_eq!(status_flag(listing, "su"), None);
        assert_eq!(status_flag("", "sub"), None);
    }

    #[test]
    fn a_path_under_a_mount_is_joined_with_gits_separator() {
        assert_eq!(under_mount("", "a.txt"), "a.txt");
        assert_eq!(under_mount("sub", "docs/a.txt"), "sub/docs/a.txt");
    }

    #[test]
    fn the_mount_that_holds_a_path_is_the_deepest_and_not_a_name_prefix() {
        let pinned = Pinned {
            mounts: vec!["a".to_owned(), "a/b".to_owned(), "ab".to_owned()],
            ..Pinned::default()
        };
        assert_eq!(pinned.mount_of("a/b/c.md"), Some(("a/b", "c.md")));
        assert_eq!(pinned.mount_of("a/c.md"), Some(("a", "c.md")));
        assert_eq!(pinned.mount_of("ab/c.md"), Some(("ab", "c.md")));
        assert_eq!(pinned.mount_of("abc/c.md"), None);
        assert_eq!(pinned.mount_of("a"), None);
        assert_eq!(pinned.mount_of("README.md"), None);
    }

    #[test]
    fn the_pins_are_read_from_the_index_and_each_member_asked_for_its_own() {
        let root = superproject("pins", &[("a.txt", "a\n"), ("docs/b.md", "b\n")]);
        let pinned = Pinned::read(&root).unwrap().unwrap();
        assert_eq!(pinned.mounts, ["sub"]);
        for path in ["README.md", ".gitmodules", "sub/a.txt", "sub/docs/b.md"] {
            assert!(
                pinned.tracked.iter().any(|tracked| tracked == path),
                "{path} in {:?}",
                pinned.tracked
            );
        }
        // The gitlink itself is a pointer and not a file of anybody's.
        assert!(!pinned.tracked.iter().any(|tracked| tracked == "sub"));
        assert!(pinned.unmeasured.is_empty(), "{:?}", pinned.unmeasured);
    }

    #[test]
    fn a_directory_with_no_index_has_no_pins_to_read() {
        let root = workspace("pins-no-index");
        assert!(Pinned::read(&root).unwrap().is_none());
    }

    #[test]
    fn a_pinned_rule_selects_the_members_files_and_a_repository_rule_does_not() {
        let root = superproject("reach", &[("a.txt", "a\n")]);
        let reaching = Selection::build(&root, &pinned(Files::default()), &[])
            .unwrap()
            .files();
        assert!(reaching.contains(&"sub/a.txt".to_owned()), "{reaching:?}");
        assert!(reaching.contains(&"README.md".to_owned()), "{reaching:?}");
        let staying = selected(&root, Files::default());
        assert!(
            !staying.iter().any(|path| path.starts_with("sub/")),
            "{staying:?}"
        );
        assert!(staying.contains(&"README.md".to_owned()), "{staying:?}");
    }

    #[test]
    fn an_anchored_exclude_stays_at_the_superproject_root_and_a_bare_one_reaches_into_mounts() {
        let root = superproject("reach-globs", &[("vendor.txt", "m\n"), ("keep.txt", "k\n")]);
        write(&root, "vendor.txt", "r\n");
        crate::fixture::git(&root, &["add", "-f", "vendor.txt"]);

        let anchored = Selection::build(
            &root,
            &pinned(Files {
                exclude: vec!["/vendor.txt".to_owned()],
                ..Files::default()
            }),
            &[],
        )
        .unwrap()
        .files();
        assert!(!anchored.contains(&"vendor.txt".to_owned()), "{anchored:?}");
        assert!(
            anchored.contains(&"sub/vendor.txt".to_owned()),
            "{anchored:?}"
        );

        let bare = Selection::build(
            &root,
            &pinned(Files {
                exclude: vec!["vendor.txt".to_owned()],
                ..Files::default()
            }),
            &[],
        )
        .unwrap()
        .files();
        assert!(
            !bare.iter().any(|path| path.ends_with("vendor.txt")),
            "{bare:?}"
        );
        assert!(bare.contains(&"sub/keep.txt".to_owned()), "{bare:?}");

        // And a glob is the same: rooted where it has a slash, at any depth
        // where it has none.
        let globbed = Selection::build(
            &root,
            &pinned(Files {
                glob: vec!["vendor.txt".to_owned()],
                ..Files::default()
            }),
            &[],
        )
        .unwrap()
        .files();
        assert_eq!(globbed, ["sub/vendor.txt", "vendor.txt"]);
    }

    #[test]
    fn an_include_inside_a_mount_selects_only_under_it() {
        let root = superproject("reach-include", &[("docs/a.md", "a\n"), ("b.md", "b\n")]);
        let files = Selection::build(
            &root,
            &pinned(Files {
                include: Some(vec!["sub/docs".to_owned()]),
                ..Files::default()
            }),
            &[],
        )
        .unwrap()
        .files();
        assert_eq!(files, ["sub/docs/a.md"]);
    }

    #[test]
    fn a_members_not_text_declaration_is_asked_inside_the_member() {
        let root = superproject(
            "reach-attributes",
            &[
                (".gitattributes", "*.bin -text\n"),
                ("capture.bin", "c\n"),
                ("a.txt", "a\n"),
            ],
        );
        let pinned_content = Pinned::read(&root).unwrap().unwrap();
        assert_eq!(pinned_content.not_text(), ["sub/capture.bin"]);
        // The superproject's own question does not see it.
        let (own, unmeasured) = not_text_paths(&root);
        assert!(own.is_empty(), "{own:?}");
        assert!(unmeasured.is_none());

        let files = Selection::build(&root, &pinned(Files::default()), &[])
            .unwrap()
            .files();
        assert!(!files.contains(&"sub/capture.bin".to_owned()), "{files:?}");
        assert!(files.contains(&"sub/a.txt".to_owned()), "{files:?}");
    }

    #[test]
    fn a_member_that_cannot_be_asked_for_its_attributes_is_unmeasured_not_clean() {
        let mut pinned_content = Pinned::default();
        let root = workspace("reach-unmeasured");
        // Not a repository, so `check-attr` exits non-zero inside it.
        std::fs::create_dir_all(root.join("sub")).unwrap();
        pinned_content.ask_not_text(&root, "sub", &["a.txt".to_owned()]);
        assert!(
            pinned_content.not_text.is_empty(),
            "{:?}",
            pinned_content.not_text
        );
        assert_eq!(
            pinned_content.unmeasured.len(),
            1,
            "{:?}",
            pinned_content.unmeasured
        );
        assert!(
            pinned_content.unmeasured[0].starts_with("sub/.gitattributes: "),
            "{:?}",
            pinned_content.unmeasured
        );
        // And carried to exit 2 through every pinned selection.
        let selection =
            Selection::build_over(&root, &pinned(Files::default()), &[], Some(&pinned_content))
                .unwrap();
        assert_eq!(selection.unreadable(), pinned_content.unmeasured.as_slice());
    }

    #[test]
    fn an_uninitialised_mount_is_refused_naming_it_and_the_remedy() {
        let root = superproject("reach-uninitialised", &[("a.txt", "a\n")]);
        crate::fixture::git(&root, &["commit", "-q", "-m", "pin"]);
        crate::fixture::git(&root, &["submodule", "deinit", "-q", "-f", "sub"]);
        let error = Pinned::read(&root).unwrap_err().to_string();
        assert!(
            error.contains("pinned at sub is not checked out"),
            "{error}"
        );
        assert!(
            error.contains("`git submodule update --init sub`"),
            "{error}"
        );
    }

    #[test]
    fn a_checked_out_mount_git_marks_inactive_is_refused() {
        let root = superproject("reach-inactive", &[("a.txt", "a\n")]);
        crate::fixture::git(&root, &["config", "submodule.sub.active", "false"]);
        let error = Pinned::read(&root).unwrap_err().to_string();
        assert!(error.contains("marks it inactive"), "{error}");
        assert!(
            error.contains("`git submodule update --init sub`"),
            "{error}"
        );
        assert!(
            inactive_pins(&root, false, &["absent".to_owned()])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_gitlink_with_no_gitmodules_entry_is_read_where_it_is_checked_out() {
        // `git add` of a nested repository records a gitlink with no URL, so
        // git keeps no activity setting for it and refuses to be asked. The
        // pin is still the claim, and its checkout is right there.
        let root = repository("reach-embedded");
        let embedded = root.join("embedded");
        std::fs::create_dir_all(&embedded).unwrap();
        crate::fixture::git(&embedded, &["init", "-q", "-b", "main"]);
        crate::fixture::git(&embedded, &["config", "user.name", "Test"]);
        crate::fixture::git(&embedded, &["config", "user.email", "test@example.test"]);
        write(&embedded, "inside.txt", "i\n");
        crate::fixture::git(&embedded, &["add", "inside.txt"]);
        crate::fixture::git(&embedded, &["commit", "-q", "-m", "embedded"]);
        crate::fixture::git(&root, &["add", "embedded"]);
        let pinned_content = Pinned::read(&root).unwrap().unwrap();
        assert_eq!(pinned_content.tracked, ["embedded/inside.txt"]);
    }

    // -- command names ------------------------------------------------------

    /// The name `pattern` reads out of `path`, or `None` where it reads none.
    fn named(pattern: &str, path: &str) -> Option<String> {
        command_name_pattern(pattern)
            .unwrap()
            .captures(path.as_bytes())?
            .get(1)
            .map(|found| String::from_utf8(found.as_bytes().to_vec()).unwrap())
    }

    #[test]
    fn a_doublestar_between_slashes_is_zero_directories_as_well_as_several() {
        let pattern = "*/cmd/{}/**/*.go";
        assert_eq!(
            named(pattern, "tool/cmd/foo/main.go").as_deref(),
            Some("foo")
        );
        assert_eq!(
            named(pattern, "tool/cmd/bar/sub/x.go").as_deref(),
            Some("bar")
        );
        assert_eq!(
            named(pattern, "tool/cmd/baz/a/b/c.go").as_deref(),
            Some("baz")
        );
    }

    #[test]
    fn a_pattern_without_a_slash_names_a_command_at_any_depth() {
        assert_eq!(named("{}.go", "foo.go").as_deref(), Some("foo"));
        assert_eq!(named("{}.go", "deep/x/foo.go").as_deref(), Some("foo"));
    }

    #[test]
    fn a_leading_doublestar_is_zero_directories_too() {
        assert_eq!(
            named("**/cmd/{}/*.go", "cmd/foo/main.go").as_deref(),
            Some("foo")
        );
        assert_eq!(
            named("**/cmd/{}/*.go", "a/b/cmd/foo/main.go").as_deref(),
            Some("foo")
        );
    }

    #[test]
    fn a_leading_slash_anchors_at_the_root_and_is_not_part_of_the_path() {
        assert_eq!(named("/{}.go", "foo.go").as_deref(), Some("foo"));
        assert_eq!(named("/{}.go", "deep/foo.go"), None);
    }

    #[test]
    fn the_placeholder_captures_exactly_one_segment() {
        assert_eq!(
            named("cmd/{}/*.go", "cmd/foo/main.go").as_deref(),
            Some("foo")
        );
        assert_eq!(named("cmd/{}/*.go", "cmd/foo/bar/main.go"), None);
        assert_eq!(named("cmd/{}.go", "cmd/.go"), None);
    }

    #[test]
    fn a_trailing_doublestar_is_everything_inside_the_directory() {
        assert_eq!(
            named("cmd/{}/**", "cmd/foo/main.go").as_deref(),
            Some("foo")
        );
        assert_eq!(named("cmd/{}/**", "cmd/foo/a/b.rs").as_deref(), Some("foo"));
    }

    /// The name reading and selection, asked about the same paths, agree.
    ///
    /// The pattern widened to `*` is handed to the override matcher selection
    /// builds, and every path it selects must be one the name reading names --
    /// and every path the name reading names must be one it selects. This is
    /// the claim the whole function exists to make, checked against the engine
    /// that makes the other half of it rather than against a second copy. The
    /// one known exception, a `*` that matched nothing and so left no name, is
    /// kept out of the paths here and reported by the scan instead.
    #[test]
    fn every_path_selection_takes_is_a_path_the_name_reading_names() {
        let patterns = [
            "*/cmd/{}/**/*.go",
            "{}.go",
            "/{}.go",
            "cmd/{}/*.go",
            "**/cmd/{}/*.go",
            "cmd/{}/**",
            "src/**/{}/main.rs",
            "scripts/{}.rs",
            "a\\*b/{}.go",
            "\\!x/{}.go",
            "{}.go  ",
        ];
        let paths = [
            "foo.go",
            "deep/x/foo.go",
            "cmd/foo/main.go",
            "cmd/foo/bar/main.go",
            "a/b/cmd/foo/main.go",
            "tool/cmd/foo/main.go",
            "tool/cmd/bar/sub/x.go",
            "src/foo/main.rs",
            "src/a/b/foo/main.rs",
            "scripts/foo.rs",
            "scripts/sub/foo.rs",
            "a*b/foo.go",
            "axb/foo.go",
            "!x/foo.go",
            "!x/sub/foo.go",
        ];
        for pattern in patterns {
            let mut builder = OverrideBuilder::new("/repo");
            builder.add(&pattern.replacen("{}", "*", 1)).unwrap();
            let overrides = builder.build().unwrap();
            for path in paths {
                let selected = overrides.matched(path, false).is_whitelist();
                let name = named(pattern, path);
                assert_eq!(
                    selected,
                    name.is_some(),
                    "{pattern:?} on {path:?}: selected {selected}, named {name:?}"
                );
            }
        }
    }
}
