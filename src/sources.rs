//! Where a dynamic rule's needles come from.
//!
//! A dynamic rule searches for values that only exist at runtime -- the running
//! user, their home path, the machine's name, the address it routes through.
//! None of them can be written into a policy file, because writing them there
//! is the leak the rule exists to prevent.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::error::{Fatal, Result};

/// One runtime value to search for, and how it should be matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Needle {
    pub label: String,
    pub value: String,
    pub word: bool,
    /// The value is never reported, not even as the line it was found on. Set
    /// by a source whose value is a person's contact address: a refusal and
    /// its evidence are read, kept and published further than the text the
    /// rule stopped, and a report quoting the address would be the disclosure.
    /// The needle's label says which value matched; the value stays here.
    pub withheld: bool,
}

impl Needle {
    /// A bare command result is its own label, and a hostname segment is
    /// embedded in its label. Only the rule id is independent of the value.
    pub(crate) fn report_label(&self, rule: &str, redact_matches: bool) -> String {
        if redact_matches {
            rule.to_owned()
        } else {
            format!("{rule} ({})", self.label)
        }
    }
}

/// Names that are never a personal identity leak.
///
/// A shared build account is not a person. `runner` is the account every GitHub
/// hosted runner runs as, so it is the same string on every such machine and
/// says nothing about whose machine it is -- which is the property this whole
/// module searches for. The others are the same fact under other providers and
/// in other images.
const KNOWN_PUBLIC_IDENTITY: &[&str] = &[
    "runner",
    "ubuntu",
    "ec2-user",
    "admin",
    "azureuser",
    "vsts",
    "buildkite-agent",
    "circleci",
    "travis",
    "jenkins",
    "vagrant",
    "docker",
    "root",
    "ci",
    "build",
];

/// Hostname segments that describe a machine's KIND rather than its owner.
///
/// Hostnames are compound -- `debian-x8664-arc` is a distribution, an
/// architecture and a product line -- and only the distinguishing part says
/// whose machine it is. Searching for the generic parts would fire on every
/// legitimate mention of a distribution or an architecture, which is how a rule
/// earns a blanket opt-out instead of a fix.
const GENERIC_HOSTNAME_SEGMENTS: &[&str] = &[
    // distributions and operating systems
    "alma",
    "alpine",
    "arch",
    "archlinux",
    "armbian",
    "bsd",
    "cachyos",
    "centos",
    "darwin",
    "debian",
    "endeavour",
    "endeavouros",
    "fedora",
    "gentoo",
    "kali",
    "linux",
    "macos",
    "manjaro",
    "mint",
    "nix",
    "nixos",
    "openwrt",
    "opensuse",
    "pop",
    "popos",
    "raspbian",
    "redhat",
    "rhel",
    "rocky",
    "suse",
    "ubuntu",
    "unix",
    "void",
    "windows",
    // architectures
    "aarch64",
    "amd64",
    "arm",
    "arm64",
    "i386",
    "i686",
    "riscv",
    "riscv64",
    "x86",
    "x8664",
    "x64",
    // roles, form factors and other machine-kind words
    "box",
    "build",
    "builder",
    "cloud",
    "desktop",
    "dev",
    "gateway",
    "guest",
    "home",
    "host",
    "lab",
    "laptop",
    "local",
    "machine",
    "main",
    "media",
    "nas",
    "node",
    "router",
    "server",
    "srv",
    "test",
    "virt",
    "workstation",
];

/// Shortest hostname segment worth searching for. Two characters collide with
/// far too much ordinary text even under whole-word matching.
const MIN_HOSTNAME_SEGMENT_LEN: usize = 3;

fn is_public_identity(value: &str) -> bool {
    KNOWN_PUBLIC_IDENTITY.contains(&value.to_ascii_lowercase().as_str())
}

fn push(needles: &mut Vec<Needle>, label: &str, value: Option<String>, word: bool) {
    let Some(value) = value else { return };
    let value = value.trim().to_owned();
    if value.is_empty() || matches!(value.as_str(), "." | "localhost" | "localhost.localdomain") {
        return;
    }
    if label.starts_with("hostname") && is_public_identity(&value) {
        return;
    }
    needles.push(Needle {
        label: label.to_owned(),
        value,
        word,
        withheld: false,
    });
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn hostname() -> Option<String> {
    if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = text.trim().to_owned();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let output = Command::new("uname").arg("-n").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!name.is_empty()).then_some(name)
}

/// The distinguishing parts of a hostname, lowercased, in order.
///
/// Searching only for the whole hostname misses the spelling that actually
/// reaches a fixture. What gets typed into a reservation or a test is one part,
/// and that fragment is every bit as identifying as the whole: it is the
/// operator's hardware, and it is what a reader recognises.
pub(crate) fn hostname_segments(hostname: &str) -> Vec<String> {
    let label = hostname
        .split('.')
        .next()
        .unwrap_or(hostname)
        .to_lowercase();
    let mut segments: Vec<String> = Vec::new();
    for raw in label.split(['-', '_']) {
        let segment = raw.trim();
        if segment.len() < MIN_HOSTNAME_SEGMENT_LEN
            || segment.chars().all(|character| character.is_ascii_digit())
        {
            continue;
        }
        if GENERIC_HOSTNAME_SEGMENTS.contains(&segment) || is_public_identity(segment) {
            continue;
        }
        if segment == label {
            continue; // already searched for whole, as "hostname"
        }
        if !segments.iter().any(|seen| seen == segment) {
            segments.push(segment.to_owned());
        }
    }
    segments
}

/// The package names the repository at `root` locks, lowercased: each
/// `[[package]]` table's `name` in every tracked TOML lockfile (`Cargo.lock`,
/// `uv.lock`, a uv script's `<script>.lock`, `poetry.lock`).
///
/// A dependency's name is the name its registry publishes, and a hostname
/// segment that happens to spell it says nothing about the machine where it
/// appears beside that dependency: a script that imports a package must name
/// it. A tree with no lockfile, or a root git cannot list, locks nothing, and
/// every segment is searched for as before.
fn locked_packages(root: &Path) -> BTreeSet<String> {
    // The inner git, never the shim in front of it: this is uphold asking.
    let Ok(Some(listed)) = crate::git::try_run(root, &["ls-files", "-z", "--", "*.lock"]) else {
        return BTreeSet::new();
    };
    let mut names = BTreeSet::new();
    for path in listed.split('\0').filter(|path| !path.is_empty()) {
        let Ok(text) = std::fs::read_to_string(root.join(path)) else {
            continue;
        };
        let Ok(lock) = text.parse::<toml::Table>() else {
            continue;
        };
        let packages = lock.get("package").and_then(toml::Value::as_array);
        for package in packages.into_iter().flatten() {
            if let Some(name) = package.get("name").and_then(toml::Value::as_str) {
                names.insert(name.to_lowercase());
            }
        }
    }
    names
}

/// `needles` without a hostname segment that names a locked package.
///
/// Only a segment: the whole hostname, the username and the home path are
/// searched for whatever a lockfile holds.
fn without_locked_packages(needles: Vec<Needle>, locked: &BTreeSet<String>) -> Vec<Needle> {
    needles
        .into_iter()
        .filter(|needle| {
            !(needle.label.starts_with("hostname-segment")
                && locked.contains(&needle.value.to_lowercase()))
        })
        .collect()
}

fn running_os_identity() -> Vec<Needle> {
    let mut needles = Vec::new();
    let user = env("USER").or_else(|| env("LOGNAME"));
    let home = env("HOME");

    // The home path is asked the same question the username is asked, which it
    // was not asking before: whose machine is this. A hosted runner's home
    // directory answers nobody -- it is the account every such machine runs as,
    // identical on all of them, and `KNOWN_PUBLIC_IDENTITY` has said so about
    // the username since it was written. Only this needle skipped the check, so
    // the same account name was a leak as a path and not as a name.
    //
    // A home path that will not exist on the next machine is a real defect and
    // it is `no-hardcoded-home-paths`, a separate rule with a separate subject.
    // This one is about identity, and suppressing a shared build account here
    // takes nothing away from that one.
    //
    // The effect was worse than an inconsistency. The needle is read from the
    // environment the scan runs in, so a tree that mentions a CI path passed on
    // every developer's machine and refused on every runner -- the one place the
    // gate is authoritative -- and the failure arrived as "identity metadata"
    // about a string that identifies nobody.
    let home_account = home
        .as_deref()
        .and_then(|path| path.trim_end_matches('/').rsplit('/').next())
        .unwrap_or_default()
        .to_owned();
    if !is_public_identity(&home_account) {
        push(&mut needles, "home-path", home, false);
    }
    if let Some(user) = user.as_deref()
        && !is_public_identity(user)
    {
        push(
            &mut needles,
            "ssh-user-prefix",
            Some(format!("{user}@")),
            false,
        );
        if user.len() >= 4 {
            push(&mut needles, "username", Some(user.to_owned()), false);
        }
    }

    if let Some(name) = hostname() {
        push(&mut needles, "hostname", Some(name.clone()), false);
        if name.contains('.') {
            push(
                &mut needles,
                "hostname-label",
                name.split('.').next().map(str::to_owned),
                false,
            );
        }
        for segment in hostname_segments(&name) {
            // Whole-word: these are short enough to sit inside unrelated words.
            push(
                &mut needles,
                &format!("hostname-segment ({segment})"),
                Some(segment),
                true,
            );
        }
    }

    needles
}

fn is_routable(address: &str) -> bool {
    // Loopback, link-local and multicast say nothing about which machine this
    // is, so searching for them would only produce findings on ordinary text.
    address
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| !(ip.is_loopback() || ip.is_link_local() || ip.is_multicast()))
}

fn running_default_route() -> Vec<Needle> {
    // "This machine has no default route" and "`ip` could not be run" are
    // different facts, and both used to produce the same empty list. Zero
    // needles is zero searches, so the rule passed -- reporting a clean tree
    // because the check could not be made, which is the thing `command_source`
    // refuses to do a hundred lines down and says why.
    //
    // Still empty rather than fatal: a machine with no `iproute2` is an
    // ordinary container, and a built-in source that kills every run there
    // would be switched off wholesale. But it says so.
    let Ok(output) = Command::new("ip")
        .args(["-o", "-4", "route", "show", "default"])
        .output()
    else {
        eprintln!(
            "uphold: `ip` could not be run, so the running-default-route source \
             contributed no needles. Rules using it searched for nothing."
        );
        return Vec::new();
    };
    if !output.status.success() {
        eprintln!(
            "uphold: `ip -o -4 route show default` exited {}, so the \
             running-default-route source contributed no needles. Rules using it \
             searched for nothing.",
            output.status.code().unwrap_or(-1)
        );
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut needles = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        for key in ["via", "src"] {
            let Some(index) = fields.iter().position(|field| *field == key) else {
                continue;
            };
            let Some(address) = fields.get(index + 1) else {
                continue;
            };
            if !is_routable(address) {
                continue;
            }
            push(
                &mut needles,
                &format!("default-route-{key}-{address}"),
                Some((*address).to_owned()),
                false,
            );
        }
    }
    needles
}

/// The addresses the running user sends mail and commits as.
///
/// Read where the running user's tools read them: every `user.email` git
/// resolves at `root` (system, global, repository and included files, through
/// `git config --get-all`), and the variables git and mail clients take an
/// address from -- `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_EMAIL` and `EMAIL`
/// (git-commit-tree(1), "COMMIT INFORMATION"). The value lives only in this
/// process: no policy file names it, and every needle is [`Needle::withheld`],
/// so no report does either.
///
/// Not every email-shaped string. An address is personal by whose it is, not
/// by its shape: `git@github.com`, `react@18` and `image@sha256:...` are
/// email-shaped and identify nobody, and a check that refused them on every
/// shell call would be switched off within the day. A repository that does
/// want any address refused writes a `regexp` rule with `seams = ["hook"]`.
///
/// Searched as written and lowercased: a domain is case-insensitive (RFC 5321
/// section 2.4), and the local part is in practice. No address configured is
/// no needles, which is an answer -- nothing here is known to be anyone's --
/// and git failing to run at all is the could-not-look it is.
fn running_user_email(root: &Path) -> Answer {
    // A machine with no git is an ordinary container, and a source that made
    // every shell call there exit 2 would get the matcher deleted. The
    // variables are still read, and stderr says what was not, as the
    // default-route source does when `ip` cannot run.
    let configured = match crate::git::try_run(root, &["config", "--get-all", "user.email"]) {
        Ok(answer) => answer.unwrap_or_default(),
        Err(error) => {
            eprintln!(
                "uphold: {error}, so the running-user-email source read only \
                 GIT_AUTHOR_EMAIL, GIT_COMMITTER_EMAIL and EMAIL, and no address git is \
                 configured with was searched for."
            );
            String::new()
        }
    };
    let mut needles: Vec<Needle> = Vec::new();
    let mut seen = BTreeSet::new();
    let found = configured
        .lines()
        .map(|line| ("git config user.email", line.to_owned()))
        .chain(
            ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"]
                .into_iter()
                .filter_map(|name| env(name).map(|value| (name, value))),
        );
    for (from, value) in found {
        let value = value.trim();
        if !is_address(value) {
            continue;
        }
        for spelling in [value.to_owned(), value.to_lowercase()] {
            if seen.insert(spelling.clone()) {
                needles.push(Needle {
                    label: from.to_owned(),
                    value: spelling,
                    word: false,
                    withheld: true,
                });
            }
        }
    }
    Ok(needles)
}

/// Whether a configured value is an address worth searching for: one `@`
/// with a local part before it and a dotted domain after it (RFC 5321 section
/// 4.1.2's `Mailbox`, loosely), and no space. `EMAIL=@` or a bare name is a
/// misconfiguration, and as a needle it would refuse `react@18` under a
/// report that withholds what matched.
fn is_address(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && !value.contains(char::is_whitespace)
        && domain.split('.').filter(|label| !label.is_empty()).count() >= 2
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Run a command and read one needle per line of its stdout.
///
/// This is what replaced `policy/sources.py`. A repository that needed a custom
/// source used to ship a Python module the engine imported by path, which made
/// every consumer of the engine a Python host, and made the plugin's needle type
/// a different class than the engine's -- worked around in the old engine by
/// matching the value structurally rather than by type. A command has neither
/// problem, and can be written in whatever the repository already builds with.
///
/// A line may be `label<TAB>value`; a bare line is its own label.
///
/// The needles come back with `word` unset and a failure comes back without
/// the rule's name, because the table in [`ask`] keeps one answer per command
/// and more than one rule may read it: how a rule matches the lines and what
/// the rule is called are the rule's own, put on in [`resolve`] on the way out.
fn command_source(run: &str, root: &Path) -> Answer {
    let output = Command::new("sh")
        .arg("-c")
        .arg(run)
        .current_dir(root)
        .output()
        .map_err(|error| format!("could not run {run:?}: {error}"))?;
    if !output.status.success() {
        // Not silently empty. A source that failed produced no needles, and a
        // rule with no needles passes -- which would report a clean tree
        // because the check could not be made.
        return Err(format!(
            "source command {run:?} exited {}: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut needles = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let (needle_label, value) = match line.split_once('\t') {
            Some((named, value)) => (named.trim(), value.trim()),
            None => (line.trim(), line.trim()),
        };
        push(&mut needles, needle_label, Some(value.to_owned()), false);
    }
    Ok(needles)
}

/// One question a rule puts to the running host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Question {
    OsIdentity,
    DefaultRoute,
    UserEmail,
    Command(String),
}

/// What the host said, or why it could not be asked.
///
/// The reason is text rather than a [`Fatal`] because the table keeps it, and
/// a rule that asks later is owed the same reason under its own name.
type Answer = std::result::Result<Vec<Needle>, String>;

/// Put a question to the host once per process, and repeat the answer after.
///
/// A source answers a question about the host -- what addresses it has, whose
/// account is running -- and the guard asks it once per text it judges: every
/// argument, body and file a shim run collected goes through `failures_in` on
/// its own. Measured before this table, a `gh pr create` through the shim
/// spawned a repository's `uv run` source hundreds of times, forty
/// milliseconds each, and took four to five minutes. The answer is a fact
/// about the host at the moment the run started; a run that asked again half
/// way through would be reading a host that changed under it, and no verdict
/// wants that.
///
/// A failure is remembered as firmly as an answer. A source that could not
/// answer once could not answer for this run, and spawning it again to
/// confirm that only delays the exit 2 the first attempt already owes.
///
/// The lock is held across the spawn on purpose: two callers with the same
/// question at once get one spawn and one answer, not a race to insert.
fn ask(question: &Question, root: &Path) -> Answer {
    static ANSWERS: OnceLock<Mutex<HashMap<(Question, PathBuf), Answer>>> = OnceLock::new();
    let mut answers = ANSWERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    answers
        .entry((question.clone(), root.to_owned()))
        .or_insert_with(|| match question {
            Question::OsIdentity => Ok(running_os_identity()),
            Question::DefaultRoute => Ok(running_default_route()),
            Question::UserEmail => running_user_email(root),
            Question::Command(run) => command_source(run, root),
        })
        .clone()
}

/// Whether a source reads the machine: its user's name, home, hostname and
/// routes. The user's addresses are not among them, and neither is a command a
/// policy names.
pub(crate) fn names_this_machine(source: &str) -> bool {
    matches!(
        source,
        "running-os-identity" | "running-os-metadata" | "running-default-route"
    )
}

/// Resolve a source name to its needles.
///
/// `ignore` is the rule's `ignore_literals`: literals never searched for,
/// extending the built-in defaults ([`KNOWN_PUBLIC_IDENTITY`] and
/// [`GENERIC_HOSTNAME_SEGMENTS`], documented in REFERENCE.md). The defaults
/// used to be the whole story, hard-coded and invisible; the field is the same
/// suppression where an operator can see and extend it.
pub(crate) fn resolve(
    source: &str,
    run: Option<&str>,
    root: &Path,
    word: bool,
    label: &str,
    ignore: &[String],
) -> Result<Vec<Needle>> {
    let answered = match source {
        "running-os-identity" => ask(&Question::OsIdentity, root),
        "running-default-route" => ask(&Question::DefaultRoute, root),
        "running-user-email" => ask(&Question::UserEmail, root),
        "running-os-metadata" => ask(&Question::OsIdentity, root).and_then(|mut all| {
            all.extend(ask(&Question::DefaultRoute, root)?);
            Ok(all)
        }),
        "command" => {
            let run = run.ok_or_else(|| {
                Fatal::new(format!(
                    "{label}: `forbidden_literals = \"command\"` requires \
                     `forbidden_literals_from`"
                ))
            })?;
            ask(&Question::Command(run.to_owned()), root).map(|needles| {
                needles
                    .into_iter()
                    .map(|needle| Needle { word, ..needle })
                    .collect()
            })
        }
        unknown => {
            return Err(Fatal::new(format!(
                "{label}: unknown literal source {unknown:?}; known sources are \
                 running-os-identity, running-os-metadata, running-default-route, \
                 running-user-email, command"
            )));
        }
    };
    let needles = answered.map_err(|reason| Fatal::new(format!("{label}: {reason}")))?;

    let ignored: BTreeSet<String> = ignore.iter().map(|entry| entry.to_lowercase()).collect();
    let needles = without_locked_packages(needles, &locked_packages(root));

    // One value searched twice is one finding reported twice.
    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();
    Ok(needles
        .into_iter()
        .filter(|needle| !ignored.contains(&needle.value.to_lowercase()))
        .filter(|needle| seen.insert((needle.value.clone(), needle.word)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_value_shaped_like_an_address_is_searched_for() {
        for value in ["owner@example.test", "o.w+n@sub.example.test"] {
            assert!(is_address(value), "{value}");
        }
        for value in [
            "@",
            "owner",
            "owner@",
            "@example.test",
            "react@18",
            "a@b@c.d",
            "o w@x.y",
            "o@.x",
            "o@x.",
        ] {
            assert!(!is_address(value), "{value}");
        }
    }

    #[test]
    fn an_address_says_which_machine_unless_it_is_loopback_link_local_or_multicast() {
        for address in ["192.168.1.20", "10.0.0.5", "8.8.8.8"] {
            assert!(is_routable(address), "{address}");
        }
        for address in [
            "127.0.0.1",
            "169.254.3.4",
            "224.0.0.1",
            "239.255.255.250",
            "fe80::1",
            "300.1.1.1",
            "1.2.3",
            "",
        ] {
            assert!(!is_routable(address), "{address}");
        }
    }

    /// A shared build account is not a person, and a path is not exempt from
    /// that just because it is a path.
    ///
    /// `KNOWN_PUBLIC_IDENTITY` has held `runner` since it was written, and the
    /// username needle has consulted it since then -- but the home path needle
    /// consulted nothing, so the same account name was a leak spelled one way
    /// and not the other. Since the needle is read from the environment the scan
    /// runs in, the practical effect was a tree that passed on every developer's
    /// machine and refused on every CI runner, reported as identity metadata
    /// about a string identifying nobody.
    #[test]
    fn a_shared_build_account_is_not_an_identity_in_either_spelling() {
        assert!(is_public_identity("runner"));
        assert!(is_public_identity("ec2-user"));
        assert!(is_public_identity("ROOT"), "the check is case-insensitive");
        assert!(!is_public_identity("hg"));
        assert!(!is_public_identity("alice"));

        // Assembled rather than written out, because `no-hardcoded-home-paths`
        // is a SEPARATE rule from the one under test and it refuses a literal
        // home path in any file including this one -- correctly, since its
        // subject is a path that will not exist on the next machine rather than
        // a path that says who owns this one. The two rules were easy to confuse
        // from the outside and this is the line between them.
        let root = "/";
        for (parent, account, searched) in [
            ("home", "runner", false),
            ("Users", "runner", false),
            ("home", "ec2-user", false),
            ("home", "alice", true),
            ("home", "hg", true),
        ] {
            let home = format!("{root}{parent}/{account}");
            let read_back = home.trim_end_matches('/').rsplit('/').next().unwrap();
            assert_eq!(
                !is_public_identity(read_back),
                searched,
                "{home} is searched for: {searched}"
            );
        }
        // A trailing slash must not turn the account into an empty string, which
        // is not a public identity and would put the needle back.
        assert!(is_public_identity(
            format!("{root}home/runner/")
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap()
        ));
    }

    fn segment(value: &str) -> Needle {
        Needle {
            label: format!("hostname-segment ({value})"),
            value: value.to_owned(),
            word: true,
            withheld: false,
        }
    }

    #[test]
    fn a_segment_that_names_a_locked_package_is_not_searched_for() {
        let root = &crate::fixture::scratch("locked-packages");
        std::fs::create_dir_all(root).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        };
        git(&["init", "-q"]);
        std::fs::create_dir(root.join("scripts")).unwrap();
        std::fs::write(
            root.join("scripts/sign.py.lock"),
            "version = 1\n\n[[package]]\nname = \"Signer\"\nversion = \"7.0.1\"\n",
        )
        .unwrap();
        // Untracked, so not the repository's: its names stay searched for.
        std::fs::write(root.join("stray.lock"), "[[package]]\nname = \"stray\"\n").unwrap();
        git(&["add", "scripts/sign.py.lock"]);
        let locked = locked_packages(root);
        assert_eq!(locked, BTreeSet::from(["signer".to_owned()]));

        let mut whole = segment("signer");
        whole.label = "hostname".to_owned();
        let kept = without_locked_packages(
            vec![segment("signer"), segment("stray"), whole.clone()],
            &locked,
        );
        assert_eq!(kept, vec![segment("stray"), whole]);
    }

    #[test]
    fn a_tree_git_cannot_list_locks_nothing() {
        let root = crate::fixture::scratch("unlisted");
        std::fs::create_dir_all(&root).unwrap();
        assert!(locked_packages(&root).is_empty());
    }

    #[test]
    fn generic_hostname_parts_are_not_searched_for() {
        let segments = hostname_segments("debian-x8664-arc");
        assert_eq!(segments, vec!["arc".to_owned()]);
    }

    #[test]
    fn a_short_or_numeric_segment_is_dropped() {
        // "pi" is two characters, which collides with far too much ordinary
        // text even under whole-word matching; "12" and "01" are digits.
        assert!(!hostname_segments("a-12-pi").contains(&"pi".to_owned()));
        assert!(
            hostname_segments("node-01").is_empty(),
            "{:?}",
            hostname_segments("node-01")
        );
    }

    #[test]
    fn the_whole_hostname_is_not_repeated_as_a_segment() {
        assert!(
            hostname_segments("solo").is_empty(),
            "{:?}",
            hostname_segments("solo")
        );
    }

    #[test]
    fn an_unknown_source_names_what_it_knows() {
        let error = resolve("nope", None, Path::new("."), false, "r", &[]).unwrap_err();
        assert!(error.to_string().contains("running-os-identity"), "{error}");
    }

    #[test]
    fn a_failing_command_source_is_an_error_and_not_an_empty_result() {
        let error =
            resolve("command", Some("exit 3"), Path::new("."), false, "r", &[]).unwrap_err();
        assert!(error.to_string().contains("exited 3"), "{error}");
    }

    #[test]
    fn a_command_source_reads_labelled_and_bare_lines() {
        let needles = resolve(
            "command",
            Some("printf 'box\\tsecret-host\\nplain\\n'"),
            Path::new("."),
            true,
            "r",
            &[],
        )
        .unwrap();
        assert_eq!(needles.len(), 2);
        assert_eq!(needles[0].label, "box");
        assert_eq!(needles[0].value, "secret-host");
        assert!(needles[0].word);
        assert_eq!(needles[1].label, "plain");
    }

    /// The guard asks a rule's source once per text it judges, and a shim run
    /// judges every argument, body and file it collected as its own text. A
    /// command that answers a question about the host gives the same answer to
    /// each of them, so the process asks it once and hands the answer back
    /// after that -- with the asking rule's own `word` on it, since the table
    /// holds the lines and the rule decides how they match.
    #[test]
    fn a_command_source_is_run_once_per_process_and_answers_every_rule() {
        let root = crate::fixture::scratch("source-once");
        std::fs::create_dir_all(&root).unwrap();
        let run = "echo asked >> asked.log && echo box";

        let first = resolve("command", Some(run), &root, false, "first", &[]).unwrap();
        let second = resolve("command", Some(run), &root, true, "second", &[]).unwrap();

        let asked = std::fs::read_to_string(root.join("asked.log")).unwrap();
        assert_eq!(asked.lines().count(), 1, "the command ran once:\n{asked}");
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].value, "box");
        assert!(!first[0].word);
        assert!(
            second[0].word,
            "the second rule's `word` is applied to the shared answer"
        );

        // The same command in another root is another question. What a
        // command prints depends on where it runs, so the directory is part of
        // the key and not a detail the table may forget.
        let elsewhere = crate::fixture::scratch("source-once");
        std::fs::create_dir_all(&elsewhere).unwrap();
        resolve("command", Some(run), &elsewhere, false, "third", &[]).unwrap();
        let asked_elsewhere = std::fs::read_to_string(elsewhere.join("asked.log")).unwrap();
        assert_eq!(asked_elsewhere.lines().count(), 1);
        assert_eq!(
            std::fs::read_to_string(root.join("asked.log")).unwrap(),
            asked
        );
    }

    /// A failure is remembered as firmly as an answer, and the rule that asks
    /// second reads it under its own name.
    #[test]
    fn a_failing_command_source_fails_the_same_way_for_the_run() {
        let root = crate::fixture::scratch("source-once-failing");
        std::fs::create_dir_all(&root).unwrap();
        let run = "echo asked >> asked.log; exit 4";

        let first = resolve("command", Some(run), &root, false, "first", &[]).unwrap_err();
        let second = resolve("command", Some(run), &root, false, "second", &[]).unwrap_err();

        let asked = std::fs::read_to_string(root.join("asked.log")).unwrap();
        assert_eq!(asked.lines().count(), 1, "the command ran once:\n{asked}");
        assert!(first.to_string().starts_with("first: "), "{first}");
        assert!(second.to_string().starts_with("second: "), "{second}");
        assert!(second.to_string().contains("exited 4"), "{second}");
    }
}
