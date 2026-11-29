//! The state of the commit a merge lands, read for `collect = "head-status"`.
//!
//! A merge's text says nothing about whether the commit it puts on the base
//! branch passed anything. Where nothing on the forge refuses such a merge --
//! a plan with no branch protection, a repository whose rules a merge with
//! `--admin` steps past -- the shim in front of `gh` is the one seam left, and
//! the forge already holds the answer: the commit statuses on the head commit
//! (<https://docs.github.com/en/rest/commits/statuses>). This reads the state of
//! each context the table names and hands it to the rules as a `status`
//! subject. Judging it is the policy's: an ordinary `require_regexp` rule
//! decides which states may merge, so this module says what the forge holds
//! and never whether that is good enough.
//!
//! Two doors merge a pull request through `gh`, and both are read by this one
//! body: `gh pr merge` and the REST call `gh api -X PUT
//! repos/OWNER/REPO/pulls/N/merge`. Every question goes to the same `gh` with
//! the same environment the command runs under, so the read carries the
//! credential the merge does and no other.

use std::collections::BTreeMap;

use super::{ApiCall, Collect, Collected, Operands, Shim, Silence, Subject, Withheld, gh_json};
use crate::config::Rule;
use crate::error::{Fatal, Result};

/// The subject kind a context's state is collected as.
pub(crate) const KIND: &str = "status";

/// The subject a context with no status on the head commit is collected as.
/// Not a state the forge reports, and not a pass: a gate that never ran is
/// not a gate that passed.
const MISSING: &str = "missing";

/// The states a commit status takes, and nothing else is read as one.
const STATES: &[&str] = &["error", "failure", "pending", "success"];

/// The placeholder a context is written with for the pull request's
/// `owner/name`.
pub(crate) const PLACEHOLDER: &str = "{repository}";

/// The largest page the combined-status endpoint hands back.
const PAGE: usize = 100;

/// Which door this invocation merges through.
enum Merge {
    /// `gh pr merge`, with the selector and `--repo` it was given.
    Pull(Operands),
    /// The REST merge call: the pull request's own endpoint, which is the
    /// merge endpoint without its last segment, and the host `--hostname`
    /// named.
    Rest {
        pull: String,
        hostname: Option<String>,
    },
}

/// The commit a merge lands and the repository it lands in.
struct Head {
    sha: String,
    repository: String,
    /// The host to ask, where it is not the one `gh` asks by default.
    hostname: Option<String>,
}

/// Add a `status` subject for each context the table names, where this
/// invocation merges a pull request.
///
/// Asked only where a rule will read the answer, the way the composed merge
/// message is: a forge round trip for a subject nobody judges is a network
/// call made for nothing, and a forge that is down would then refuse a merge
/// nothing checks. Where it IS asked and the forge cannot answer, the answer is
/// exit 2: a status that could not be read is not a status that passed.
pub(super) fn read(
    shim: &Shim,
    name: &str,
    words: &[String],
    checkers: &[&Rule],
    any_applies: bool,
    collected: &mut Collected,
) -> Result<()> {
    if shim.collect != Collect::HeadStatus || shim.contexts.is_empty() {
        return Ok(());
    }
    if !any_applies || checkers.iter().all(|rule| crate::guard::bypassed(&rule.id)) {
        return Ok(());
    }
    // `--help` and `--disable-auto` merge nothing.
    if collected.withheld == Withheld::Everything {
        return Ok(());
    }
    let Some(merge) = merge(shim, name, words)? else {
        return Ok(());
    };
    let head = merge.head(name, &shim.contexts)?;
    let states = statuses(name, &head, &shim.contexts)?;
    for context in &shim.contexts {
        let context = context.replace(PLACEHOLDER, &head.repository);
        let state = states.get(&context).map_or(MISSING, String::as_str);
        eprintln!(
            "{name}: the head commit {} of {} carries {context:?} as {state}.",
            head.sha, head.repository
        );
        collected.subjects.push(Subject {
            kind: KIND,
            value: state.to_owned(),
            added: None,
        });
    }
    Ok(())
}

/// The door this invocation merges through, or `None` for one that merges
/// nothing.
fn merge(shim: &Shim, name: &str, words: &[String]) -> Result<Option<Merge>> {
    if let Some(rest) = shim.api_rest(words) {
        let call = ApiCall::of(&shim.command, &rest).map_err(|unknown| {
            Fatal::new(format!(
                "{name}: `{name} api` was given {unknown:?}, an option this shim does not know \
                 on that verb, so whether the call merges a pull request could not be read. \
                 Nothing was merged"
            ))
        })?;
        if !call.publishes() {
            return Ok(None);
        }
        return Ok(call
            .positional
            .first()
            .and_then(|endpoint| pull_of_merge(endpoint))
            .map(|pull| Merge::Rest {
                pull,
                hostname: call.hostname,
            }));
    }
    let Some((grammar, at)) = shim.grammar_at(words) else {
        return Ok(None);
    };
    if grammar.verb != "pr:merge" {
        return Ok(None);
    }
    let operands = Operands::of(words, grammar, &at).map_err(|flag| {
        Fatal::new(format!(
            "{name}: `{name} pr merge` was given {flag:?}, an option this shim does not know on \
             that verb, so which pull request it merges could not be established and its head \
             commit's statuses were not read. Nothing was merged"
        ))
    })?;
    Ok(Some(Merge::Pull(operands)))
}

/// The pull request's own endpoint where `endpoint` is its REST merge call,
/// `repos/OWNER/REPO/pulls/N/merge` in any spelling `gh api` takes: a whole
/// URL, a leading slash, a query string, and `{owner}`/`{repo}` placeholders,
/// which are left for `gh` to fill exactly as it fills them for the merge.
fn pull_of_merge(endpoint: &str) -> Option<String> {
    let bare = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    let bare = bare.trim_end_matches('/');
    let path = match bare.split_once("://") {
        Some((_, rest)) => rest.split_once('/').map_or("", |(_, rest)| rest),
        None => bare,
    };
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let at = segments.iter().position(|segment| *segment == "repos")?;
    let tail = segments.get(at..)?;
    match tail {
        ["repos", _, _, "pulls", _, "merge"] => bare.strip_suffix("/merge").map(str::to_owned),
        _ => None,
    }
}

impl Merge {
    /// Ask the forge which commit this merge lands, and where.
    fn head(&self, name: &str, contexts: &[String]) -> Result<Head> {
        let unread = |what: &str, silence: &Silence| {
            Fatal::new(format!(
                "{name}: `{name} {what}` could not read the head commit of the pull request this \
                 merges, so whether {} passed on it could not be established. {} Nothing was \
                 merged",
                named(contexts),
                silence.sentence()
            ))
        };
        match self {
            Self::Pull(operands) => {
                let mut view = vec!["pr", "view"];
                view.extend(operands.selectors.first().map(String::as_str));
                if let Some(repo) = operands.repo.as_deref() {
                    view.extend(["-R", repo]);
                }
                view.extend(["--json", "headRefOid,url"]);
                let answer = gh_json(&view).map_err(|silence| unread(&view.join(" "), &silence))?;
                let field = |key: &str| {
                    answer
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.is_empty())
                };
                let (Some(sha), Some((host, repository))) =
                    (field("headRefOid"), field("url").and_then(pull_url))
                else {
                    return Err(unread(
                        &view.join(" "),
                        &Silence::Refused(String::from(
                            "`gh` answered without a head commit or a pull request url",
                        )),
                    ));
                };
                Ok(Head {
                    sha: sha.to_owned(),
                    repository,
                    hostname: (!crate::git::is_github_host(&host)).then_some(host),
                })
            }
            Self::Rest { pull, hostname } => {
                let mut ask = vec!["api"];
                if let Some(host) = hostname.as_deref() {
                    ask.extend(["--hostname", host]);
                }
                ask.push(pull);
                let answer = gh_json(&ask).map_err(|silence| unread(&ask.join(" "), &silence))?;
                let text = |pointer: &str| {
                    answer
                        .pointer(pointer)
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.is_empty())
                };
                let (Some(sha), Some(repository)) =
                    (text("/head/sha"), text("/base/repo/full_name"))
                else {
                    return Err(unread(
                        &ask.join(" "),
                        &Silence::Refused(String::from(
                            "`gh` answered without a head commit or a base repository",
                        )),
                    ));
                };
                Ok(Head {
                    sha: sha.to_owned(),
                    repository: repository.to_owned(),
                    hostname: hostname.clone(),
                })
            }
        }
    }
}

/// The host and `owner/name` of a pull request's web url,
/// `https://HOST/OWNER/NAME/pull/N`.
fn pull_url(url: &str) -> Option<(String, String)> {
    let host = crate::git::host(url)?;
    let path = url.split_once("://")?.1.split_once('/')?.1;
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match segments.as_slice() {
        [owner, repo, "pull", _, ..] => Some((host, format!("{owner}/{repo}"))),
        _ => None,
    }
}

/// The latest state of every context on the head commit, by context.
///
/// The combined status, which the forge already reduces to the latest status
/// per context, so an old `success` under a newer `failure` reads `failure`.
/// Read page by page until the forge's own count is reached, so a context past
/// the first page is not taken for one that is missing.
fn statuses(name: &str, head: &Head, contexts: &[String]) -> Result<BTreeMap<String, String>> {
    let unread = |what: &str, why: &str| {
        Fatal::new(format!(
            "{name}: `{name} {what}` could not read the statuses on the head commit {} of {}, so \
             whether {} passed on it could not be established. {why} Nothing was merged",
            head.sha,
            head.repository,
            named(contexts)
        ))
    };
    let mut states = BTreeMap::new();
    let mut read = 0_usize;
    // The count the first page gave. A later page that counts fewer is a
    // forge that changed its answer mid-read, and must not end the read early.
    let mut expected: Option<usize> = None;
    for page in 1_usize.. {
        let endpoint = format!(
            "repos/{}/commits/{}/status?per_page={PAGE}&page={page}",
            head.repository, head.sha
        );
        let mut ask = vec!["api"];
        if let Some(host) = head.hostname.as_deref() {
            ask.extend(["--hostname", host]);
        }
        ask.push(&endpoint);
        let what = ask.join(" ");
        let answer = gh_json(&ask).map_err(|silence| unread(&what, &silence.sentence()))?;
        let (Some(total), Some(listed)) = (
            answer
                .get("total_count")
                .and_then(serde_json::Value::as_u64),
            answer.get("statuses").and_then(serde_json::Value::as_array),
        ) else {
            return Err(unread(
                &what,
                "The forge answered without a `total_count` and a `statuses` list.",
            ));
        };
        for status in listed {
            let (Some(context), Some(state)) = (
                status.get("context").and_then(serde_json::Value::as_str),
                status.get("state").and_then(serde_json::Value::as_str),
            ) else {
                return Err(unread(
                    &what,
                    "The forge listed a status without a `context` and a `state`.",
                ));
            };
            if !STATES.contains(&state) {
                return Err(unread(
                    &what,
                    &format!(
                        "The forge reported the state {state:?} for {context:?}, which is not one \
                         of {}.",
                        STATES.join(", ")
                    ),
                ));
            }
            states
                .entry(context.to_owned())
                .or_insert_with(|| state.to_owned());
        }
        read += listed.len();
        let total = *expected.get_or_insert_with(|| usize::try_from(total).unwrap_or(usize::MAX));
        if read >= total {
            break;
        }
        if listed.is_empty() {
            return Err(unread(
                &what,
                &format!("The forge counted {total} statuses and listed {read}."),
            ));
        }
    }
    Ok(states)
}

/// The contexts a refusal names, as written.
fn named(contexts: &[String]) -> String {
    contexts
        .iter()
        .map(|context| format!("{context:?}"))
        .collect::<Vec<String>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_merge_endpoint_names_its_pull_request_in_every_spelling() {
        for (endpoint, pull) in [
            (
                "repos/acme/widget/pulls/5/merge",
                "repos/acme/widget/pulls/5",
            ),
            (
                "/repos/acme/widget/pulls/5/merge/",
                "/repos/acme/widget/pulls/5",
            ),
            (
                "repos/{owner}/{repo}/pulls/5/merge?x=1",
                "repos/{owner}/{repo}/pulls/5",
            ),
            (
                "https://api.github.com/repos/acme/widget/pulls/5/merge",
                "https://api.github.com/repos/acme/widget/pulls/5",
            ),
        ] {
            assert_eq!(pull_of_merge(endpoint).as_deref(), Some(pull), "{endpoint}");
        }
        for endpoint in [
            "repos/acme/widget/pulls/5",
            "repos/acme/widget/pulls/5/merge/extra",
            "repos/acme/widget/issues/5/merge",
            "graphql",
        ] {
            assert_eq!(pull_of_merge(endpoint), None, "{endpoint}");
        }
    }

    #[test]
    fn a_pull_request_url_names_its_host_and_repository() {
        // An enterprise host, which the status read is then sent to.
        assert_eq!(
            pull_url("https://forge.example.test/acme/widget/pull/5"),
            Some((
                String::from("forge.example.test"),
                String::from("acme/widget")
            ))
        );
        assert_eq!(pull_url("https://forge.example.test/acme/widget"), None);
    }
}
