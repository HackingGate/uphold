# uphold

What an agent session here needs before it starts. Every session loads this
file, so it stays short: [CONTRIBUTING.md](CONTRIBUTING.md) says how records,
the engine and a release work, and [docs/REFERENCE.md](docs/REFERENCE.md)
states the behavior.

- **Reviewing a change:** read [REVIEW.md](REVIEW.md) first. It is the compiled
  review tier, the judgment no rule decides, and it is read for a review only.
- **This repository is public.** Name no private organization, repository or
  machine in a commit, a branch, a pull request or an issue. Without the
  machine's owner list the name guards miss a private organization named on
  its own.
- **A generated file is never edited.** `REVIEW.md`, `QUICK_REFERENCE.md`,
  `name-index.json` and `review-controls.json` come from the records and
  `policy/upheld.toml`, and a hook refuses a stale one. After changing either,
  run:

  ```sh
  uv run --no-project scripts/build_reference.py
  uv run --no-project uphold_check.py --review --emit
  ```

- **A release is cut by its two scripts**, in the order CONTRIBUTING.md gives.
  Never type a tag or edit a version by hand.
- **Release cadence:** batch non-urgent rules and fixes into periodic releases
  (biweekly or monthly) rather than cutting a new version for every few commits.
  Do not fan out pin-bump pull requests across consumer repositories just
  because a release exists; consumers bump their pin only when they need a
  specific rule or fix.
