# Changelog

Material changes to Skillz Shield are recorded here. Consumers use full commit
pins; release tags identify reviewed milestones and are not moved.

## Unreleased

- Check text files out with LF on every computer, so a Windows clone holds the
  same bytes as the repository. A test checks the rule. No stored file changes,
  and scans still read bytes from the selected Git tree.

- Retain known bundled filenames for NVIDIA coverage exceptions that lack a
  line number. These entries still count as unavailable for line-level review.

- Route vendor baseline changes through checked pull requests. Preserve the
  proposal branch if GitHub denies creation and honor the vendor pause during
  later merge runs.

- Accept NVIDIA's `complete_with_caveats` status when every ledger exception is
  a non-fatal `reference_missing` row and every other coverage gate passes. This
  matches SkillSpector's own definition: a referenced file the package does not
  ship has nothing to inspect. Coverage records the count as
  `reference_caveat_count`. Any other reason, a fatal row, a partial file or a
  limitation still makes the package incomplete. Findings still need review.
- Make located NVIDIA `static_parse_limit` exceptions reviewable. Coverage
  diagnostics now take the parse limit's line from the vendor's parser
  diagnostic and record the allowlisted analyzers it left partial. Review admits
  the gap only when the partial analyzer work matches those analyzers exactly and
  nothing else is incomplete.
- Add line-level `occurrences` review records. A blocked package passes review
  when every located blocker has an unexpired record whose line digest matches
  the scanned line, so reviewed scanner noise survives unrelated edits and is
  voided by any edit to that line. Package records keep working unchanged.
- Add `scripts/propose_occurrence_reviews.py` to draft unsigned records from a
  report for a person to inspect and sign.
- Accept NVIDIA SkillSpector's documented PyPI wheel when its GitHub release is
  published without one, before falling back to an older release. When both
  channels carry the wheel, their SHA-256 digests must match or resolution fails,
  which is a stronger check than either channel alone. Only the exact
  `skillspector-<version>-py3-none-any.whl` filename on `files.pythonhosted.org`
  is accepted.

## v1.1.0 (2026-12-09)

- Add six-hourly vendor sync. It resolves the newest official Cisco Skill
  Scanner and NVIDIA SkillSpector stable releases, proves them with the full
  real-engine gate (now a reusable workflow), and records the verified versions
  in `docs/technology/vendor-baseline.json` on `main`. Releases that cannot be
  adopted yet are reported as held back and open an attention issue.
- Add a mainstream runtime policy: scanner Python moves to the newest minor
  that has been GA for 180 days and that every vendor accepts, site CI tracks
  the newest Node.js LTS line, and uv follows stable releases after a 7-day
  cooldown. The daily technology-freshness workflow proposes these as a PR.
- Move the scanner runtime from Python 3.13 to 3.14 under that policy. One
  `SCANNER_PYTHON` constant now drives resolution, wheel selection and install,
  with a contract test keeping `action.yml` in step.
- Add an update merger that lands Dependabot and automation PRs only when the
  contract, real-engine and site checks pass on the exact head commit. Dependabot
  now proposes daily with a 7-day cooldown (14 days for majors).
- The weekly audit is now a daily report and reads the verified vendor baseline
  as well as the historical evidence snapshot.

- When a vendor's latest stable release has no published, digest-verified wheel
  yet, `resolve` pins the newest of the five preceding stable releases that has
  one, instead of failing every scan. Pre-releases, drafts and malformed tags are
  never selected, and a missing digest or any other provenance failure remains
  fatal. NVIDIA SkillSpector 2.13.9 shipped without its wheel on 2026-12-04,
  which failed every full Skillz scan from then on.
- The fail-closed message now names the internal reason code, such as
  `nvidia-wheel-unavailable`, or only the exception type for anything else.

- Preserve same-line NVIDIA reference-exception occurrence counts for exact
  review records, and handle normalized NVIDIA rules that have several finding
  locations. Missing or changed evidence remains review-blocking.

- Add a separate exact-content, expiring review policy for located scanner
  false positives and fully inspected NVIDIA reference-resolution limitations.
  PRs read approvals only from their base commit; raw scan reports and vendor
  decisions remain unchanged and visible.

- Add bounded whole-ZIP package staging and an operator scan CLI with JSON and
  standalone HTML reports, safe locations and reviewed rule guidance. Drafts
  remain eligible. Public authenticated upload hosting is still pending.

- Locate NVIDIA completeness-gap origins with allowlisted reason codes and known
  staged file/line identities. Missing reference targets and arbitrary ledger
  text remain excluded; incomplete coverage remains blocking.

- Reconcile the unpublished Replit site work with current dependencies and scanner
  fixes while retaining both commit histories. Add page-specific sharing metadata,
  icons, social artwork, sitemap, and a Node 24 Replit preview workflow.
- Keep analytics disabled unless a Shield-specific measurement ID is explicitly
  configured for a production build; do not reuse the Forge property.
- Retain bounded finding file/line diagnostics matched to staged package files.
  Absolute paths, scanner prose, snippets and remote-source locations remain
  excluded. Findings, coverage and failure decisions are unchanged.

- Preserve six additional public NVIDIA v2.12.0 ledger reason codes in sanitized
  coverage diagnostics. Incomplete verdicts, findings, fatal errors, and
  redaction of arbitrary vendor text remain unchanged.

- Add a source-backed technology inventory, read-only weekly release comparison,
  and reviewed update procedure covering npm, runtimes, Actions and scanner pins.
  Keep missing environment evidence and historical scanner observations explicit.

- Update the site to React 19.3, Vite 8, and TypeScript 7 together, with matching
  React types and plugin. Update the pinned uv, artifact, and Pages actions;
  scanner input/output and evidence verdict contracts remain unchanged.

- Retain bounded, allowlisted NVIDIA analyzer counters and ledger reason counts,
  distinguishing complete file coverage from incomplete analysis without exposing
  scanner messages or changing verdicts.

- Split the public Shield companion into separate Overview, Evidence, Engines,
  Integrate, and Guidance pages, each directly addressable on GitHub Pages.
- Bring Forge-style GitHub access and a persisted light, dark, or system-display
  choice into Shield's sticky navigation, including a compact keyboard-safe menu.
- Add compact skill guidance and source links, with Agent Skills best practices,
  provider and project catalogs, and a separately labeled community collection.
  Identify OpenAI's deprecated skills catalog and current plugins destination.
- Add a standalone Vite, React, TypeScript, and Tailwind SPA on GitHub Pages,
  reusing Forge's typefaces and component patterns with an inverted dark palette.
- Publish sanitized security evidence and exact scanner identities separately
  from the current Shield action pin, with explicit incomplete and stale states.
- Separate website builds from scanner verification so frontend-only changes
  do not run the real-engine smoke suite or expand skill scan scope.

## [1.0.2](https://github.com/OKHP3/skillz-shield/releases/tag/v1.0.2) - 2026-09-19

- Rename the project from `skill-security-pipeline` to **Skillz Shield**, with
  repository identity `OKHP3/skillz-shield` and an explicit relationship to
  OverKill Hill's Skillz Forge and MurderBird story.
- Expand the README and add architecture, contribution, security-reporting, and
  agent-operation documentation.
- Add contribution templates, portable text-file settings, private vulnerability
  reporting, and a clearly proposed roadmap for a static web companion.
- Brand the Action, verification workflow, summaries, and outbound user agent as
  Skillz Shield without changing scanner scope or decision rules.

## [1.0.1](https://github.com/OKHP3/skillz-shield/releases/tag/v1.0.1) - 2026-09-19

Commit: `f81a2ba9cda9be52312b7ebbb793a80ac1b41934`.

- Treat NVIDIA-declared input exclusions as incomplete package coverage, even
  when the upstream report describes its narrower analysis as complete.
- Retain sanitized exclusion counts and add regression coverage for excluded
  package content.
- Report count-only progress during large inventories.

## [1.0.0](https://github.com/OKHP3/skillz-shield/releases/tag/v1.0.0) - 2026-09-19

Commit: `66dd153f62bde67235daea34c8d81985f5573561`.

- Introduce the reusable plan, resolve, install, and scan action for Cisco Skill
  Scanner and NVIDIA SkillSpector.
- Select committed skill packages, including family drafts without `SKILL.md`,
  and preserve source bytes in bounded temporary staging.
- Resolve official stable vendors to immutable source, wheel, and dependency
  identities; supervise scanners without executing skill content.
- Normalize findings and completeness separately, bind reports to the selected
  package identity, and produce sanitized evidence.
- Add contract tests and real-engine smoke checks using synthetic fixtures.
