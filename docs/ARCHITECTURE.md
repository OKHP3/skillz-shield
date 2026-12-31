# Skillz Shield architecture

Skillz Shield separates a pinned control layer from automatically resolved
scanner releases. The consuming repository owns its triggers and merge policy;
Shield owns package selection, vendor verification, bounded scanning, and
normalized evidence. It does not run the consuming application or publish its
GitHub Pages site. Shield's own static web interface is a separate Vite, React,
TypeScript, and Tailwind build under `site/`.

## Public website and evidence

The website reads a versioned public JSON snapshot rather than accessing Actions
artifacts with browser credentials. `scripts/build_site_evidence.py` finds
completed runs of the Skillz security workflow from the same repository's main
branch, checks artifact identity and hashes, verifies source and coverage
consistency, and publishes only allowlisted aggregate fields. Raw package text,
scanner messages, and individual finding snippets are not website inputs.

The snapshot separates three identities: the latest Shield release, the current
consumer Action pin, and the control and vendor pins used by the historical
full scan. It retains the scan's source revision and date. An unavailable refresh
keeps retained evidence explicitly stale, or shows unavailable if no valid
snapshot exists. A plan-only or cache-skipped run is not a new passing scan.

The Pages workflow builds and validates the SPA independently of the scanner's
verdict. Website-only edits do not run scanner verification. The consumer's
package-only workflow still skips application code.

## Four stages

| Mode | Reads | Writes in the external state directory | Action outputs |
|---|---|---|---|
| `plan` | Committed base/head Git trees | `plan.json` | `scan`, `packages` |
| `resolve` | Official stable vendor releases and their manifests | `pins.json` | `fingerprint`, `week` |
| `install` | Verified pins and vendor dependency locks | Isolated vendor environments, `installed.json` | None |
| `scan` | Plan, pins, installed engines, selected committed packages | `report.json` and a GitHub step summary | `complete`, `decision` |

Call the modes in that order with the same state directory. Skip the latter
three when `plan.outputs.scan` is `false`. The plan records the resolved source
commit; scanning uses that immutable commit rather than changed working files.

| Input | Contract |
|---|---|
| `mode` | Required: `plan`, `resolve`, `install`, or `scan` |
| `root` | Checked-out skill repository; defaults to `.` |
| `state` | Required dedicated directory outside the source checkout |
| `base` | Commit used to select changed packages; an empty or all-zero base selects a full inventory |
| `head` | Commit to inspect; defaults to `HEAD` |
| `full` | Set to the string `true` to select every current skill package |

The input contract is defined in [action.yml](../action.yml). `scan` returns a
nonzero exit for `review-required` or `incomplete`; earlier operational failures
can stop the workflow before a report exists.

## Package selection

Discovery reads Git trees without executing package content. A root family
declares `FAMILY.md`; its direct child directories are package candidates even
when their metadata is unfinished. Reserved application roots do not become
families merely by receiving a `FAMILY.md` file.

Markerless family support directories, such as `references/`, `reviews/`,
`archive/`, and `tests/`, are excluded. A direct `SKILL.md` makes such a directory
a package. Two existing Skillz context workspaces and recognized README-only
migration locators are excluded explicitly. [discovery.py](../skill_security/discovery.py)
is the authoritative list and its tests preserve these boundaries.

Under `.agents/skills/` and `skills/`, a `SKILL.md` marker identifies a package.
The outermost package owns nested example and fixture markers, so they are not
counted as independent skills. A supporting-file edit selects the owning package.
A rename selects the new package and records the old identity as deleted.
Deleted-only changes do not run either scanner.

This layout is designed around the Skillz catalog. A repository using a different
layout needs a reviewed discovery change; arbitrary directories are not silently
treated as skills. Uncommitted and untracked files are never part of scan input.

## Staging and scanner execution

Each engine result includes optional `finding_diagnostics`: relative package
file names and line numbers for accepted rules, plus unavailable and truncation
indicators. The runner snapshots known staged files before invoking the scanner;
locations must match those identities and fall within their line counts. It
never opens scanner-supplied paths. Absolute paths, messages, snippets, unknown
files and transitive-source identities are not published. This additive evidence
does not change finding counts, coverage or verdicts. Missing locations are not
evidence that a finding is false. The public site still consumes only aggregate
allowlisted fields.

NVIDIA results also include `coverage_diagnostics` with the same identity and
line bounds. Records identify the allowlisted ledger reason and its known
bundled source file and line. When the vendor identifies a bundled file but
provides no line, `files_without_lines` records the reason, relative file and
occurrence count. Those occurrences still contribute to `unavailable` and
remain ineligible for line-level review. Reports omit reference targets and
ledger prose.

Selected packages must use portable regular-file paths. Symlinks, submodules,
unsafe paths, oversized files, and packages exceeding resource limits cannot
produce a passing scan. Current staging limits are 10 MiB per file, 64 MiB per
package, and 2,048 files. The code also bounds path size and depth.

The stager copies committed blob bytes into a temporary directory and hashes the
original paths, modes, and content. If `SKILL.md` is absent, it adds a small
compatibility wrapper to this temporary copy and records `metadata_generated`.
The original draft files remain intact and available to both engines.

Cisco runs with lenient metadata loading and strict security policy. Only four
explicit metadata-quality warnings are filtered: invalid name, overly long
description, vague description, and missing license. The exact rule identifiers
live in [cisco.py](../skill_security/cisco.py); security findings are retained.

NVIDIA runs with `--no-llm` and `--fail-on-incomplete`. Optional model analyzers
can be disabled; required static analyzers and coverage evidence must remain
present. Declared exclusions, unsupported report contracts, failed or partial
analysis, and operational gaps remain incomplete evidence. One vendor status is
accepted as complete: `complete_with_caveats`, when every ledger exception is a
non-fatal `reference_missing` row and every other coverage gate passes.
SkillSpector uses that status for a path-like name the package does not ship,
usually a file the skill reads from or writes to the user's project. A file that
isn't in the package has no bytes to inspect, so Shield follows the vendor's
definition. The count is kept as `reference_caveat_count`. Any other reason,
a fatal row, a partly inspected file or a limitation keeps the package incomplete.

NVIDIA evidence includes fixed incomplete-reason codes, ledger exception/fatal
counts, allowlisted ledger reasons, and up to 64 analyzer summaries with validated
counters. Unknown vendor names, statuses, and reasons become `unknown`; paths,
messages and snippets are never copied. Diagnostic fields do not relax any gate.

The supervisor uses a restricted environment, temporary homes, a 180-second
per-engine process timeout, a 16 MiB report limit, and at most four concurrent
package workers by default. It does not execute skill code. Installed scanner
code is trusted to parse untrusted input, so disposable runners and secret-free
execution remain necessary. NVIDIA dependency analysis may contact OSV.

## Vendor identity and change detection

Consumers pin the Shield action to a full commit SHA. Resolution selects official
stable semantic-version releases from Cisco and NVIDIA, records their source
commit, and verifies the published wheel plus `uv.lock` and `pyproject.toml`
digests. Installation uses the vendor lock and checks the installed distribution
version. Required artifacts or contracts that are unavailable cause a visible
failure instead of falling back to an unverified version.

Wheel channels are each vendor's own documented install channel. Cisco publishes
`cisco-ai-skill-scanner` on PyPI. NVIDIA attaches `skillspector-<version>-py3-none-any.whl`
to its GitHub release and names `pypi.org/project/skillspector` in its README.
Shield prefers NVIDIA's GitHub asset and uses the identically named PyPI wheel only
when the asset is missing. When both exist, their SHA-256 digests must match or
resolution fails. Only a PyPI 404 means the wheel is absent; any other PyPI
failure stops resolution rather than skipping the check. If neither channel has a digest-verified wheel, resolution falls
back to the newest of the five preceding stable releases that does.

The action's fingerprint combines vendor identities with a digest of the Shield
control code. It also emits an ISO week bucket. The Skillz consumer uses these to
detect vendor/control changes and refresh vulnerability data weekly. Its hourly
schedule reuses only a terminal full-scan attempt marker, never a cached passing
verdict. A manual run bypasses that scheduled-repeat optimization. See the
[consumer workflow](https://github.com/OKHP3/skillz/blob/main/.github/workflows/skill-security.yml)
for the scheduling and cache logic; these are caller responsibilities.

## Evidence and limits

`plan.json` records selected and removed package identities and inventory size.
`pins.json` records immutable vendor and control identities. `report.json` adds
the source commit, package digests, per-engine findings and coverage, and the
aggregate decision. Raw scanner reports and logs are temporary; only bounded
public rule IDs, normalized severities, safe error codes, and structured coverage
enter the report.

Both engines must complete every selected package for `complete: true`.
Incomplete evidence takes precedence over findings in the aggregate decision.
With complete evidence, high or critical findings produce `review-required`;
otherwise the decision is `pass`. Lower-severity findings remain visible.

## Separate exact-content review policy

`review` mode reads the unchanged `plan.json` and `report.json`. On a pull
request it reads `.github/skill-security-reviews.json` from the **base commit**,
not the proposed head. The consumer must pass the PR base SHA via `base` and
protect the review ledger and workflow from unreviewed changes. On a main-branch
run, it reads the ledger at the scanned commit. The separate `review.json` and
`review_decision` output can be `raw-pass`, `reviewed-limitation`, or
`review-required`. `reviewed-limitation` describes an exact human review; it
does not change the vendor report's `incomplete` or `review-required` decision.

A review record has this shape (all values shown are illustrative):

```json
{"schema":1,"reviews":[{
  "package":"community/example",
  "content_sha256":"<64 lowercase hex characters>",
  "toolchain_fingerprint":"<64 lowercase hex characters>",
  "expires":"2026-11-21",
  "reviewer":"repository owner",
  "rationale":"Specific source-backed explanation of each reviewed scanner limitation.",
  "findings":[{"engine":"cisco","rule_id":"EXAMPLE_RULE","severity":"critical","file":"scripts/example.py","line":90}],
  "coverage_gaps":[{"engine":"nvidia","reason_code":"reference_missing","file":"SKILL.md","line":23,"occurrences":1}]
}]}
```

The ledger may also hold `occurrences`: line-level records for repeated,
reviewed scanner noise, such as a rule that matches ordinary words. Each one
covers one located blocker on one exact line of text, so an edit anywhere else
in the package keeps it, and an edit to that line voids it. A blocked package
passes review when either a package record matches it exactly or every located
blocker has an occurrence record:

```json
{"schema":1,"reviews":[],"occurrences":[
 {"kind":"finding","package":"community/example","engine":"nvidia","rule_id":"YR1","severity":"high",
  "file":"SKILL.md","line":105,"line_sha256":"<sha256 of the line without its line ending>",
  "expires":"2026-11-21","reviewer":"repository owner","rationale":"The word 'silently' in a usage rule, not malware."},
 {"kind":"coverage_gap","package":"community/example","engine":"nvidia","reason_code":"static_parse_limit",
  "file":"references/flowcharts.md","line":369,"line_sha256":"<sha256>",
  "expires":"2026-11-21","reviewer":"repository owner","rationale":"Bounded parser stopped at a Mermaid arrow."}
]}
```

The line digest is checked against the **scanned** commit, while the ledger is
still read from the base commit. An occurrence record does not bind the vendor
fingerprint: the same rule on the same unchanged line after a scanner upgrade is
the same evidence. `scripts/propose_occurrence_reviews.py` drafts records from
a report with an empty `reviewer`, which the policy rejects until a person signs.

NVIDIA `static_parse_limit` exceptions are reviewable when located. The vendor's
bounded parser could not resolve one expression, so its named static pattern
analyzers are left partial on that file. Such a package passes review only when
the partial analyzer work equals, analyzer by analyzer, what the located parse
limits name, the partly inspected files are no more than the parse limits, and
no file is uninspected, excluded, skipped, failed or unaccounted.

The reviewer must inspect the source, not just copy the report. The action
matches all located high/critical findings and all located NVIDIA
`reference_missing` and `static_parse_limit` exceptions exactly, including a
sanitized occurrence count when multiple exceptions share one line. A changed
package digest, vendor fingerprint, rule, severity, file, line, new finding,
expired record, unlocated finding, truncated diagnostics, failed analyzer,
uninspected file, other completeness reason, or missing review leaves the
policy check failing. Expiry is at most 90 days from the run. Raw reports and
scanner steps remain visible; review records must never be presented as a
general security clearance.

This measures the requested static checks at one revision with one recorded
toolchain. It does not establish runtime behavior, exhaustive vulnerability
coverage, skill quality, or a safety certification. A smoke fixture that passes
validates a bounded integration case, not the complete Skillz inventory.
