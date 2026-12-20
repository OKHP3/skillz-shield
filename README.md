# Skillz Shield

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Skillz%20Shield-orange?logo=github)](https://github.com/marketplace/actions/skillz-shield)
[![Latest release](https://img.shields.io/github/v/release/OKHP3/skillz-shield?label=release)](https://github.com/OKHP3/skillz-shield/releases/latest)
[![Verify Skillz Shield](https://github.com/OKHP3/skillz-shield/actions/workflows/verify.yml/badge.svg)](https://github.com/OKHP3/skillz-shield/actions/workflows/verify.yml)
[![Vendor sync](https://github.com/OKHP3/skillz-shield/actions/workflows/vendor-sync.yml/badge.svg)](https://github.com/OKHP3/skillz-shield/actions/workflows/vendor-sync.yml)

**Security evidence for Agent Skills. A protective companion to Skillz Forge.**

**[Install from GitHub Marketplace →](https://github.com/marketplace/actions/skillz-shield)** · [Quick start](#use-in-a-skill-repository) · [Live evidence](https://okhp3.github.io/skillz-shield/)

Skillz Shield is the [OverKill Hill](https://overkillhill.com/) integration that
checks committed skill packages with [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner)
and [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector). It gives maintainers
reviewable findings and makes missing analysis visible before they rely on a skill.

- **Two independent engines, one verdict.** Cisco and NVIDIA analyze every changed
  skill package; one `pass`, `review-required` or `incomplete` decision comes back.
- **Pinned on every run.** Each scan locks the newest official releases to immutable
  source commits, SHA-256-verified wheels and vendor dependency locks.
- **Current without babysitting.** New scanner releases are verified with the real
  engines within 6 hours; runtimes track the newest mainstream supported releases.
- **Honest about gaps.** Anything that couldn't be fully analyzed stays `incomplete`,
  never quietly green. No secrets, no model keys, and no submitted code executed.

Its guiding phrase comes from [The MurderBird: What the Water Kept](https://overkillhill.com/writings/murderbird/):
**“Find what doesn’t hold.”** [Skillz Forge](https://overkillhill.com/projects/skillz/)
makes reusable capabilities discoverable; Shield examines their security risks.

Visit [Skillz Shield](https://okhp3.github.io/skillz-shield/) for the public
interface, scanner identities, security evidence, and installation guidance.
The Vite, React, TypeScript, and Tailwind SPA is hosted on GitHub Pages. It reuses
Forge's typography and visual language with an inverted, dark espresso palette.

The reusable GitHub Action runs independently of both websites. The repository
is `OKHP3/skillz-shield`, formerly `skill-security-pipeline`. Scanning takes place
in GitHub Actions; the browser displays public evidence and never receives
scanner credentials or executes submitted skills.

## What gets checked

- Changed, committed skill packages and their supporting files. A change to a
  package reference, fixture, or script selects that package.
- Draft packages in declared skill families, even without a finished `SKILL.md`,
  name, description, or license. Metadata completeness is not an admission gate.
- Project support skills under `.agents/skills/` and exported skills under
  `skills/`, identified by their `SKILL.md` markers.

Application-only changes produce an empty plan and skip vendor installation and
scanning. Family administration, recognized migration locators, and unrelated
archives are outside the inventory. Removed packages need no scan. The exact
layout and exclusions are documented in [Architecture](docs/ARCHITECTURE.md).

Neither scanner executes submitted skill instructions, scripts, installers, or
dependencies. Both use static security analysis without model credentials.
NVIDIA's dependency analysis can contact OSV. This is not a skill quality,
usefulness, or maturity evaluation; NVIDIA SkillEvaluator is not included.

## Use in a skill repository

Run on a disposable Ubuntu x86_64 GitHub-hosted runner with read-only permissions.
Keep scan state outside the source checkout and do not pass secrets to the scan.
The example uses the `v1.1.0` tag for readability. For supply-chain hardening,
replace each `@v1.1.0` with the full commit SHA shown on the
[release page](https://github.com/OKHP3/skillz-shield/releases/tag/v1.1.0); release
tags are never moved.

```yaml
name: Skillz Shield
on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  skills:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Select skill packages
        id: plan
        uses: OKHP3/skillz-shield@v1.1.0
        with:
          mode: plan
          state: ${{ runner.temp }}/skillz-shield-state
          base: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event_name == 'push' && github.event.before || '' }}
          full: ${{ github.event_name == 'workflow_dispatch' }}

      - name: Resolve current stable scanner releases
        if: steps.plan.outputs.scan == 'true'
        uses: OKHP3/skillz-shield@v1.1.0
        env:
          GH_TOKEN: ${{ github.token }}
        with:
          mode: resolve
          state: ${{ runner.temp }}/skillz-shield-state

      - name: Install verified scanner environments
        if: steps.plan.outputs.scan == 'true'
        uses: OKHP3/skillz-shield@v1.1.0
        with:
          mode: install
          state: ${{ runner.temp }}/skillz-shield-state

      - name: Scan the selected skills
        if: steps.plan.outputs.scan == 'true'
        uses: OKHP3/skillz-shield@v1.1.0
        with:
          mode: scan
          state: ${{ runner.temp }}/skillz-shield-state

      - name: Keep sanitized evidence
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: skillz-shield-evidence
          path: |
            ${{ runner.temp }}/skillz-shield-state/plan.json
            ${{ runner.temp }}/skillz-shield-state/pins.json
            ${{ runner.temp }}/skillz-shield-state/report.json
          if-no-files-found: ignore
          retention-days: 14
```

For automatic vendor-change rescans and weekly vulnerability-data refreshes, use
the [Skillz consumer workflow](https://github.com/OKHP3/skillz/blob/main/.github/workflows/skill-security.yml)
as the complete integration example. The action itself does not schedule jobs or
change repository protection settings. If Actions are restricted, allow Shield
and the pinned actions used by its [action definition](action.yml) and your caller.

## Scan a whole ZIP package

The operator CLI can scan a skill ZIP with its supporting files and produce
downloadable JSON and standalone HTML results, including available file/line
evidence and reviewed remediation guidance. See [Whole-package scanning](docs/PACKAGE-SUBMISSION.md).
The public Pages site does not yet accept uploads; public job hosting remains a
separate deployment requirement.

## Read the result

| Decision | Meaning |
|---|---|
| `pass` | Both engines completed the requested static analysis with no high or critical findings. Lower-severity findings may still be present. |
| `review-required` | Both engines completed, and at least one high or critical finding needs review. |
| `incomplete` | At least one package could not be fully analyzed. Findings already obtained remain visible. |

`review-required` and `incomplete` produce a failing scan step. A failed resolution
or installation may stop before a report exists; that is not a passing scan.
Whether a failing job blocks merging is the consuming repository's decision.

The optional `review` action mode is a **separate** exact-content merge-policy
check for manually reviewed scanner limitations. It never edits `report.json`,
changes vendor severities, or reports a scan pass. On pull requests it reads
`.github/skill-security-reviews.json` from the PR's **base commit**, so the PR
cannot approve itself. Each record expires within 90 days and binds the exact
package SHA-256, vendor fingerprint, located high/critical findings, and
located NVIDIA `reference_missing` and `static_parse_limit` exceptions. A parse
limit is reviewable only when it alone explains every partly inspected file and
partial analyzer. Line-level `occurrences` records review one located blocker on
one exact line, for repeated scanner noise, and stay valid until that line
changes or the record expires. No other analysis gap can receive this outcome. Protect changes
to the review ledger and the consuming workflow through repository review
policy. See [architecture](docs/ARCHITECTURE.md) for the record format and
fail-closed conditions.

Reports identify the source commit, package content digest, scanner versions and
immutable artifacts, public rule IDs, severities, and coverage. They omit raw
skill snippets and scanner diagnostics. **No result certifies that a skill is
safe, useful, mature, or ready for production.**

## How updates arrive

Shield keeps itself current on three tracks, all automatic and all gated by the
real engines. Nothing merges on a version number alone.

| Track | Cadence | What happens |
|---|---|---|
| Cisco and NVIDIA scanners | Every 6 hours ([vendor-sync](.github/workflows/vendor-sync.yml)) | Resolves the newest official stable releases, runs the real-engine gate and proposes a [baseline](docs/technology/vendor-baseline.json) PR. An issue flags releases held back for missing verified wheels. |
| Python, Node.js LTS and uv | Daily ([technology-freshness](.github/workflows/technology-freshness.yml)) | Moves each runtime to the newest mainstream supported release: a Python minor at least 180 days GA that every vendor accepts, the newest Node.js LTS line, and uv after a 7-day cooldown. The change opens as a PR. |
| npm packages and pinned Actions | Daily (Dependabot, 7-day cooldown, 14 for majors) | Grouped compatible updates and separate majors open as PRs. |

The [update merger](.github/workflows/update-merger.yml) lands Dependabot and
automation PRs only after the contract suite, the real-engine smoke and the site
build have all passed on the PR's exact head commit. Failures are labeled
`update-blocked` and left for a person; the `hold` label keeps any PR out.

Vendor sync keeps one proposal per committed baseline. If GitHub denies PR
creation, review the retained `automation/vendor-sync-*` branch and open its PR
against `main`. The update merger requests missing checks. Verify the exact head
before merging. Set `VENDOR_SYNC_AUTOMERGE=false` to create drafts and pause
automatic merging of existing vendor proposals.

On each real scan the action still resolves the newest adoptable stable releases
to immutable source commits, SHA-256-verified wheels, and vendor dependency
locks, so a new scanner release reaches consumers on their next run, usually
before the baseline even records it. There is no vendor fork or copied rule
collection to synchronize. The Skillz consumer follows verified Shield commits
on its own schedule and polls hourly, rescanning when the toolchain fingerprint
changes. See the [technology inventory and update plan](docs/TECHNOLOGY-STACK.md)
for every declared technology and its current comparison.

## Repository guide

| Path | Purpose |
|---|---|
| [action.yml](action.yml) | Reusable action inputs, outputs, and runtime setup |
| [entrypoint.py](entrypoint.py) | Four-stage command interface: plan, resolve, install, scan |
| [skill_security/](skill_security/) | Inventory, staging, vendor resolution, report adapters, and process supervision |
| [tests/](tests/) | Contract tests and inert live-scanner smoke fixtures |
| [site/](site/) | Standalone Vite, React, TypeScript, and Tailwind public interface |
| [scripts/](scripts/) | Public evidence snapshots, vendor baseline recording, runtime policy, update merger |
| [.github/workflows/verify.yml](.github/workflows/verify.yml) | Adapter verification and real-engine smoke checks |
| [.github/workflows/vendor-sync.yml](.github/workflows/vendor-sync.yml) | Six-hourly scanner release verification and baseline recording |
| [Architecture](docs/ARCHITECTURE.md) | Scope rules, trust boundaries, action contract, and report flow |
| [Roadmap](docs/ROADMAP.md) | Web companion scope and follow-up opportunities |
| [Contributing](CONTRIBUTING.md) | Development and validation commands |
| [Security policy](SECURITY.md) | Private vulnerability reporting and operating boundaries |
| [Changelog](CHANGELOG.md) | Released changes and the project rename |
| [AGENTS.md](AGENTS.md) | Instructions for agents working in this repository |

## License and upstream attribution

Shield's integration code is [MIT licensed](LICENSE), copyright OKHP3. Cisco
Skill Scanner and NVIDIA SkillSpector are separate upstream projects, each under
its own Apache-2.0 license: [Cisco license](https://github.com/cisco-ai-defense/skill-scanner/blob/main/LICENSE)
and [NVIDIA license](https://github.com/NVIDIA/SkillSpector/blob/main/LICENSE).
Their dependencies retain their respective licenses. This repository does not
relicense upstream code or imply vendor endorsement.
