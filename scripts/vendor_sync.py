"""Record which official vendor releases Skillz Shield last verified end to end.

This script never installs or executes vendor code. It reads the pins produced by
the real-engine verification job, re-validates them with the action's own rules,
compares them with the committed baseline, and notes any newer upstream stable
release that could not be adopted yet (for example, a release published without
a verified wheel). The scheduled workflow commits the baseline only after the
verification job in the same run has passed.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from skill_security import vendors  # noqa: E402

BASELINE = ROOT / "docs" / "technology" / "vendor-baseline.json"
NAMES = {"cisco": "Cisco Skill Scanner", "nvidia": "NVIDIA SkillSpector"}


def upstream_latest(api=None) -> dict:
    """Latest stable tag per vendor, or 'unknown' when the lookup fails."""
    api = api or vendors.api
    latest = {}
    for name, repo in vendors.VENDORS.items():
        try:
            release = api(f"repos/{repo}/releases/latest")
            match = vendors.VERSION.fullmatch(release.get("tag_name", ""))
            stable = match and not release.get("draft") and not release.get("prerelease")
            latest[name] = match[1] if stable else "unknown"
        except (ValueError, OSError, KeyError):
            latest[name] = "unknown"
    return latest


def _key(value: str):
    return tuple(int(part) for part in value.split("."))


def build(pins: dict, latest: dict, run_url: str, verified_at: str) -> dict:
    vendors._validate({key: pins[key] for key in ("schema", "engines", "fingerprint")})
    upstream = {}
    for name, engine in pins["engines"].items():
        newest = latest.get(name, "unknown")
        held = newest != "unknown" and _key(newest) > _key(engine["version"])
        upstream[name] = {"latest_stable": newest, "held_back": held}
    return {"schema": 1, "verified_at": verified_at, "verified_by": run_url,
            "engines": pins["engines"], "fingerprint": pins["fingerprint"],
            "upstream": upstream}


def changed(previous: dict | None, current: dict) -> bool:
    if not previous:
        return True
    return (previous.get("fingerprint") != current["fingerprint"]
            or previous.get("upstream") != current["upstream"])


def summary(current: dict | None, previous: dict | None, result: str, run_url: str) -> tuple[str, bool]:
    lines = ["## Skillz Shield vendor sync", ""]
    attention = result != "success" or current is None
    if attention:
        lines += [f"Real-engine verification result: **{result}**. The baseline was not changed.",
                  "Consumer scans keep resolving the newest stable release with a verified wheel at run time; "
                  "if that release is incompatible, scans fail closed until this is fixed.", ""]
    source = current or previous
    if source:
        lines += ["| Engine | Verified | Upstream latest stable | State |", "|---|---|---|---|"]
        for name, engine in source["engines"].items():
            up = source.get("upstream", {}).get(name, {})
            held = up.get("held_back")
            attention = attention or bool(held)
            state = "held back: newest release is not adoptable yet" if held else "current"
            lines.append(f"| {NAMES[name]} | {engine['version']} | {up.get('latest_stable', 'unknown')} | {state} |")
        lines.append("")
    if previous and current and previous.get("fingerprint") != current["fingerprint"]:
        before = {n: e["version"] for n, e in previous["engines"].items()}
        after = {n: e["version"] for n, e in current["engines"].items()}
        moves = [f"{NAMES[n]} {before.get(n, 'none')} -> {after[n]}" for n in after if before.get(n) != after[n]]
        if moves:
            lines += ["Advanced: " + "; ".join(moves) + ".", ""]
    lines.append(f"Run: {run_url}")
    return "\n".join(lines) + "\n", attention


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pins", type=Path, help="pins.json written by the verified resolve step")
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--result", required=True, help="Result of the real-engine verification job")
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    previous = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline.exists() else None
    current = None
    if args.result == "success" and args.pins and args.pins.exists():
        pins = json.loads(args.pins.read_text(encoding="utf-8"))
        stamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        current = build(pins, upstream_latest(), args.run_url, stamp)
    is_changed = current is not None and changed(previous, current)
    if is_changed:
        args.baseline.parent.mkdir(parents=True, exist_ok=True)
        args.baseline.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    text, attention = summary(current, previous, args.result, args.run_url)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "summary.md").write_text(text, encoding="utf-8")
    if current is not None:
        title = "; ".join(f"{NAMES[n]} {e['version']}" for n, e in current["engines"].items())
        (args.output_dir / "commit-title.txt").write_text(f"Verify vendor releases: {title}\n", encoding="utf-8")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write(f"changed={str(is_changed).lower()}\nattention={str(attention).lower()}\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
