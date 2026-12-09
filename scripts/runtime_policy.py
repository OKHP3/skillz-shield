"""Keep Shield's runtimes on the newest mainstream, supported release.

Mainstream means stable and settled, not bleeding edge:

* Python (scanner): the newest 3.x minor that has been generally available for
  at least 180 days AND is accepted by every vendor's declared requires-python.
* Node.js (site CI): the newest patch of the newest LTS line (never "Current"),
  at least 7 days old.
* uv (scanner installer): the newest stable release at least 7 days old.

This script reads public release metadata only. It never installs or executes
anything. With --apply it edits the declarations in place so a pull request can
carry the change through the same contract, real-engine and site checks as any
other update. Nothing here merges or bypasses those checks.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import tomllib
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
PYTHON_SETTLE = timedelta(days=180)
PATCH_COOLDOWN = timedelta(days=7)
HOSTS = {"www.python.org", "nodejs.org", "api.github.com", "raw.githubusercontent.com"}
VENDORS = {"cisco": "cisco-ai-defense/skill-scanner", "nvidia": "NVIDIA/SkillSpector"}
STABLE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")


def fetch(url: str) -> bytes:
    if urlparse(url).hostname not in HOSTS or not url.startswith("https://"):
        raise ValueError("untrusted-metadata-host")
    headers = {"User-Agent": "OKHP3-skillz-shield-runtime-policy"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    with urlopen(Request(url, headers=headers), timeout=30) as response:
        data = response.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("metadata-size-limit")
    return data


def _date(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def allows(spec: str, minor: tuple[int, int]) -> bool:
    """Evaluate a requires-python specifier for an X.Y minor line (any patch)."""
    for clause in filter(None, (c.strip() for c in spec.split(","))):
        match = re.fullmatch(r"(>=|<=|>|<|==|!=|~=)\s*(\d+)\.(\d+)(?:\.(\d+))?(\.\*)?", clause)
        if not match:
            raise ValueError("unsupported-requires-python")
        op, bound = match[1], (int(match[2]), int(match[3]))
        ok = {">=": minor >= bound, "<": minor < bound, "<=": minor <= bound, ">": minor > bound,
              "==": minor == bound, "!=": minor != bound, "~=": minor >= bound}[op]
        if not ok:
            return False
    return True


def python_target(releases: list, specs: list[str], now: datetime) -> str:
    settled = set()
    for release in releases:
        match = re.fullmatch(r"Python (3)\.(\d+)\.0", release.get("name", ""))
        if match and not release.get("pre_release") and now - _date(release["release_date"]) >= PYTHON_SETTLE:
            settled.add((3, int(match[2])))
    eligible = [m for m in settled if all(allows(s, m) for s in specs)]
    if not eligible:
        raise ValueError("no-mainstream-python")
    best = max(eligible)
    return f"{best[0]}.{best[1]}"


def node_target(index: list, now: datetime) -> str:
    lts_majors = {int(STABLE.fullmatch(n["version"])[1]) for n in index
                  if n.get("lts") and STABLE.fullmatch(n["version"])}
    major = max(lts_majors)
    candidates = [n for n in index if STABLE.fullmatch(n["version"])
                  and int(STABLE.fullmatch(n["version"])[1]) == major and n.get("lts")
                  and now - _date(n["date"]) >= PATCH_COOLDOWN]
    best = max(candidates, key=lambda n: tuple(map(int, STABLE.fullmatch(n["version"]).groups())))
    return best["version"].removeprefix("v")


def uv_target(releases: list, now: datetime) -> str:
    stable = [r for r in releases if STABLE.fullmatch(r.get("tag_name", "")) and not r.get("draft")
              and not r.get("prerelease") and now - _date(r["published_at"]) >= PATCH_COOLDOWN]
    best = max(stable, key=lambda r: tuple(map(int, STABLE.fullmatch(r["tag_name"]).groups())))
    return best["tag_name"].removeprefix("v")


def vendor_specs() -> list[str]:
    baseline = ROOT / "docs/technology/vendor-baseline.json"
    refs = {}
    if baseline.exists():
        refs = {n: e["source_sha"] for n, e in json.loads(baseline.read_text())["engines"].items()}
    specs = []
    for name, repo in VENDORS.items():
        ref = refs.get(name) or json.loads(fetch(f"https://api.github.com/repos/{repo}/releases/latest"))["tag_name"]
        project = tomllib.loads(fetch(f"https://raw.githubusercontent.com/{repo}/{ref}/pyproject.toml").decode())
        specs.append(project["project"]["requires-python"])
    return specs


DECLARATIONS = {
    "python": [("action.yml", r"(python-version: ')(\d+\.\d+)(')"),
               ("skill_security/vendors.py", r'(SCANNER_PYTHON = ")(\d+\.\d+)(")')],
    "node": [(".github/workflows/site.yml", r"(node-version: ')(\d+\.\d+\.\d+)(')")],
    "uv": [("action.yml", r"(version: ')(\d+\.\d+\.\d+)('\n\s+enable-cache)")],
}


def current(root: Path = ROOT) -> dict:
    found = {}
    for key, places in DECLARATIONS.items():
        values = {re.search(pattern, (root / path).read_text())[2] for path, pattern in places}
        if len(values) != 1:
            raise ValueError(f"inconsistent-{key}-declarations")
        found[key] = values.pop()
    return found


def apply(targets: dict, root: Path = ROOT) -> list[str]:
    edited = []
    for key, places in DECLARATIONS.items():
        for path, pattern in places:
            file = root / path
            text = file.read_text()
            updated = re.sub(pattern, lambda m: m[1] + targets[key] + m[3], text, count=1)
            if updated != text:
                file.write_text(updated)
                edited.append(path)
    return sorted(set(edited))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    targets = {
        "python": python_target(json.loads(fetch("https://www.python.org/api/v2/downloads/release/?is_published=true")), vendor_specs(), now),
        "node": node_target(json.loads(fetch("https://nodejs.org/dist/index.json")), now),
        "uv": uv_target(json.loads(fetch("https://api.github.com/repos/astral-sh/uv/releases?per_page=30")), now),
    }
    before = current()
    edited = apply(targets) if args.apply else []
    labels = {"python": "Python (scanner minor)", "node": "Node.js LTS (site CI)", "uv": "uv (scanner installer)"}
    lines = ["## Runtime policy: newest mainstream supported release", "",
             "| Runtime | In place | Mainstream target | State |", "|---|---|---|---|"]
    for key, label in labels.items():
        state = "current" if before[key] == targets[key] else ("updated" if args.apply else "update available")
        lines.append(f"| {label} | {before[key]} | {targets[key]} | {state} |")
    text = "\n".join(lines) + "\n"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "runtime-policy.md").write_text(text, encoding="utf-8")
    (args.output_dir / "runtime-policy.json").write_text(json.dumps({"checkedAt": now.isoformat(), "current": before, "targets": targets, "edited": edited}, indent=2) + "\n", encoding="utf-8")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write(f"changed={str(bool(edited)).lower()}\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
