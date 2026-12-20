"""Submit the generated vendor baseline for checked integration."""
import os
from pathlib import Path
import subprocess


BASELINE = "docs/technology/vendor-baseline.json"
PREFIX = "automation/vendor-sync-"


def call(*args: str) -> str:
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def propose(base: str, title: str, summary: str) -> bool:
    # The previous baseline stays stable across reruns and unrelated main commits.
    # One outstanding proposal owns its replacement, even after a denied PR request.
    branch = PREFIX + call("git", "rev-parse", f"{base}:{BASELINE}")
    ref = "refs/heads/" + branch
    state = call("gh", "pr", "list", "--state", "all", "--head", branch,
                 "--limit", "1", "--json", "state", "--jq", ".[0].state // empty")
    if state == "OPEN":
        print(f"Existing proposal on {branch}. Preserving its head and review state.")
        return False
    refs = call("git", "ls-remote", "--heads", "origin", "refs/heads/main", ref)
    if state or refs != base + "\trefs/heads/main":
        raise SystemExit(f"Check main and the prior proposal for {branch} before continuing.")

    call("git", "switch", "-c", branch, base)
    call("git", "commit", "--only", "-m", title, "--", BASELINE)
    call("git", "push", "origin", "HEAD:" + ref)
    print(f"Proposed baseline on {branch}. If creation fails, review this branch for a PR to main.")
    draft = ["--draft"] if os.environ.get("VENDOR_SYNC_AUTOMERGE") == "false" else []
    print(call("gh", "pr", "create", "--base", "main", "--head", branch,
               "--title", title, "--body-file", summary, *draft))
    # Baseline-only changes are outside the normal PR path filters.
    for workflow in ("verify.yml", "site.yml"):
        call("gh", "workflow", "run", workflow, "--ref", branch)
    return True


if __name__ == "__main__":
    out = Path(os.environ["OUT"])
    title = (out / "commit-title.txt").read_text(encoding="utf-8").strip()
    if propose(os.environ["GITHUB_SHA"], title, str(out / "summary.md")):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print("created=true", file=output)
