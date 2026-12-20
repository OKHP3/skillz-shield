"""Merge Dependabot and automation update PRs only after full validation.

A PR qualifies when its head branch starts with dependabot/ or automation/, it
comes from this repository, it is not a draft and it carries neither `hold` nor
`update-blocked` (a person removes that label after fixing the failure).
It merges only when the contract, real-engine and site build checks have all
succeeded on its exact head commit and no other check failed. Missing checks
are requested (PRs from bots do not always trigger them); failures are labeled
`update-blocked` once and left for a person. Requires the gh CLI and GH_TOKEN.
"""
import json
import os
import subprocess
import sys

REQUIRED = ("contracts", "live-engines", "build")
PREFIXES = ("dependabot/", "automation/")
WORKFLOW_FOR = {"contracts": "verify.yml", "live-engines": "verify.yml", "build": "site.yml"}
BAD = {"failure", "cancelled", "timed_out", "action_required", "startup_failure", "stale"}


def gh(*args: str, capture: bool = True) -> str:
    result = subprocess.run(["gh", *args], check=True, text=True, capture_output=capture)
    return result.stdout if capture else ""


def api(path: str):
    return json.loads(gh("api", "-H", "Accept: application/vnd.github+json", path))


def checks(repo: str, sha: str) -> dict:
    """Latest conclusion per required check name (suffix match covers reusable-workflow names)."""
    runs = api(f"repos/{repo}/commits/{sha}/check-runs?per_page=100")["check_runs"]
    state = {"pending": False, "failed": [], "required": {}}
    for run in sorted(runs, key=lambda r: r.get("started_at") or ""):
        name = run["name"].rsplit(" / ", 1)[-1]
        if run["status"] != "completed":
            state["pending"] = True
        elif run["conclusion"] in BAD:
            state["failed"].append(run["name"])
        if name in REQUIRED:
            state["required"][name] = run["conclusion"] if run["status"] == "completed" else "pending"
    # A later successful re-run supersedes an earlier failure of the same check.
    state["failed"] = [f for f in state["failed"] if state["required"].get(f.rsplit(" / ", 1)[-1]) != "success"]
    return state


def decide(pr: dict, state: dict) -> str:
    labels = {label["name"] for label in pr.get("labels", [])}
    if (pr.get("head", {}).get("ref", "").startswith("automation/vendor-sync-")
            and os.environ.get("VENDOR_SYNC_AUTOMERGE") == "false"):
        return "skip"
    if pr.get("draft") or labels & {"hold", "update-blocked"}:
        # update-blocked stays a stop until a person removes the label.
        return "skip"
    if state["failed"]:
        return "blocked"
    if state["pending"]:
        return "wait"
    if all(state["required"].get(name) == "success" for name in REQUIRED):
        return "merge"
    return "request"


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    merged = 0
    for pr in api(f"repos/{repo}/pulls?state=open&per_page=50"):
        head = pr["head"]
        if head["repo"] is None or head["repo"]["full_name"] != repo or not head["ref"].startswith(PREFIXES):
            continue
        state = checks(repo, head["sha"])
        action = decide(pr, state)
        print(f"#{pr['number']} {head['ref']}: {action} {state['required']}")
        if action == "merge":
            try:
                gh("pr", "merge", str(pr["number"]), "--squash", "--delete-branch", "--match-head-commit", head["sha"])
                merged += 1
            except subprocess.CalledProcessError as error:
                reason = error.stderr.strip()[:200]
                if "workflow" in reason:
                    print(f"::warning::#{pr['number']} changes workflow files; add secret AUTOMATION_TOKEN so it can merge.")
                print(f"#{pr['number']} not mergeable yet: {reason}")
        elif action == "request":
            for workflow in sorted({WORKFLOW_FOR[n] for n in REQUIRED if state["required"].get(n) != "success"}):
                gh("workflow", "run", workflow, "--ref", head["ref"])
        elif action == "blocked" and "update-blocked" not in {l["name"] for l in pr.get("labels", [])}:
            gh("label", "create", "update-blocked", "--color", "B60205", "--force",
               "--description", "Automated update failed validation; needs a person")
            gh("pr", "edit", str(pr["number"]), "--add-label", "update-blocked")
            gh("pr", "comment", str(pr["number"]), "--body",
               "Validation failed on this exact commit (" + ", ".join(state["failed"]) + "). "
               "The update merger will not land it. Fix, close, or add `hold`.")
    if merged:
        # Merges made with the workflow token do not trigger push workflows.
        gh("workflow", "run", "verify.yml", "--ref", "main")
    print(f"Merged {merged} validated update PR(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
