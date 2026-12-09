#!/usr/bin/env python3
"""Draft occurrence review records for a human to inspect and sign.

Reads a Shield ``report.json`` and the scanned repository, and prints one
occurrence record per located blocker whose rule or reason the operator names.
Every record is a draft: its ``reviewer`` is empty, so the review policy rejects
it until a person reads each flagged line, writes a rationale, and signs it.

    python scripts/propose_occurrence_reviews.py --report report.json --root ../skillz \
        --rule nvidia:YR1 --reason static_parse_limit --rationale-file rationales.json

``rationales.json`` maps a rule ID or reason code to the reviewer's explanation.
Nothing here reads report-owned paths outside the repository, runs package code,
or contacts a network service.
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from skill_security import review, staging  # noqa: E402


def line_bytes(root, commit, package, file, line):
    path = f"{package}/{file}"
    if any(part in {"", ".", ".."} for part in path.split("/")):
        return None
    try:
        lines = staging.git(root, "show", f"{commit}:{path}").split(b"\n")
    except ValueError:
        return None
    return lines[line - 1].rstrip(b"\r") if 1 <= line <= len(lines) else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True, help="Repository the report scanned")
    parser.add_argument("--rule", action="append", default=[], help="engine:RULE_ID to draft (repeatable)")
    parser.add_argument("--reason", action="append", default=[], help="NVIDIA coverage reason to draft (repeatable)")
    parser.add_argument("--rationale-file", type=Path, help="JSON map of rule ID or reason to rationale")
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    rationales = json.loads(args.rationale_file.read_text(encoding="utf-8")) if args.rationale_file else {}
    rules = {tuple(item.split(":", 1)) for item in args.rule}
    reasons = set(args.reason) & review._REVIEWABLE_NVIDIA_REASONS
    expires = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=min(args.days, 90))).isoformat()
    drafts, skipped = [], 0
    for package in report.get("packages", []):
        name = package["package"]
        for engine in package.get("engines", []):
            findings = review._finding_rows(engine) or {}
            coverage = review._coverage_rows(engine) or {}
            rows = [("finding", e, rule, sev, file, line) for (e, rule, sev, file, line) in findings
                    if (e, rule) in rules]
            rows += [("coverage_gap", e, reason, None, file, line) for (e, reason, file, line) in coverage
                     if reason in reasons]
            for kind, eng, label, severity, file, line in rows:
                text = line_bytes(args.root, report["source_commit"], name, file, line)
                if text is None:
                    skipped += 1
                    continue
                record = {"kind": kind, "package": name, "engine": eng, "file": file, "line": line,
                          "line_sha256": hashlib.sha256(text).hexdigest(), "expires": expires,
                          "reviewer": "", "rationale": rationales.get(label, "")}
                record.update({"rule_id": label, "severity": severity} if kind == "finding" else {"reason_code": label})
                drafts.append(record)
    json.dump({"occurrences": drafts}, sys.stdout, indent=2)
    print(f"\n{len(drafts)} drafts, {skipped} skipped (line unreadable)", file=sys.stderr)


if __name__ == "__main__":
    main()
