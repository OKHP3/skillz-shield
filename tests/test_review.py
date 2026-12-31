"""Review policy must match every blocker without changing scanner evidence."""
import copy
import datetime as dt
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import entrypoint
from skill_security.review import evaluate


class ExactReviewTests(unittest.TestCase):
    def setUp(self):
        self.today = dt.date(2026, 10, 22)
        cisco = {
            "engine": "cisco", "status": "findings", "errors": [],
            "findings": [{"rule_id": "YARA_sql_injection_generic", "severity": "critical"}],
            "finding_diagnostics": {"locations": [{"rule_id": "YARA_sql_injection_generic",
                                                   "severity": "critical", "file": "scripts/reconcile.py", "line": 90}],
                                    "unavailable": 0},
        }
        nvidia = {
            "engine": "nvidia", "status": "incomplete", "errors": ["analysis_incomplete"],
            "findings": [], "finding_diagnostics": {"locations": [], "unavailable": 0},
            "coverage": {"complete": False, "execution_successful": True, "coverage_percent": 100.0,
                         "total_components": 3, "scanned_components": 3,
                         "fully_inspected_files": 3,
                         "partially_inspected_files": 0, "entirely_uninspected_files": 0,
                         "ledger_fatal_count": 0, "exclusion_count": 0, "limitation_count": 0,
                         "ledger_exception_count": 1, "ledger_reason_counts": {"reference_missing": 1},
                         "incomplete_reasons": ["ledger_exceptions", "vendor_declared_incomplete"],
                         "analyzer_details_truncated": False,
                         "analyzer_details": [{"status": "completed", "partial": 0, "skipped": 0,
                                               "failed": 0, "unaccounted": 0}]},
            "coverage_diagnostics": {"locations": [{"reason_code": "reference_missing",
                                                    "file": "SKILL.md", "line": 23, "occurrences": 1}],
                                     "unavailable": 0, "truncated": False},
        }
        self.report = {
            "decision": "incomplete", "complete": False, "expected_packages": 1,
            "high_or_critical_findings": 1,
            "toolchain": {"fingerprint": "a" * 64},
            "packages": [{"package": "community/sql-server-table-reconciliation",
                          "content": {"sha256": "b" * 64, "metadata_generated": False}, "engines": [cisco, nvidia]}],
        }
        self.ledger = {"schema": 1, "reviews": [{
            "package": "community/sql-server-table-reconciliation",
            "content_sha256": "b" * 64, "toolchain_fingerprint": "a" * 64,
            "expires": "2026-11-21", "reviewer": "repository owner",
            "rationale": "Parameterized metadata query and illustrative documentation tokens manually reviewed.",
            "findings": [{"engine": "cisco", "rule_id": "YARA_sql_injection_generic",
                          "severity": "critical", "file": "scripts/reconcile.py", "line": 90}],
            "coverage_gaps": [{"engine": "nvidia", "reason_code": "reference_missing",
                               "file": "SKILL.md", "line": 23, "occurrences": 1}],
        }]}

    def decision(self, report=None, ledger=None):
        return evaluate(report or self.report, ledger or self.ledger, today=self.today)["decision"]

    def test_exact_review_keeps_raw_report_incomplete(self):
        before = copy.deepcopy(self.report)
        self.assertEqual(self.decision(), "reviewed-limitation")
        self.assertEqual(self.report, before)

    def test_source_vendor_line_and_expiry_drift_invalidate_review(self):
        for field, value in (("content_sha256", "c" * 64),
                             ("toolchain_fingerprint", "c" * 64),
                             ("expires", "2026-10-21"),
                             ("expires", "2027-01-22")):
            with self.subTest(field=field, value=value):
                ledger = copy.deepcopy(self.ledger)
                ledger["reviews"][0][field] = value
                self.assertEqual(self.decision(ledger=ledger), "review-required")
        for field in ("findings", "coverage_gaps"):
            ledger = copy.deepcopy(self.ledger)
            ledger["reviews"][0][field][0]["line"] += 1
            self.assertEqual(self.decision(ledger=ledger), "review-required")

    def test_new_finding_or_missing_location_cannot_be_reviewed(self):
        report = copy.deepcopy(self.report)
        report["packages"][0]["engines"][0]["findings"].append(
            {"rule_id": "NEW_RISK", "severity": "high"})
        self.assertEqual(self.decision(report=report), "review-required")
        report = copy.deepcopy(self.report)
        report["packages"][0]["engines"][0]["finding_diagnostics"]["unavailable"] = 1
        self.assertEqual(self.decision(report=report), "review-required")

    def test_uninspected_or_other_incomplete_evidence_cannot_be_reviewed(self):
        for key, value in (("coverage_percent", 99.0), ("entirely_uninspected_files", 1),
                           ("ledger_fatal_count", 1), ("exclusion_count", 1)):
            with self.subTest(key=key):
                report = copy.deepcopy(self.report)
                report["packages"][0]["engines"][1]["coverage"][key] = value
                self.assertEqual(self.decision(report=report), "review-required")
        report = copy.deepcopy(self.report)
        report["packages"][0]["engines"][1]["coverage"]["ledger_reason_counts"] = {"read_error": 1}
        self.assertEqual(self.decision(report=report), "review-required")

    def test_nvidia_deduplicated_rule_with_two_locations_requires_both(self):
        report = copy.deepcopy(self.report)
        ledger = copy.deepcopy(self.ledger)
        engine = report["packages"][0]["engines"][1]
        engine["findings"] = [{"rule_id": "AE1", "severity": "high"}]
        engine["finding_diagnostics"]["locations"] = [
            {"rule_id": "AE1", "severity": "high", "file": "SKILL.md", "line": 8},
            {"rule_id": "AE1", "severity": "high", "file": "SKILL.md", "line": 12},
        ]
        report["high_or_critical_findings"] = 2
        ledger["reviews"][0]["findings"].extend({"engine": "nvidia", **row}
                                                 for row in engine["finding_diagnostics"]["locations"])
        self.assertEqual(self.decision(report=report, ledger=ledger), "reviewed-limitation")
        ledger["reviews"][0]["findings"].pop()
        self.assertEqual(self.decision(report=report, ledger=ledger), "review-required")

    def test_same_line_reference_multiplicity_is_exact(self):
        report = copy.deepcopy(self.report)
        ledger = copy.deepcopy(self.ledger)
        engine = report["packages"][0]["engines"][1]
        coverage = engine["coverage"]
        coverage["ledger_exception_count"] = 2
        coverage["ledger_reason_counts"] = {"reference_missing": 2}
        engine["coverage_diagnostics"]["locations"][0]["occurrences"] = 2
        ledger["reviews"][0]["coverage_gaps"][0]["occurrences"] = 2
        self.assertEqual(self.decision(report=report, ledger=ledger), "reviewed-limitation")
        for bad in (1, None, True):
            bad_ledger = copy.deepcopy(ledger)
            bad_ledger["reviews"][0]["coverage_gaps"][0]["occurrences"] = bad
            self.assertEqual(self.decision(report=report, ledger=bad_ledger), "review-required")

    def test_all_blocked_packages_must_be_reviewed(self):
        report = copy.deepcopy(self.report)
        other = copy.deepcopy(report["packages"][0])
        other["package"] = "other/example"
        report["packages"].append(other)
        report["expected_packages"] = 2
        self.assertEqual(self.decision(report=report), "review-required")

    def parse_limited(self):
        report = copy.deepcopy(self.report)
        nvidia = report["packages"][0]["engines"][1]
        nvidia["coverage"].update({
            "coverage_percent": 66.7, "scanned_components": 2, "fully_inspected_files": 2,
            "partially_inspected_files": 1,
            "limitation_count": 1, "ledger_exception_count": 2,
            "ledger_reason_counts": {"reference_missing": 1, "static_parse_limit": 1},
            "incomplete_reasons": ["analyzer_status", "analyzer_work_incomplete", "ledger_exceptions",
                                   "limitations", "partial_or_uninspected_files", "vendor_declared_incomplete"],
            "analyzer_details": [
                {"analyzer": "static_yara", "status": "completed", "partial": 0, "skipped": 0, "failed": 0, "unaccounted": 0},
                {"analyzer": "static_patterns_tool_misuse", "status": "unknown", "partial": 1, "skipped": 0,
                 "failed": 0, "unaccounted": 0}]})
        nvidia["coverage_diagnostics"]["locations"].append({
            "reason_code": "static_parse_limit", "file": "references/flowcharts.md", "line": 369,
            "occurrences": 1, "analyzers": {"static_patterns_tool_misuse": 1}})
        ledger = copy.deepcopy(self.ledger)
        ledger["reviews"][0]["coverage_gaps"].append({"engine": "nvidia", "reason_code": "static_parse_limit",
                                                      "file": "references/flowcharts.md", "line": 369,
                                                      "occurrences": 1})
        return report, ledger

    def test_located_parse_limit_with_matching_partial_analyzer_can_be_reviewed(self):
        report, ledger = self.parse_limited()
        self.assertEqual(self.decision(report=report, ledger=ledger), "reviewed-limitation")

    def test_file_without_line_cannot_stand_in_for_a_coverage_location(self):
        report, ledger = self.parse_limited()
        diagnostics = report["packages"][0]["engines"][1]["coverage_diagnostics"]
        location = diagnostics["locations"].pop()
        diagnostics["files_without_lines"] = [
            {key: location[key] for key in ("reason_code", "file", "occurrences")},
        ]
        diagnostics["unavailable"] = 1
        self.assertEqual(self.decision(report=report, ledger=ledger), "review-required")

    def test_parse_limit_with_other_incomplete_work_cannot_be_reviewed(self):
        changes = [
            lambda c, l: c["analyzer_details"][1].update(partial=2),
            lambda c, l: c["analyzer_details"][0].update(status="unknown"),
            lambda c, l: c["analyzer_details"][1].update(skipped=1),
            lambda c, l: c.update(partially_inspected_files=2, fully_inspected_files=1, scanned_components=1),
            lambda c, l: c.update(scanned_components=3),
            lambda c, l: c.update(entirely_uninspected_files=1),
            lambda c, l: c.update(limitation_count=2),
            lambda c, l: c.update(incomplete_reasons=c["incomplete_reasons"] + ["scope_exclusions"]),
            lambda c, l: l[1].update(analyzers={"static_patterns_ssrf": 1}),
            lambda c, l: l[1].pop("analyzers"),
            lambda c, l: l[0].update(analyzers={"static_patterns_tool_misuse": 1}),
        ]
        for change in changes:
            report, ledger = self.parse_limited()
            nvidia = report["packages"][0]["engines"][1]
            change(nvidia["coverage"], nvidia["coverage_diagnostics"]["locations"])
            with self.subTest(change=change):
                self.assertEqual(self.decision(report=report, ledger=ledger), "review-required")

    def occurrence_ledger(self, lines):
        digest = lambda text: hashlib.sha256(text).hexdigest()
        common = {"package": "community/sql-server-table-reconciliation", "expires": "2026-11-21",
                  "reviewer": "repository owner", "rationale": "Reviewed line: documentation token, not executable."}
        return {"schema": 1, "reviews": [], "occurrences": [
            {**common, "kind": "finding", "engine": "cisco", "rule_id": "YARA_sql_injection_generic",
             "severity": "critical", "file": "scripts/reconcile.py", "line": 90,
             "line_sha256": digest(lines[("scripts/reconcile.py", 90)])},
            {**common, "kind": "coverage_gap", "engine": "nvidia", "reason_code": "reference_missing",
             "file": "SKILL.md", "line": 23, "line_sha256": digest(lines[("SKILL.md", 23)])},
        ]}

    def occurrence_decision(self, ledger, lines, report=None):
        reader = lambda package, file, line: lines.get((file, line))
        return evaluate(report or self.report, ledger, today=self.today, read_line=reader)["decision"]

    def test_occurrence_reviews_cover_every_located_blocker_on_its_exact_line(self):
        lines = {("scripts/reconcile.py", 90): b"cursor.execute(sql, params)", ("SKILL.md", 23): b"Writes `out.json`."}
        ledger = self.occurrence_ledger(lines)
        self.assertEqual(self.occurrence_decision(ledger, lines), "reviewed-limitation")
        changed = dict(lines)
        changed[("SKILL.md", 23)] = b"Writes `out.json` and more."
        self.assertEqual(self.occurrence_decision(ledger, changed), "review-required")
        partial = copy.deepcopy(ledger)
        partial["occurrences"].pop()
        self.assertEqual(self.occurrence_decision(partial, lines), "review-required")
        self.assertEqual(evaluate(self.report, ledger, today=self.today)["decision"], "review-required")

    def test_stale_package_record_falls_back_to_covering_occurrences(self):
        lines = {("scripts/reconcile.py", 90): b"cursor.execute(sql, params)", ("SKILL.md", 23): b"Writes `out.json`."}
        ledger = self.occurrence_ledger(lines)
        stale = copy.deepcopy(self.ledger["reviews"][0])
        stale["content_sha256"] = "0" * 64
        ledger["reviews"] = [stale]
        self.assertEqual(self.occurrence_decision(ledger, lines), "reviewed-limitation")
        ledger["occurrences"].pop()
        self.assertEqual(self.occurrence_decision(ledger, lines), "review-required")

    def test_malformed_expired_or_duplicate_occurrences_deny_all(self):
        lines = {("scripts/reconcile.py", 90): b"x", ("SKILL.md", 23): b"y"}
        edits = [
            lambda o: o[0].update(expires="2026-10-21"),
            lambda o: o[0].update(expires="2027-03-01"),
            lambda o: o[0].update(reviewer=" "),
            lambda o: o[0].update(rationale="short"),
            lambda o: o[0].update(kind="package"),
            lambda o: o[0].update(severity="medium"),
            lambda o: o[1].update(reason_code="runtime_limit"),
            lambda o: o[1].update(engine="cisco"),
            lambda o: o[0].update(line_sha256="abc"),
            lambda o: o[0].update(file="../escape.py"),
            lambda o: o.append(copy.deepcopy(o[0])),
        ]
        for edit in edits:
            ledger = self.occurrence_ledger(lines)
            edit(ledger["occurrences"])
            with self.subTest(edit=edit):
                self.assertEqual(self.occurrence_decision(ledger, lines), "review-required")

    def test_raw_pass_needs_no_review(self):
        report = {"decision": "pass", "complete": True}
        self.assertEqual(self.decision(report=report, ledger={"schema": 1, "reviews": []}), "raw-pass")

    def test_action_reads_review_ledger_from_pr_base_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            report = copy.deepcopy(self.report)
            report["source_commit"] = "b" * 40
            (state / "report.json").write_text(json.dumps(report), encoding="utf-8")
            (state / "plan.json").write_text(json.dumps({
                "source_commit": "b" * 40, "packages": [report["packages"][0]["package"]],
            }), encoding="utf-8")
            args = ["entrypoint.py", "review", "--root", temporary, "--state", temporary,
                    "--base", "a" * 40]
            live_ledger = copy.deepcopy(self.ledger)
            live_ledger["reviews"][0]["expires"] = (
                dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=30)).isoformat()
            with patch("sys.argv", args), patch("entrypoint.discovery._revision", return_value="a" * 40), \
                    patch("skill_security.staging.git", return_value=json.dumps(live_ledger).encode()) as read:
                self.assertEqual(entrypoint.main(), 0)
            self.assertEqual(read.call_args.args[2], "a" * 40 + ":.github/skill-security-reviews.json")
            self.assertEqual(json.loads((state / "review.json").read_text())["decision"], "reviewed-limitation")

    def test_action_checks_occurrence_lines_at_the_scanned_commit(self):
        lines = {("scripts/reconcile.py", 90): b"cursor.execute(sql, params)", ("SKILL.md", 23): b"Writes `out.json`."}
        live = self.occurrence_ledger(lines)
        soon = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=30)).isoformat()
        for record in live["occurrences"]:
            record["expires"] = soon
        package = "community/sql-server-table-reconciliation"
        files = {"scripts/reconcile.py": b"\n" * 89 + b"cursor.execute(sql, params)\r\nnext\n",
                 "SKILL.md": b"\n" * 22 + b"Writes `out.json`.\n"}

        def git(root, command, spec, **kwargs):
            revision, path = spec.split(":", 1)
            if path == ".github/skill-security-reviews.json":
                self.assertEqual(revision, "a" * 40)
                return json.dumps(live).encode()
            self.assertEqual(revision, "b" * 40)
            return files[path.removeprefix(package + "/")]

        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            report = copy.deepcopy(self.report)
            report["source_commit"] = "b" * 40
            (state / "report.json").write_text(json.dumps(report), encoding="utf-8")
            (state / "plan.json").write_text(json.dumps({"source_commit": "b" * 40, "packages": [package]}),
                                             encoding="utf-8")
            args = ["entrypoint.py", "review", "--root", temporary, "--state", temporary, "--base", "a" * 40]
            with patch("sys.argv", args), patch("entrypoint.discovery._revision", return_value="a" * 40), \
                    patch("skill_security.staging.git", side_effect=git):
                self.assertEqual(entrypoint.main(), 0)
            self.assertEqual(json.loads((state / "review.json").read_text())["decision"], "reviewed-limitation")


if __name__ == "__main__":
    unittest.main()
