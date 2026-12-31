import copy
import json
from pathlib import Path
import tempfile
import unittest

from skill_security import locations


class LocationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.staged = Path(self.temporary.name)
        (self.staged / "SKILL.md").write_text("one\ntwo\n", encoding="utf-8")
        self.files = locations.inventory(self.staged)
        self.normalized = {"status": "incomplete", "errors": ["analysis_incomplete"],
                           "coverage": {"package_path_bound": True},
                           "findings": [{"rule_id": "P1", "severity": "high"}]}

    def report(self, **extra):
        return {"issues": [{"id": "P1", "severity": "HIGH", "message": "PRIVATE-SENTINEL",
                            "location": {"file": "SKILL.md", "start_line": 2}, **extra}]}

    def test_known_locations_without_messages_or_absolute_paths_and_no_verdict_changes(self):
        before = copy.deepcopy(self.normalized)
        report = self.report(location={"file": (self.staged / "SKILL.md").as_posix(), "start_line": 2})
        output = locations.diagnostics("nvidia", report, self.normalized, self.files)
        self.assertEqual(output["locations"], [{"rule_id": "P1", "severity": "high", "file": "SKILL.md", "line": 2}])
        self.assertNotIn("PRIVATE-SENTINEL", json.dumps(output))
        self.assertNotIn(str(self.staged), json.dumps(output))
        self.assertEqual(self.normalized, before)

    def test_unknown_outside_traversal_and_out_of_bounds_lines_are_unavailable(self):
        for path, line in [("../SKILL.md", 1), ("/etc/passwd", 1), ("missing.md", 1),
                           ("SKILL.md", 0), ("SKILL.md", 3), ("SKILL.md", True), ("SKILL.md", "2")]:
            with self.subTest(path=path, line=line):
                output = locations.diagnostics("nvidia", self.report(location={"file": path, "start_line": line}), self.normalized, self.files)
                self.assertEqual(output["locations"], [])
                self.assertEqual(output["unavailable"], 1)

    def test_transitive_or_unbound_report_cannot_borrow_local_identity(self):
        output = locations.diagnostics("nvidia", self.report(source_identity="remote"), self.normalized, self.files)
        self.assertEqual(output["locations"], [])
        self.normalized["coverage"]["package_path_bound"] = False
        self.assertEqual(locations.diagnostics("nvidia", self.report(), self.normalized, self.files)["locations"], [])

    def test_occurrences_deduplicate_and_bound_work(self):
        occurrence = {"file": "SKILL.md", "start_line": 1}
        output = locations.diagnostics("nvidia", self.report(occurrences=[occurrence] * 1001), self.normalized, self.files)
        self.assertEqual(len(output["locations"]), 1)
        self.assertTrue(output["truncated"])

    def test_cisco_excludes_unaccepted_rule_and_maps_line(self):
        report = {"findings": [{"rule_id": rule, "severity": "HIGH", "file_path": "SKILL.md", "line_number": 1}
                               for rule in ["METADATA", "P1"]]}
        output = locations.diagnostics("cisco", report, self.normalized, self.files)
        self.assertEqual(len(output["locations"]), 1)
        self.assertEqual(output["locations"][0]["rule_id"], "P1")

    def test_no_findings_and_malformed_vendor_records_do_not_create_evidence(self):
        self.normalized["findings"] = []
        self.assertEqual(locations.diagnostics("nvidia", self.report(), self.normalized, self.files)["locations"], [])
        for report in ({"issues": None}, {"issues": [None, [], {"id": [], "severity": []}]}, {}):
            self.assertEqual(locations.diagnostics("nvidia", report, self.normalized, self.files)["locations"], [])
        # An adapter rejecting the report cannot grant any source binding.
        self.assertEqual(locations.diagnostics("nvidia", None, {"coverage": {}}, self.files)["locations"], [])

    def test_ledger_origin_preserves_reason_without_target_or_prose(self):
        self.normalized["coverage"]["ledger_reason_counts"] = {"reference_missing": 1}
        before = copy.deepcopy(self.normalized)
        row = {"reason_code": "reference_missing", "path": "SKILL.md", "start_line": 2,
               "message": "PRIVATE-SENTINEL", "target_path": "PRIVATE-SENTINEL"}
        report = {"analysis_completeness": {"ledger_exceptions": [row, row]}}
        output = locations.coverage_diagnostics(report, self.normalized, self.files)
        self.assertEqual(output["locations"], [{"reason_code": "reference_missing", "file": "SKILL.md", "line": 2,
                                                "occurrences": 2}])
        self.assertNotIn("PRIVATE-SENTINEL", json.dumps(output))
        self.assertEqual(self.normalized, before)

    def test_ledger_known_file_without_line_stays_unavailable_for_line_review(self):
        reason = "obfuscated_instruction_text"
        self.normalized["coverage"]["ledger_reason_counts"] = {reason: 7}
        row = {"reason_code": reason, "path": "SKILL.md", "start_line": None,
               "message": "PRIVATE-SENTINEL", "target_path": "PRIVATE-SENTINEL"}
        report = {"analysis_completeness": {"ledger_exceptions": [
            row, row, dict(row, start_line=0), dict(row, start_line=True),
            dict(row, path="unbundled.md"), dict(row, source_uri="PRIVATE-SENTINEL"),
            dict(row, transitive_depth=1),
        ]}}
        output = locations.coverage_diagnostics(report, self.normalized, self.files)
        self.assertEqual(output["locations"], [])
        self.assertEqual(output["unavailable"], 7)
        self.assertEqual(output["files_without_lines"], [
            {"reason_code": reason, "file": "SKILL.md", "occurrences": 2},
        ])
        self.assertNotIn("PRIVATE-SENTINEL", json.dumps(output))

    def test_parse_limit_takes_parser_line_and_allowlisted_analyzers_only(self):
        self.normalized["coverage"]["ledger_reason_counts"] = {"static_parse_limit": 2}
        row = {"reason_code": "static_parse_limit", "path": "SKILL.md", "start_line": None,
               "message": "PRIVATE-SENTINEL", "analyzers": ["static_patterns_tool_misuse"],
               "parser_diagnostic": {"start_line": 2, "end_line": 2}}
        report = {"analysis_completeness": {"ledger_exceptions": [row, row]}}
        output = locations.coverage_diagnostics(report, self.normalized, self.files)
        self.assertEqual(output["locations"], [{"reason_code": "static_parse_limit", "file": "SKILL.md", "line": 2,
                                                "occurrences": 2, "analyzers": {"static_patterns_tool_misuse": 2}}])
        self.assertNotIn("PRIVATE-SENTINEL", json.dumps(output))
        for analyzers in ([], ["PRIVATE-SENTINEL"], None, ["static_yara"]):
            bad = dict(row, analyzers=analyzers)
            out = locations.coverage_diagnostics({"analysis_completeness": {"ledger_exceptions": [bad]}},
                                                 self.normalized, self.files)
            self.assertEqual((out["locations"], out["unavailable"]), ([], 1))
        out = locations.coverage_diagnostics({"analysis_completeness": {"ledger_exceptions": [
            dict(row, parser_diagnostic={"start_line": 99})]}}, self.normalized, self.files)
        self.assertEqual((out["locations"], out["unavailable"]), ([], 1))

    def test_ledger_invalid_unbound_external_and_unallowlisted_origins_are_unavailable(self):
        self.normalized["coverage"]["ledger_reason_counts"] = {"reference_missing": 1, "unknown": 1}
        base = {"reason_code": "reference_missing", "path": "SKILL.md", "start_line": 1}
        for change in ({"reason_code": "PRIVATE-SENTINEL"}, {"reason_code": []}, {"reason_code": "unknown"},
                       {"path": "../SKILL.md"}, {"start_line": True}, {"start_line": 3},
                       {"source_identity": "remote"}, {"path": "/etc/passwd"}):
            with self.subTest(change=change):
                report = {"analysis_completeness": {"ledger_exceptions": [{**base, **change}]}}
                output = locations.coverage_diagnostics(report, self.normalized, self.files)
                self.assertEqual(output["locations"], [])
                self.assertEqual(output["unavailable"], 1)
        for report in ({}, {"analysis_completeness": None}, {"analysis_completeness": {"ledger_exceptions": {}}}):
            self.assertEqual(locations.coverage_diagnostics(report, self.normalized, self.files)["locations"], [])
        self.assertEqual(locations.coverage_diagnostics(None, {"coverage": {}}, self.files)["locations"], [])

    def test_ledger_output_is_bounded(self):
        self.normalized["coverage"]["ledger_reason_counts"] = {"reference_missing": 1001}
        report = {"analysis_completeness": {"ledger_exceptions": [
            {"reason_code": "reference_missing", "path": "SKILL.md", "start_line": 1}] * 1001}}
        output = locations.coverage_diagnostics(report, self.normalized, self.files)
        self.assertEqual(len(output["locations"]), 1)
        self.assertEqual(output["locations"][0]["occurrences"], 1000)
        self.assertTrue(output["truncated"])


if __name__ == "__main__":
    unittest.main()
