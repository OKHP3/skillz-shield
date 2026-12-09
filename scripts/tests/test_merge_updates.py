"""Network-free tests for the update merger's decision rules."""
import unittest
from unittest.mock import patch

from scripts import merge_updates as merger


def run(name, conclusion="success", status="completed", started="2026-12-09T00:00:00Z"):
    return {"name": name, "status": status, "conclusion": conclusion, "started_at": started}


def state_for(runs):
    with patch.object(merger, "api", return_value={"check_runs": runs}):
        return merger.checks("OKHP3/skillz-shield", "a" * 40)


GREEN = [run("contracts"), run("verify / live-engines"), run("build"), run("deploy", "skipped")]


class MergeDecisionTests(unittest.TestCase):
    def test_all_required_green_merges(self):
        self.assertEqual(merger.decide({}, state_for(GREEN)), "merge")

    def test_missing_real_engine_check_is_requested_not_merged(self):
        self.assertEqual(merger.decide({}, state_for(GREEN[:1] + GREEN[2:])), "request")

    def test_pending_check_waits(self):
        runs = GREEN[:1] + [run("live-engines", None, "in_progress")] + GREEN[2:]
        self.assertEqual(merger.decide({}, state_for(runs)), "wait")

    def test_any_failure_blocks_even_outside_required_set(self):
        self.assertEqual(merger.decide({}, state_for(GREEN + [run("audit", "failure")])), "blocked")

    def test_successful_rerun_supersedes_earlier_failure(self):
        runs = [run("live-engines", "failure", started="2026-12-08T00:00:00Z")] + GREEN
        self.assertEqual(merger.decide({}, state_for(runs)), "merge")

    def test_any_running_check_waits_even_when_required_are_green(self):
        self.assertEqual(merger.decide({}, state_for(GREEN + [run("audit", None, "in_progress")])), "wait")

    def test_blocked_label_stops_merging_until_a_person_removes_it(self):
        self.assertEqual(merger.decide({"labels": [{"name": "update-blocked"}]}, state_for(GREEN)), "skip")

    def test_hold_label_and_drafts_are_never_touched(self):
        self.assertEqual(merger.decide({"labels": [{"name": "hold"}]}, state_for(GREEN)), "skip")
        self.assertEqual(merger.decide({"draft": True}, state_for(GREEN)), "skip")


if __name__ == "__main__":
    unittest.main()
