"""Network-free tests for the scheduled vendor baseline recorder."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import vendor_sync
from tests.test_vendors import pins_fixture

RUN = "https://github.com/OKHP3/skillz-shield/actions/runs/1"


def releases(cisco="v2.1.0", nvidia="v2.11.2", **extra):
    def api(path):
        tag = cisco if "cisco" in path else nvidia
        if isinstance(tag, Exception):
            raise tag
        return {"tag_name": tag, "draft": False, "prerelease": False, **extra}
    return api


class VendorSyncTests(unittest.TestCase):
    def test_current_vendors_are_not_held_back(self):
        latest = vendor_sync.upstream_latest(releases())
        baseline = vendor_sync.build(pins_fixture(), latest, RUN, "2026-12-09T00:00:00+00:00")
        self.assertFalse(any(v["held_back"] for v in baseline["upstream"].values()))
        text, attention = vendor_sync.summary(baseline, None, "success", RUN)
        self.assertFalse(attention)
        self.assertIn("| NVIDIA SkillSpector | 2.11.2 | 2.11.2 | current |", text)

    def test_newer_release_without_adoption_is_flagged_as_held_back(self):
        latest = vendor_sync.upstream_latest(releases(nvidia="v2.13.9"))
        baseline = vendor_sync.build(pins_fixture(), latest, RUN, "now")
        self.assertTrue(baseline["upstream"]["nvidia"]["held_back"])
        _, attention = vendor_sync.summary(baseline, None, "success", RUN)
        self.assertTrue(attention)

    def test_ten_sorts_after_nine(self):
        latest = vendor_sync.upstream_latest(releases(cisco="v2.10.0"))
        pins = pins_fixture()
        pins["engines"]["cisco"]["version"] = "2.9.0"
        self.assertTrue(vendor_sync._key("2.10.0") > vendor_sync._key("2.9.0"))
        self.assertEqual(latest["cisco"], "2.10.0")

    def test_prerelease_and_lookup_failures_stay_unknown(self):
        self.assertEqual(vendor_sync.upstream_latest(releases(prerelease=True))["cisco"], "unknown")
        self.assertEqual(vendor_sync.upstream_latest(releases(cisco=OSError()))["cisco"], "unknown")

    def test_tampered_pins_are_rejected(self):
        pins = pins_fixture()
        pins["engines"]["nvidia"]["repository"] = "someone/SkillSpector"
        with self.assertRaises(ValueError):
            vendor_sync.build(pins, {}, RUN, "now")

    def test_only_identity_or_upstream_changes_count(self):
        first = vendor_sync.build(pins_fixture(), {"cisco": "2.1.0", "nvidia": "2.11.2"}, RUN, "a")
        again = vendor_sync.build(pins_fixture(), {"cisco": "2.1.0", "nvidia": "2.11.2"}, RUN + "2", "b")
        self.assertFalse(vendor_sync.changed(first, again))
        self.assertTrue(vendor_sync.changed(None, again))
        moved = vendor_sync.build(pins_fixture(), {"cisco": "2.1.0", "nvidia": "2.13.9"}, RUN, "c")
        self.assertTrue(vendor_sync.changed(first, moved))

    def test_failed_verification_never_writes_a_baseline(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            pins = temp / "pins.json"
            pins.write_text(json.dumps(pins_fixture()))
            baseline = temp / "baseline.json"
            argv = ["vendor_sync", "--pins", str(pins), "--baseline", str(baseline),
                    "--result", "failure", "--run-url", RUN, "--output-dir", str(temp / "out")]
            with patch("sys.argv", argv), patch.object(vendor_sync, "upstream_latest", side_effect=AssertionError):
                vendor_sync.main()
            self.assertFalse(baseline.exists())
            self.assertIn("**failure**", (temp / "out" / "summary.md").read_text())

    def test_successful_verification_writes_the_validated_baseline(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            pins = temp / "pins.json"
            data = copy.deepcopy(pins_fixture())
            data["controller_sha256"] = "d" * 64
            pins.write_text(json.dumps(data))
            baseline = temp / "baseline.json"
            argv = ["vendor_sync", "--pins", str(pins), "--baseline", str(baseline),
                    "--result", "success", "--run-url", RUN, "--output-dir", str(temp / "out")]
            with patch("sys.argv", argv), patch.object(vendor_sync, "upstream_latest", return_value={"cisco": "2.1.0", "nvidia": "2.11.2"}):
                vendor_sync.main()
            written = json.loads(baseline.read_text())
            self.assertEqual(written["fingerprint"], pins_fixture()["fingerprint"])
            self.assertNotIn("controller_sha256", written)
            self.assertIn("Cisco Skill Scanner 2.1.0", (temp / "out" / "commit-title.txt").read_text())


if __name__ == "__main__":
    unittest.main()
