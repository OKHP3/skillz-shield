"""Network-free tests for the mainstream runtime policy."""
from datetime import datetime, timezone
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts import runtime_policy as policy

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)


def py(name, date, pre=False):
    return {"name": name, "release_date": date, "pre_release": pre}


class PythonPolicyTests(unittest.TestCase):
    releases = [py("Python 3.13.0", "2024-10-07T00:00:00Z"), py("Python 3.14.0", "2025-10-07T00:00:00Z"),
                py("Python 3.15.0", "2026-10-09T00:00:00Z"), py("Python 3.16.0a2", "2026-11-20T00:00:00Z", True)]

    def test_new_minor_waits_until_settled(self):
        self.assertEqual(policy.python_target(self.releases, [">=3.11"], NOW), "3.14")

    def test_every_vendor_bound_is_respected(self):
        self.assertEqual(policy.python_target(self.releases, [">=3.11,<3.14", ">=3.12,<3.16"], NOW), "3.13")

    def test_settled_minor_is_adopted_once_vendors_allow_it(self):
        later = datetime(2027, 5, 1, tzinfo=timezone.utc)
        self.assertEqual(policy.python_target(self.releases, [">=3.12,<3.16"], later), "3.15")

    def test_no_shared_minor_fails_closed(self):
        with self.assertRaises(ValueError):
            policy.python_target(self.releases, [">=3.15", "<3.14"], NOW)

    def test_unsupported_specifier_fails_closed(self):
        with self.assertRaises(ValueError):
            policy.allows("~=3", (3, 14))


class NodeAndUvPolicyTests(unittest.TestCase):
    def test_node_uses_newest_lts_line_never_current(self):
        index = [{"version": "v27.0.0", "date": "2026-10-01", "lts": False},
                 {"version": "v26.14.1", "date": "2026-12-07", "lts": "Lithium"},
                 {"version": "v26.14.0", "date": "2026-11-30", "lts": "Lithium"},
                 {"version": "v24.23.0", "date": "2026-11-30", "lts": "Krypton"}]
        self.assertEqual(policy.node_target(index, NOW), "26.14.0")

    def test_uv_honors_cooldown_and_ignores_prereleases(self):
        releases = [{"tag_name": "0.13.13", "published_at": "2026-12-04T00:00:00Z"},
                    {"tag_name": "0.14.0-rc1", "published_at": "2026-11-01T00:00:00Z", "prerelease": True},
                    {"tag_name": "0.13.12", "published_at": "2026-12-01T00:00:00Z"},
                    {"tag_name": "0.13.9", "published_at": "2026-11-17T00:00:00Z"}]
        self.assertEqual(policy.uv_target(releases, NOW), "0.13.12")


class DeclarationTests(unittest.TestCase):
    def test_apply_edits_every_declaration_consistently(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            for path in ("action.yml", "skill_security/vendors.py", ".github/workflows/site.yml"):
                (temp / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(root / path, temp / path)
            before = policy.current(temp)
            targets = {"python": "3.99", "node": "99.0.0", "uv": "9.9.9"}
            edited = policy.apply(targets, temp)
            self.assertEqual(policy.current(temp), targets)
            self.assertEqual(edited, [".github/workflows/site.yml", "action.yml", "skill_security/vendors.py"])
            self.assertEqual(policy.apply(targets, temp), [])
            self.assertNotEqual(before, targets)


if __name__ == "__main__":
    unittest.main()
