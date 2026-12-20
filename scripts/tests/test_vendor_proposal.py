"""Exercise vendor proposals without calling Git, GitHub, or a scanner."""
import os
import subprocess
import unittest
from unittest.mock import patch

from scripts import merge_updates, propose_vendor


class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.base = "a" * 40
        self.branch = "automation/vendor-sync-" + "b" * 40
        self.remote = self.base
        self.existing = ""
        self.pr = ""
        self.fail = ()
        self.enterContext(patch.object(propose_vendor, "call", self.fake))
        self.enterContext(patch.dict(os.environ, {"VENDOR_SYNC_AUTOMERGE": "true"}))

    def fake(self, *args):
        self.calls.append(args)
        if self.fail and args[:len(self.fail)] == self.fail:
            raise subprocess.CalledProcessError(1, args)
        if args[:2] == ("git", "rev-parse"):
            return "b" * 40
        if args[:2] == ("git", "ls-remote"):
            return (self.remote + "\trefs/heads/main\n" + self.existing).strip()
        if args[:3] == ("gh", "pr", "list"):
            return self.pr
        return ""

    def propose(self):
        return propose_vendor.propose(self.base, "Verify releases", "summary.md")

    def test_push_only_proposal_and_request_both_branch_checks(self):
        self.assertTrue(self.propose())
        self.assertEqual([c for c in self.calls if c[:2] == ("git", "push")],
                         [("git", "push", "origin", "HEAD:refs/heads/" + self.branch)])
        self.assertEqual([c for c in self.calls if c[:3] == ("gh", "workflow", "run")],
                         [("gh", "workflow", "run", name, "--ref", self.branch)
                          for name in ("verify.yml", "site.yml")])
        self.assertFalse(any(c[:3] == ("gh", "pr", "merge") for c in self.calls))

    def test_denied_or_uncertain_creation_never_falls_back_to_main(self):
        for command in (("gh", "pr", "list"), ("git", "push"), ("gh", "pr", "create")):
            with self.subTest(command=command):
                self.calls.clear()
                self.fail = command
                with self.assertRaises(subprocess.CalledProcessError):
                    self.propose()
                self.assertEqual(self.calls[-1][:len(command)], command)
                self.assertFalse(any("HEAD:main" in c or "--delete" in c or "--force" in c
                                     for c in self.calls))

    def test_no_second_proposal_or_overwrite(self):
        for pr, existing, main in (("OPEN", "", self.base), ("CLOSED", "", self.base),
                                   ("", "c" * 40 + "\trefs/heads/" + self.branch, self.base),
                                   ("", "", "d" * 40)):
            with self.subTest(pr=pr, existing=existing, main=main):
                self.calls.clear()
                self.pr, self.existing, self.remote = pr, existing, main
                if pr == "OPEN":
                    self.assertFalse(self.propose())
                else:
                    with self.assertRaises(SystemExit):
                        self.propose()
                self.assertFalse(any(c[:2] == ("git", "push") or c[:3] == ("gh", "pr", "create")
                                     for c in self.calls))

    def test_pause_applies_to_new_and_existing_proposals_only(self):
        os.environ["VENDOR_SYNC_AUTOMERGE"] = "false"
        self.propose()
        self.assertIn("--draft", next(c for c in self.calls if c[:3] == ("gh", "pr", "create")))
        green = dict(pending=False, failed=[], required=dict.fromkeys(merge_updates.REQUIRED, "success"))
        self.assertEqual(merge_updates.decide({"head": {"ref": self.branch}}, green), "skip")
        self.assertEqual(merge_updates.decide({"head": {"ref": "automation/runtime-updates"}}, green), "merge")
