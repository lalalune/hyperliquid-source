"""Tests for strict-prior-exclusion in tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py.

The prior-candidate filter excluded this packet's own
records.json by substring (``SLUG not in normpath(d)`` and
``normpath(PACKET) not in normpath(d)``), so it also dropped
every prior packet whose slug merely contains SLUG (e.g.
``<SLUG>-extra``) -- and every prior at all when the checkout
path itself contains SLUG -- blinding the disjointness scan
that consumes the candidate list. Exclusion is now by exact
parent-directory name. Canonical candidates (own packet
excluded, ordinary priors kept, archived own-slug copy
excluded) behave identically old vs new (positive controls).
Source is checked by text so module-level setup is not run.
"""
import os
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'
SLUG = "RE-001-foo"
PACKET = "/repo/research/work-items/" + SLUG

def old_keep(cand, packet=PACKET):
    return [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(packet) not in os.path.normpath(d)]

def new_keep(cand, packet=PACKET):
    return [os.path.normpath(d) for d in cand
            if os.path.basename(os.path.dirname(
                os.path.normpath(d))) != SLUG]

OWN = PACKET + "/records.json"
PRIOR = "/repo/research/work-items/RE-002-bar/records.json"
ARCHIVED_OWN = "/repo/research/work-items/RE-review/frozen/" + SLUG + "/records.json"

class StrictPriorExclusionTest(unittest.TestCase):
    def test_exact_exclusion_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("SLUG not in os.path.normpath(d)", src)
        self.assertEqual(src.count("os.path.basename(os.path.dirname("), 1)

    def test_canonical_positive_controls(self):
        cand = [OWN, PRIOR, ARCHIVED_OWN]
        self.assertEqual(old_keep(cand), [PRIOR])
        self.assertEqual(new_keep(cand), [PRIOR])
        self.assertEqual(new_keep([]), [])

    def test_slug_containing_siblings_now_kept(self):
        extra = "/repo/research/work-items/" + SLUG + "-extra/records.json"
        prefix = "/repo/research/work-items/x" + SLUG + "/records.json"
        self.assertEqual(old_keep([extra, prefix]), [])
        self.assertEqual(new_keep([extra, prefix]), [extra, prefix])

    def test_slug_in_checkout_path_keeps_priors(self):
        root = "/home/dev/" + SLUG + "-worktree"
        packet = root + "/research/work-items/" + SLUG
        cand = [root + "/research/work-items/RE-002-bar/records.json",
                root + "/research/work-items/RE-003-baz/records.json",
                packet + "/records.json"]
        self.assertEqual(old_keep(cand, packet), [])
        self.assertEqual(new_keep(cand, packet), cand[:2])

if __name__ == "__main__":
    unittest.main()
