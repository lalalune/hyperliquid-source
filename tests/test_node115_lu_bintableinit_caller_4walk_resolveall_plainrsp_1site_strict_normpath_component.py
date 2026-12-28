"""Tests for strict-normpath-component in tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py.

The prior-record exclusion tested path containment by substring:
``SLUG in os.path.normpath(d)`` and
``os.path.normpath(PACKET) in os.path.normpath(d)``. A sibling
packet whose slug merely extends this slug (for example
``...-1site-arraywalk`` next to ``...-1site``) therefore matched
both substrings and was silently dropped from the prior corpus,
so the disjointness check never saw its ranges. The tool now
tests the slug as a whole path component
(``.split(os.sep)``) and packet containment with
``os.path.commonpath``. Exact own-packet paths are still excluded
and unrelated paths still included (positive controls); only
prefix-sibling paths change. Source is checked by text so
module-level setup is not executed.
"""
import os
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'
SLUG = "RE-001-x-1site"
PACKET = "/repo/research/work-items/" + SLUG
SIBLING = "/repo/research/work-items/" + SLUG + "-arraywalk/records.json"
OWN = PACKET + "/records.json"
OTHER = "/repo/research/work-items/RE-001-y/records.json"

def old_excluded(d):
    return SLUG in os.path.normpath(d) or \
        os.path.normpath(PACKET) in os.path.normpath(d)

def new_excluded(d):
    return SLUG in os.path.normpath(d).split(os.sep) or \
        os.path.commonpath([os.path.normpath(d),
                            os.path.normpath(PACKET)]) \
        == os.path.normpath(PACKET)

class StrictNormpathComponentTest(unittest.TestCase):
    def test_both_sites_guarded(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("os.path.commonpath"), 2)
        self.assertEqual(src.count(".split(os.sep)"), 1)
        self.assertNotIn("in dnorm", src)

    def test_positive_controls_unchanged(self):
        self.assertTrue(old_excluded(OWN))
        self.assertTrue(new_excluded(OWN))
        self.assertFalse(old_excluded(OTHER))
        self.assertFalse(new_excluded(OTHER))

    def test_prefix_sibling_no_longer_dropped(self):
        self.assertTrue(old_excluded(SIBLING))
        self.assertFalse(new_excluded(SIBLING))

if __name__ == "__main__":
    unittest.main()
