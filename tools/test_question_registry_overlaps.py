#!/usr/bin/env python3
"""A repeated binary_range is one shared range, not two overlaps."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import question_registry as mod
_find_binary_overlaps = mod.find_binary_overlaps

def q(qid, ranges):
    return {"question_id": qid, "binary_ranges": ranges}

class Overlaps(unittest.TestCase):
    def test_repeated_range_reported_once(self):
        r = {"start": "0x1000", "end": "0x2000", "purpose": "body"}
        questions = [q("qcp-a", [r, dict(r)]),
                     q("qcp-b", [{"start": "0x1800", "end": "0x2800", "purpose": "body"}])]
        overlaps = _find_binary_overlaps(questions)
        self.assertEqual(len(overlaps), 1)
        self.assertEqual((overlaps[0]["overlap_start"], overlaps[0]["overlap_end"]),
                         ("0x1800", "0x2000"))

if __name__ == "__main__":
    unittest.main()
