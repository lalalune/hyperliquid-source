"""Wave 8 and 9 consensus writer specialization and holdout checks."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-008-alt-consensus-encode/replay.py"))


class ConsensusEncode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = M["replay"]()
        cls.stats = result["stats"]
        cls.rows = {r["start"]: r for r in result["records"]}

    def test_complete_rebuild(self):
        self.assertEqual(self.stats, dict(windows=29, bytes=7540, gain=622, fields=166))
        self.assertEqual(len(self.rows), 29)

    def test_identical_dispatchers_distinct_helpers(self):
        rows = [self.rows[a] for a in (0x4de6640, 0x4de6670, 0x4de66a0)]
        self.assertEqual(len({r["prior_sha256"] for r in rows}), 1)
        self.assertEqual(len({r["source"]["body_sha256"] for r in rows}), 3)
        self.assertEqual([[f["destination"] for f in r["fields"]] for r in rows],
                         [[0x5200e60, 0x5827c90], [0x5200810, 0x58267a0], [0x51ffde0, 0x58263c0]])

    def test_qc_uses_distinct_tree_and_queue(self):
        for start, tree, queue in [(0x5966770, 0x51ff410, 0x5827400),
                                   (0x59668d0, 0x5201150, 0x58275b0),
                                   (0x5966a30, 0x51ffaa0, 0x58265d0)]:
            self.assertEqual([f["destination"] for f in self.rows[start]["fields"][-2:]], [tree, queue])

    def test_missing_and_ambiguous_helpers(self):
        for group in ([], [0x58265d0, 0x5827110, 0x5827760]):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                M["one"](group)
