"""Static #115 serializer placements across five independent census builds."""
from collections import Counter
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-008-alt-serializer-reserve/replay.py"))


class SerializerReserve(unittest.TestCase):
    def test_require_distinct_unanimous_callers(self):
        agree = M["unanimous"]
        self.assertIsNone(agree([(1, 2, 3), (1, 5, 3)]))
        self.assertIsNone(agree([(1, 2, 3), (4, 5, 6)]))
        self.assertEqual(agree([(1, 2, 3), (4, 5, 3)]), 3)

    def test_peer_replay(self):
        result = M["replay"](False)
        self.assertEqual(result["stats"], dict(bytes=95272, windows=163, exact=3,
                                               fields=997, gain=3698, masked=1674))
        rows = result["records"]
        self.assertEqual([r["start"] for r in rows if not r["raw_difference_offsets"]],
                         [0x29ac1e0, 0x46d4c00, 0x50d4950])
        reserve = Counter(f["destination"] for r in rows for f in r["fields"]
                          if f["role"] == "RawVec reserve")
        self.assertEqual(reserve, {0x231e050: 156, 0x43bd910: 130, 0x5963a10: 138})
        targets = {r["start"] for r in rows}
        peers = {p for r in rows for f in r["fields"] for p, _ in f["witnesses"]}
        self.assertFalse(targets & peers)
