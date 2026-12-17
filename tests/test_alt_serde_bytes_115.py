"""Static #115 Serde code placement and independent data controls."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-alt-serde-bytes"
M = runpy.run_path(str(PACKET / "replay.py"))


class SerdeBytes(unittest.TestCase):
    def test_complete_replay(self):
        result = M["replay"]()
        self.assertEqual(result["stats"], dict(
            components=dict(evm=21, consensus=10, staking=79), bytes=54944, gain=2598,
            fields=dict(slice=110, call=214, switch=35, GOT=312)))
        self.assertEqual(len(result["records"]), 110)
        self.assertEqual(result["runtime"], [0x64df640, 0x64df4a0, 0x64df4a0, 0x63f0a50])

    def test_foreign_reth_slice_excluded(self):
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        key = (b"Reth115",)
        self.assertEqual(M["S"]["tables"](target, [key])[key],
                         [0x642d0b8, 0x6483f78, 0x648a458, 0x64bc6b0])
        self.assertEqual(M["slices"](target, [key])[key], [0x642d0b8, 0x648a458, 0x64bc6b0])
        with self.assertRaisesRegex(ValueError, "slice copies"):
            M["slices"](target, [(b"Reth115x",)])

    def test_corrupt_switch_fails_before_link(self):
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        meta = json.loads((PACKET / "compiler.json").read_bytes())
        a, (r, code) = next((a, pair) for a, pair in M["inputs"]().items()
                            if meta.get(pair[0]["symbol"], {}).get("arms"))
        meta[r["symbol"]]["arms"][-1] += 1
        with self.assertRaisesRegex(ValueError, "ambiguous switch"):
            M["plan"](target, {a: (r, code)}, meta, [], {})
