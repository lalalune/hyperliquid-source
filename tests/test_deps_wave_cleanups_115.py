"""RE-002 #3929. Unmasked #115 rust-core cleanups and independent release binding."""
import copy
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-002-node115-deps-wave-cleanups"
m = runpy.run_path(str(P / "replay.py"))


class CleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.selection = json.loads((P / "compiler.json").read_bytes())
        cls.image = m["copies"]["image"]()
        cls.slot, cls.callee = m["binding"](*cls.image[:3])

    def test_exact_replay_and_reversal(self):
        self.assertEqual((self.slot, self.callee), (0x64df4a0, 0x635de30))
        code, report = m["replay"](self.selection, self.slot, self.callee, *self.image[2:])
        self.assertEqual(code, (P / "placed.bin").read_bytes())
        self.assertEqual(m["copies"]["encode"](report), (P / "comparison.json").read_bytes())
        self.assertEqual((len(code), len(report["records"]), len(self.selection["sections"])),
                         (8283, 210, 36))
        self.assertEqual(sum(r["before_equal"] for r in report["records"]), 7022)
        count = 0
        for (a, key), r in zip(self.selection["hits"], report["records"], strict=True):
            self.assertEqual(a, r["start"])
            template = self.selection["sections"][key]
            start = r["source_offset"]
            body = bytearray(code[start:start + r["end"] - a])
            self.assertEqual(body, self.image[-1](a))
            for f in template["fields"]:
                pos = f["offset"]
                self.assertEqual(a + pos + 4 + struct.unpack_from("<i", body, pos)[0], self.slot)
                body[pos:pos + 4] = bytes(4)
                count += 1
            self.assertEqual(body.hex(), template["hex"])
        self.assertEqual(count, 333)

    def test_wrong_symbol_addend_and_overlap(self):
        a, key = self.selection["hits"][0]
        for field, value in [("kind", 4), ("addend", 0), ("symbol", "_rjem_malloc"), ("offset", 20)]:
            entry = copy.deepcopy(self.selection["sections"][key])
            entry["fields"][1][field] = value
            with self.assertRaisesRegex(ValueError, "GOTPCREL"):
                m["place"](entry, a, self.slot)

    def test_damage_and_extent_drift(self):
        frames, capture = self.image[2:]
        a = self.selection["hits"][0][0]
        with self.assertRaisesRegex(ValueError, "FDE extent"):
            m["replay"](self.selection, self.slot, self.callee,
                        {a: dict(end=frames[a]["end"] - 1)}, capture)
        for pos in (0, 20, 42):
            bad = bytearray(capture(a))
            bad[pos] ^= 1
            with self.assertRaisesRegex(ValueError, "comparison"):
                m["replay"](self.selection, self.slot, self.callee, frames, lambda _: bytes(bad))
        with self.assertRaisesRegex(ValueError, "comparison"):
            m["replay"](self.selection, self.slot + 8, self.callee, frames, capture)
