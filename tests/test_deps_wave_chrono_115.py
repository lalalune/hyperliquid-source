"""Chrono #115 relocation replay, including controls on data and independent helpers."""
from pathlib import Path
import json
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-002-node115-deps-wave-chrono"
m = runpy.run_path(str(P / "replay.py"))


class ChronoCopies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, cls.report = m["replay"]()
        cls.prior, cls.src = m["inputs"]()

    def test_exact_images(self):
        self.assertEqual(self.code, (P / "placed.bin").read_bytes())
        self.assertEqual(json.loads(json.dumps(self.report)), json.loads((P / "comparison.json").read_bytes()))
        self.assertEqual((len(self.code), len(self.report["records"])), (73495, 15))
        self.assertTrue(all(r["after"]["raw_equal"] for r in self.report["records"]))
        self.assertEqual(sum(len(r["destinations"]) for r in self.report["records"]), 1365)
        first = self.report["plans"][0x17514e0]["mapping"]
        self.assertEqual((first[0x14cac50], first[0x63fc0b0], first[0x465730]),
                         (0x16e0cd0, 0x640af78, 0x480590))

    def test_dispatch_corruption(self):
        a = 0x17514e0
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ro = next(s for s in m["sections"](data) if s["name"] == ".rodata")
        p = ro["offset"] + 0x480590 - ro["address"]
        raw = bytearray(data[p:p+268])
        self.assertEqual(m["jump_table"](raw, 0x480590, [a], self.prior), {a: 0x480590})
        raw[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "dispatch"):
            m["jump_table"](raw, 0x480590, [a], self.prior)

    def test_wrong_table_and_opcode(self):
        a = 0x17514e0
        refs = self.report["plans"][a]["destinations"].copy()
        src = self.src[m["FMT"]]
        raw = bytearray(self.code[:14641])
        raw[0] ^= 1
        with self.assertRaisesRegex(ValueError, "unmasked"):
            m["check"](src, a, refs, raw)
        raw[0] ^= 1
        refs[refs.index(0x640af78)] = 0x63fc0b0
        with self.assertRaisesRegex(ValueError, "unmasked"):
            m["check"](src, a, refs, raw)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            m["nearest"]([a-16, a+16], a)
