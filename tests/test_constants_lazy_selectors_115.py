"""Issue #3909. Replay selector linkage and check cross-CGU load sites."""
import json
from pathlib import Path
import runpy
import struct
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-015-node115-constants-lazy-selectors"
V = runpy.run_path(str(HERE / "verify.py"))


class LazySelectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "records.json").read_bytes())
        cls.image = V["ELF"].read_bytes()
        cls.frames, sec, cls.links = V["index"](cls.image)
        cls.delta = sec[".text"]["offset"] - sec[".text"]["address"]

    def test_exact_fdes_and_corruptions(self):
        self.assertEqual(self.report["target_sha256"], V["SHA"])
        raw = (HERE / "source.bin").read_bytes()
        linked = (HERE / "linked.bin").read_bytes()
        self.assertEqual(len(raw), 175)
        self.assertEqual(len(linked), 175)
        self.assertEqual([r["start"] for r in self.report["records"]], list(V["FUNCTIONS"]))
        for row in self.report["records"]:
            va, end, offset = row["start"], row["end"], row["offset"]
            self.assertEqual(end, self.frames[va]["end"])
            body = raw[offset:offset+end-va]
            fields, targets = row["fields"], self.report["targets"]
            expected = self.image[va+self.delta:end+self.delta]
            self.assertEqual(V["link"](va, body, fields, targets), expected)
            self.assertEqual(linked[offset:offset+len(body)], expected)
            for _, _, _, key in fields:
                changed = dict(targets)
                changed[key] += 8
                self.assertNotEqual(V["link"](va, body, fields, changed), expected)
            for i in range(len(body)):
                bad = bytearray(body)
                bad[i] ^= 1
                if any(off <= i < off+4 for off, *_ in fields):
                    with self.assertRaises(ValueError):
                        V["link"](va, bad, fields, targets)
                else:
                    self.assertNotEqual(V["link"](va, bad, fields, targets), expected)

    def test_config_uses_and_guard_owners(self):
        refs = json.loads((HERE / "xrefs.json").read_bytes())
        config = self.report["targets"]["config"]
        self.assertEqual(self.links[self.links[config]], 0x17785F0)
        self.assertEqual(refs["0x6411208"], [[0x2E11B00, 0x2E13A24], [0x2E11B00, 0x2E13A3F]])
        loads = refs[hex(config)]
        self.assertEqual(len(set(va for _, va in loads)), 213)
        self.assertEqual(len(set(start for start, _ in loads)), 188)
        for start, va in loads:
            self.assertTrue(start <= va < self.frames[start]["end"])
            pos = va + self.delta
            self.assertEqual(self.image[pos+1], 0x8B)
            self.assertEqual(self.image[pos+2] & 0xC7, 5)
            self.assertEqual(va+7+struct.unpack_from("<i", self.image, pos+3)[0], config)
