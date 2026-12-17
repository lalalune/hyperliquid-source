"""Issue #3929. Held-out node #115 Serde and sysroot comparison replay."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-serde"


class SerdePlacementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.report = json.loads((PACKET / "comparison.json").read_bytes())

    def test_replay(self):
        outputs = self.module["replay"](json.loads((PACKET / "selection.json").read_bytes()))
        for name, result in outputs.items():
            self.assertEqual(self.module["digest"](result), self.module["digest"]((PACKET / name).read_bytes()))
        stats = self.report["stats"]
        self.assertEqual((stats["full"], stats["full_bytes"], stats["shifted_fields"]), (27, 19716, 10282))
        self.assertEqual(stats["after_equal"] - stats["before_equal"], 38177)

    def test_witness_separation_and_placed_bit_flips(self):
        from byte_progress import compare

        peer = self.module["peer"]
        data = peer["pinned"](ROOT / "artifacts/node/115/hl-node", peer["NODE"])
        sections = peer["sections"](data)
        blob = (PACKET / "placed.bin").read_bytes()
        previous = json.loads((PACKET / "previous.json").read_bytes())
        witnesses = {row[0] for row in self.report["witnesses"]}
        self.assertEqual(len(witnesses), 722)
        self.assertEqual(len(self.report["records"]), 1995)
        for record, prior in zip(self.report["records"], previous, strict=True):
            a, off = record["start"], record["source_offset"]
            self.assertIn(record["peer"], witnesses)
            self.assertNotIn(a, witnesses)
            self.assertEqual(prior["start"], a)
            self.assertIn(prior["dependency"], {"rust-core", "rust-alloc", "vendored-crates"})
            n = record["end"] - a
            placed = bytearray(blob[off:off+n])
            target = peer["read_va"](data, sections, a, n, True)
            mask = record["relocations"]
            self.assertTrue(compare(placed, target, mask)["relocation_qualified"])
            original = (ROOT / prior["source"]["path"]).read_bytes()
            p = prior["source"]["offset"]
            changed = peer["differing"](placed, original[p:p+n])
            self.assertTrue(changed)
            placed[changed[0]] ^= 1
            self.assertFalse(compare(placed, target, mask)["relocation_qualified"], hex(a))

    def test_witness_leak_rejected(self):
        with self.assertRaisesRegex(ValueError, "caller bytes"):
            self.module["peer"]["proposals"]({}, {1: 2}, {}, {1: ()})
