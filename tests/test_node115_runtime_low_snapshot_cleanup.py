"""Static controls for #3927. No probe or node execution."""
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-runtime-low-snapshot-cleanup"
V = runpy.run_path(str(PACKET / "verify.py"))


class SnapshotCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V["Image"](ROOT / "artifacts/node/115/hl-node", target=True)

    def setUp(self):
        self.rows = json.loads((PACKET / "records.json").read_text())["records"]
        self.source = bytes.fromhex((PACKET / "compiled.hex").read_text())

    def test_links_and_frames(self):
        self.assertEqual([r["start"] for r in self.rows],
                         [0x2abf7d0, 0x2ca35b0, 0x230bbb0, 0x230af10])
        for r in self.rows:
            pc, size = r["start"], r["end"] - r["start"]
            off = r["source_offset"]
            body = self.node.read(".text", pc, size)
            self.assertEqual(body.hex(), r["raw_target"])
            self.assertEqual(V["check"](self.source[off:off+size], body, r), r["comparison"])
            self.assertEqual(V["frame"](self.node, pc, r["key"]), r["target_frame"])
            for field in ("cfi", "lsda_bytes"):
                self.assertEqual(r["target_frame"][field], r["compiled_frame"][field])
            refs = [dict(x) for x in r["relocations"]]
            V["destinations"](self.node, body, pc, r["key"], refs, target=True)
            self.assertEqual(refs, r["relocations"])

    def test_redirect_to_other_valid_drop(self):
        for r in self.rows[:2]:
            target = bytearray.fromhex(r["raw_target"])
            struct.pack_into("<i", target, 208, 0x230af10 - (r["start"] + 212))
            self.assertTrue(V["compare"](self.source[:254], target, r["relocations"])
                            ["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "node operand"):
                V["check"](self.source[:254], target, r)

    def test_corrupt_field_and_source(self):
        r = self.rows[0]
        body = bytes.fromhex(r["raw_target"])
        for off in (0, 47, 208, 253):
            left = bytearray(self.source[:254])
            left[off] ^= 1
            with self.assertRaises(ValueError):
                V["check"](left, body, r)
        r["relocations"][0]["kind"] = 4
        with self.assertRaisesRegex(ValueError, "field"):
            V["check"](self.source[:254], body, r)
        r["relocations"].pop()
        with self.assertRaisesRegex(ValueError, "count"):
            V["check"](self.source[:254], body, r)
