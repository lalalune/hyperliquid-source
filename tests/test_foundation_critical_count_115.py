"""Recheck the #115 critical-message count operation against the pinned ELF."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-foundation-critical-count"
probe = runpy.run_path(str(PACKET / "replay.py"))


class CriticalCount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.objects = json.loads((PACKET / "records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.objects)
        self.row = self.doc["2.1.0"]
        self.literal = bytes.fromhex(self.row["literal"])

    def test_whole_function_and_frame(self):
        body, ledger = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (PACKET / "results.tsv").read_text())
        self.assertEqual(body, (PACKET / "placed.bin").read_bytes())
        shard = ROOT / "research/byte-windows/foundation-critical-count-1545390.json"
        window, = json.loads(shard.read_bytes())["windows"]
        self.assertEqual((window["start"], window["end"]), (0x1545390, 0x15458F1))
        self.assertEqual(sha256(body).hexdigest(), window["target_body_sha256"])
        changed = {i for i, (a, b) in enumerate(zip(bytes.fromhex(self.row["body"]), body, strict=True)) if a != b}
        self.assertEqual(len(changed), 36)
        self.assertEqual(changed, {i + k for i, _ in self.row["relocations"] for k in range(4)})

    def test_all_relocation_identities(self):
        for i in range(9):
            for key in ("addends", "relocations", "names"):
                row = deepcopy(self.row)
                row[key][i] = {"addends": 0, "relocations": [0, 9], "names": "unknown"}[key]
                with self.subTest(index=i, key=key), self.assertRaisesRegex(ValueError, "relocation identity"):
                    probe["place"](row, self.image.slots, self.literal)

    def test_reserve_binding(self):
        slots = dict(self.image.slots)
        slots[0x64E0F60] = slots[0x64E0F58]
        with self.assertRaisesRegex(ValueError, "GOT target"):
            probe["place"](self.row, slots, self.literal)

    def test_literal_and_trailing_selector(self):
        with self.assertRaisesRegex(ValueError, "SIMD constant"):
            probe["place"](self.row, self.image.slots, self.literal[::-1])
        code = bytearray.fromhex(self.row["body"])
        code[0x40E] ^= 1
        self.row["body"] = code.hex()
        with self.assertRaisesRegex(ValueError, "shufpd selector"):
            probe["place"](self.row, self.image.slots, self.literal)

    def test_rotation_control_must_differ(self):
        self.doc["2.1.1"]["body"] = self.row["body"]
        with self.assertRaisesRegex(ValueError, "rotation control"):
            probe["compare"](self.doc, self.image)

    def test_lsda_tail_even_with_recomputed_digest(self):
        shared = probe["shared"]
        for row in (self.row, self.doc["2.1.1"]):
            row["frame"]["lsda"] = row["frame"]["lsda"][:-2] + "01"
            row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            probe["compare"](self.doc, self.image)

    def test_target_identity(self):
        self.doc["target_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "input digest"):
            probe["compare"](self.doc, self.image)


class Evidence(unittest.TestCase):
    def test_manifest(self):
        manifest = PACKET / "MANIFEST.sha256"
        expected = sorted(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}"
                          for p in sorted(PACKET.iterdir()) if p.is_file() and p != manifest)
        self.assertEqual(manifest.read_text().splitlines(), expected)


if __name__ == "__main__":
    unittest.main()
