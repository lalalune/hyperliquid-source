import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-fill-mirror-29ae560"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index
sys.path.insert(0, str(REPO / "tests"))
from replaced_rows import unfilled

START, SIZE = 0x29AE560, 854


def place(body, fields):
    blob = bytearray(body)
    for r in fields:
        struct.pack_into("<i", blob, r["offset"], r["base"] + r["addend"] - START - r["offset"])
    return bytes(blob)


class FillMirror115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(node).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        off = text["offset"] + START - text["address"]
        cls.native = node[off:off + SIZE]
        cls.data = json.loads((PACKET / "compiled.json").read_text())
        cls.body = (PACKET / "bodies.bin").read_bytes()
        cls.rec, = cls.data["records"]

    def test_placed_body_equals_node(self):
        rec, fields = self.rec, self.rec["relocations"]
        self.assertEqual((rec["start"], rec["end"], len(self.body), len(fields)), (START, START + SIZE, SIZE, 8))
        self.assertEqual(hashlib.sha256(self.native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), rec["source_body_sha256"])
        self.assertEqual(place(self.body, fields), self.native)
        stats = byte_progress.compare(self.body, self.native, fields)
        self.assertTrue(stats["relocation_qualified"])
        self.assertEqual((stats["raw_equal_bytes"], stats["relocation_bytes"]), (823, 32))
        self.assertEqual((rec["unwind"]["cie_equal"], rec["unwind"]["lsda_length"], rec["unwind"]["lsda_differing_offsets"]), (True, 32, []))

    def test_corruption_is_rejected(self):
        fields = self.rec["relocations"]
        mask = {r["offset"] + i for r in fields for i in range(4)}
        for i in sorted(set(range(SIZE)) - mask):
            bad = bytearray(self.body)
            bad[i] ^= 1
            self.assertNotEqual(place(bad, fields), self.native)
            self.assertFalse(byte_progress.compare(bytes(bad), self.native, fields)["relocation_qualified"])
        for i, r in enumerate(fields):
            self.assertNotEqual(place(self.body, fields[:i] + [dict(r, base=r["base"] + 1)] + fields[i + 1:]), self.native)

    def test_controls_differ(self):
        self.assertEqual(len(self.data["controls"]), 5)
        self.assertNotIn(self.rec["source_body_sha256"], [c["body_sha256"] for c in self.data["controls"].values()])

    def test_registry(self):
        hits = [w for w in byte_progress.load_registry(REPO)["windows"]
                if w.get("target") == "node115" and w["start"] < START + SIZE and w["end"] > START]
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in hits],
                         [("node115-fp-orderbook-fill-mirror-29ae560", START, START + SIZE, "orderbook")])
        self.assertNotIn("comparison_mode", hits[0])
        self.assertEqual(unfilled(hits[0])["source"]["body_sha256"], self.rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
