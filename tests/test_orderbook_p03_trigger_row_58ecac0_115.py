import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-trigger-row-58ecac0"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index
sys.path.insert(0, str(REPO / "tests"))
from replaced_rows import unfilled

START, SIZE = 0x58ECAC0, 1569
ID = "node115-fp-orderbook-p03-trigger-row-58ecac0"


def place(body, fields):
    blob = bytearray(body)
    for r in fields:
        struct.pack_into("<i", blob, r["offset"], r["base"] + r["addend"] - START - r["offset"])
    return bytes(blob)


class TriggerRow115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(node).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        off = text["offset"] + START - text["address"]
        cls.native = node[off:off + SIZE]
        cls.rec, = json.loads((PACKET / "compiled.json").read_text())["records"]
        cls.body = (PACKET / "bodies.bin").read_bytes()

    def test_placed_body_equals_node(self):
        rec, fields = self.rec, self.rec["relocations"]
        self.assertEqual((rec["start"], rec["end"], len(self.body), len(fields)), (START, START + SIZE, SIZE, 40))
        self.assertEqual(hashlib.sha256(self.native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), rec["source_body_sha256"])
        self.assertEqual(place(self.body, fields), self.native)
        stats = byte_progress.compare(self.body, self.native, fields)
        self.assertTrue(stats["relocation_qualified"])
        self.assertEqual((stats["raw_equal_bytes"], stats["relocation_bytes"]), (1437, 160))

    def test_corruption_is_rejected(self):
        fields = self.rec["relocations"]
        mask = {r["offset"] + i for r in fields for i in range(4)}
        for i in sorted(set(range(SIZE)) - mask)[::7]:
            bad = bytearray(self.body)
            bad[i] ^= 1
            self.assertNotEqual(place(bad, fields), self.native)
            self.assertFalse(byte_progress.compare(bytes(bad), self.native, fields)["relocation_qualified"])
        for i, r in enumerate(fields):
            shifted = fields[:i] + [dict(r, base=r["base"] + 1)] + fields[i + 1:]
            self.assertNotEqual(place(self.body, shifted), self.native)

    def test_default_weight_control_stays_unequal(self):
        weights = {c["likely_branch_weight"]: len(c["placed_differences"]) for c in self.rec["controls"]}
        self.assertEqual((self.rec["metadata_likely_branch_weight"], weights), (1024, {1200: 0, 2000: 27}))

    def test_registry(self):
        hits = [w for w in byte_progress.load_registry(REPO)["windows"] if w.get("target") == "node115"
                and w["start"] < START + SIZE and w["end"] > START]
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in hits],
                         [(ID, START, START + SIZE, "orderbook")])
        self.assertNotIn("comparison_mode", hits[0])
        self.assertEqual(unfilled(hits[0])["source"]["body_sha256"], self.rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
