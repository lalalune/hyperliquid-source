import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-order-row-58e9e20"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index
sys.path.insert(0, str(REPO / "tests"))
from replaced_rows import unfilled

SIZE = 2729
IDS = {0x58E9E20: "node115-fp-orderbook-p03-order-row-58e9e20", 0x58EA8D0: "node115-fp-orderbook-p03-order-row-58ea8d0"}


def place(body, fields, start):
    blob = bytearray(body)
    for r in fields:
        struct.pack_into("<i", blob, r["offset"], r["base"] + r["addend"] - start - r["offset"])
    return bytes(blob)


class OrderRow115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(node).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        cls.data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        cls.rows = []
        for rec in cls.data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            cls.rows.append((rec, body, node[off:off + rec["end"] - rec["start"]]))

    def test_placed_bodies_equal_node(self):
        self.assertEqual([r["start"] for r, _, _ in self.rows], sorted(IDS))
        for rec, body, native in self.rows:
            fields = rec["relocations"]
            self.assertEqual((len(body), len(native), len(fields)), (SIZE, SIZE, 24))
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual(place(body, fields, rec["start"]), native)
            stats = byte_progress.compare(body, native, fields)
            self.assertTrue(stats["relocation_qualified"])
            self.assertEqual((stats["raw_equal_bytes"], stats["relocation_bytes"]), (2659, 96))

    def test_corruption_is_rejected(self):
        for rec, body, native in self.rows:
            fields = rec["relocations"]
            mask = {r["offset"] + i for r in fields for i in range(4)}
            for i in sorted(set(range(SIZE)) - mask)[::7]:
                bad = bytearray(body)
                bad[i] ^= 1
                self.assertNotEqual(place(bad, fields, rec["start"]), native)
                self.assertFalse(byte_progress.compare(bytes(bad), native, fields)["relocation_qualified"])
            for i, r in enumerate(fields):
                shifted = fields[:i] + [dict(r, base=r["base"] + 1)] + fields[i + 1:]
                self.assertNotEqual(place(body, shifted, rec["start"]), native)

    def test_instances_differ_only_in_three_callees(self):
        (a, first, _), (b, second, _) = self.rows
        self.assertEqual((a["instance"], b["instance"]), ("spot", "perp"))
        self.assertEqual([(r["offset"], r["role"]) for r in a["relocations"]], [(r["offset"], r["role"]) for r in b["relocations"]])
        self.assertEqual({r["role"] for r, q in zip(a["relocations"], b["relocations"]) if r["base"] != q["base"]}, {"slab", "trigger", "collect"})
        for rec in (a, b):
            self.assertTrue(rec["unwind"]["cie_equal"])
            self.assertEqual((rec["unwind"]["lsda_length"], rec["unwind"]["lsda_differing_offsets"]), (76, []))
        bodies = {rec["source_body_sha256"] for rec, _, _ in self.rows}
        self.assertEqual(len(self.data["controls"]), 4)
        for control in self.data["controls"].values():
            self.assertFalse(bodies & {v["body_sha256"] for v in control.values()})

    def test_registry(self):
        windows = [w for w in byte_progress.load_registry(REPO)["windows"] if w.get("target") == "node115"]
        for rec, _, _ in self.rows:
            hits = [w for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in hits],
                             [(IDS[rec["start"]], rec["start"], rec["end"], "orderbook")])
            self.assertNotIn("comparison_mode", hits[0])
            self.assertEqual(unfilled(hits[0])["source"]["body_sha256"], rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
