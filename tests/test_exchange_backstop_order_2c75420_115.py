import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-backstop-order-2c75420"
sys.path[:0] = [str(REPO / "tools"), str(REPO / "tests")]
import byte_progress
import elf_index
from replaced_rows import ReplacedRows

IDS = {a: "node115-exchange-backstop-order-%x" % a for a in (0x2C75420, 0x560B5F0, 0x560B7F0)}
AUX = {0x2C75420: 0x3AD8, 0x560B5F0: 0x3AD8, 0x560B7F0: 0x4648}
DIFF = (0xE, 0x19C)


class BackstopOrder115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        cls.text = [s for s in elf_index.sections(cls.node) if s["name"] == ".text"][0]
        cls.data = json.loads((PACKET / "records.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def pair(self, rec):
        off = self.text["offset"] + rec["start"] - self.text["address"]
        native = self.node[off:off + rec["end"] - rec["start"]]
        body = self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        return native, body

    def test_equal_extent_bodies_and_registry(self):
        self.assertEqual(hashlib.sha256(self.node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.data["cargo_lock_sha256"],
                         hashlib.sha256((PACKET / "Cargo.lock").read_bytes()).hexdigest())
        self.assertNotIn(b"registry+", (PACKET / "Cargo.lock").read_bytes())
        self.assertEqual(sorted(r["start"] for r in self.data["records"]), sorted(IDS))
        reg = byte_progress.load_registry(REPO)
        rr = ReplacedRows(REPO, reg)
        prefix = f"research/work-items/{PACKET.name}/"
        windows = {}
        for w in reg["windows"]:
            if w["start"] in IDS:
                w = rr.pinned(w, lambda r: r["evidence"].startswith(prefix),
                              same=("target", "start", "end", "target_body_sha256", "component"))
            windows[w["id"]] = w
        for rec in self.data["records"]:
            native, body = self.pair(rec)
            self.assertEqual((len(native), len(body)), (501, 501))
            self.assertEqual(rec["aux"], AUX[rec["start"]])
            self.assertIn(b"\x48\x8d\x93" + rec["aux"].to_bytes(4, "little"), native)
            self.assertIn(b"\x48\x8d\x93" + rec["aux"].to_bytes(4, "little"), body)
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            cmp = byte_progress.compare(body, native, rec["relocations"])
            diff = cmp["non_relocation_difference_offsets"]
            self.assertFalse(cmp["raw_equal"])
            self.assertEqual(len(diff), 87)
            self.assertTrue(DIFF[0] <= diff[0] and diff[-1] <= DIFF[1])
            self.assertEqual(diff, rec["non_relocation_difference_offsets"])
            self.assertEqual(len(rec["relocations"]), 11)
            self.assertTrue(all(r["kind"] in (2, 4, 9, 41, 42) for r in rec["relocations"]))
            w = windows[IDS[rec["start"]]]
            self.assertEqual((w["start"], w["end"], w["component"], w.get("comparison_mode", "offset-aligned")),
                             (rec["start"], rec["end"], "exchange", "offset-aligned"))
            self.assertEqual(w["relocations"]["pointer"][:1], ["records"])
            self.assertEqual(w["source"]["body_sha256"], rec["source_body_sha256"])
            hits = [i for i, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [IDS[rec["start"]]])

    def test_single_bit_corruption_controls(self):
        for rec in self.data["records"]:
            native, body = self.pair(rec)
            masked = {i for r in rec["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            base = set(byte_progress.compare(body, native, rec["relocations"])["non_relocation_difference_offsets"])
            probe = next(i for i in range(len(body)) if i not in masked and i not in base)
            for which in ("target", "source"):
                t, s = bytearray(native), bytearray(body)
                (t if which == "target" else s)[probe] ^= 1
                got = byte_progress.compare(bytes(s), bytes(t), rec["relocations"])
                self.assertEqual(set(got["non_relocation_difference_offsets"]) - base, {probe}, which)
                self.assertNotEqual(hashlib.sha256(bytes(t if which == "target" else s)).hexdigest(),
                                    rec["target_body_sha256"] if which == "target" else rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
