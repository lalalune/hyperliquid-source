import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-timed-spot-place-aligned"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

IDS = {a: "node115-fp-orderbook-p03-timed-spot-place-%x" % a for a in (0x55F8B70, 0x55F9290, 0x2C6B3B0)}
DIFF = (0x119, 0x15A)


class TimedSpotAligned115(unittest.TestCase):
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
        self.assertEqual(sorted(r["start"] for r in self.data["records"]), sorted(IDS))
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        for rec in self.data["records"]:
            native, body = self.pair(rec)
            self.assertEqual((len(native), len(body)), (1813, 1813))
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            cmp = byte_progress.compare(body, native, rec["relocations"])
            diff = cmp["non_relocation_difference_offsets"]
            self.assertEqual(len(diff), 60)
            self.assertTrue(DIFF[0] <= diff[0] and diff[-1] <= DIFF[1])
            self.assertEqual(diff, rec["non_relocation_difference_offsets"])
            self.assertEqual(len(rec["relocations"]), 33)
            w = windows[IDS[rec["start"]]]
            self.assertEqual((w["start"], w["end"], w["component"], w.get("comparison_mode", "offset-aligned")),
                             (rec["start"], rec["end"], "exchange", "offset-aligned"))
            # The registry window now points at the complete match in RE-006-node115-timed-place-match; this build stays as
            # an earlier negative result.
            packet = "research/work-items/RE-006-node115-timed-place-match"
            match = json.loads((REPO / packet / "records.json").read_text())["records"]
            at = [r["start"] for r in match].index(rec["start"])
            self.assertEqual((w["source"]["path"], w["source"]["offset"], w["source"]["length"], w["source"]["body_sha256"]),
                             (packet + "/bodies.bin", match[at]["source_offset"], len(native), match[at]["source_body_sha256"]))
            self.assertEqual(w["relocations"], {"path": packet + "/records.json", "pointer": ["records", at, "relocations"]})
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
