import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-exm"
EXL = REPO / "research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v3"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

STARTS = (0x2C6A640, 0x55F7090)
DIFF = (0x10F, 0x27B)
SPEC = importlib.util.spec_from_file_location("perp_exm_record", PACKET / "record.py")
RECORD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECORD)


class TimedPerpPlaceExm115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(node).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        cls.text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        cls.node = node
        cls.data = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def native(self, start, size=1834):
        off = self.text["offset"] + start - self.text["address"]
        return self.node[off:off + size]

    def pair(self, rec):
        body = self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        return self.native(rec["start"], rec["end"] - rec["start"]), body

    def test_equal_extent_records_and_registry(self):
        recs = self.data["records"]
        self.assertEqual([r["start"] for r in recs], list(STARTS))
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        for rec in recs:
            native, body = self.pair(rec)
            self.assertEqual((len(native), len(body), rec["build"]), (1834, 1834, "exm"))
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual((RECORD.frame(native), RECORD.frame(body)), ("0x268", "0x268"))
            cmp = byte_progress.compare(body, native, rec["relocations"])
            diff = cmp["non_relocation_difference_offsets"]
            self.assertFalse(cmp["raw_equal"])
            self.assertEqual(len(diff), 116)
            self.assertTrue(DIFF[0] <= diff[0] and diff[-1] <= DIFF[1])
            self.assertEqual(diff, rec["non_relocation_difference_offsets"])
            self.assertEqual(len(rec["relocations"]), 35)
            shape = RECORD.shape(body, native, rec["start"])
            self.assertEqual(shape, rec["instruction_alignment"])
            self.assertEqual(shape["operands_exact"]["equal_instructions"], 337)
            self.assertEqual(shape["slot_offsets_masked_multiset"], {"target_only": [], "built_only": []})
            wid = "node115-exchange-timed-perp-place-%x" % rec["start"]
            w = windows[wid]
            self.assertEqual((w["start"], w["end"], w["component"], w["target"], w.get("comparison_mode", "offset-aligned")),
                             (rec["start"], rec["end"], "exchange", "node115", "offset-aligned"))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            # The registry window now points at the complete match in RE-006-node115-timed-place-match; this build stays as
            # an earlier negative result.
            packet = "research/work-items/RE-006-node115-timed-place-match"
            match = json.loads((REPO / packet / "records.json").read_text(encoding='utf-8'))["records"]
            at = [r["start"] for r in match].index(rec["start"])
            self.assertEqual((w["source"]["path"], w["source"]["offset"], w["source"]["length"], w["source"]["body_sha256"]),
                             (packet + "/bodies.bin", match[at]["source_offset"], len(native), match[at]["source_body_sha256"]))
            self.assertEqual(w["relocations"], {"path": packet + "/records.json", "pointer": ["records", at, "relocations"]})
            hits = [k for k, x in windows.items() if x.get("target") == "node115"
                    and x["start"] < rec["end"] and x["end"] > rec["start"]]
            self.assertEqual(hits, [wid])

    def test_layout_control(self):
        # The ExL body (0x55f7e00 packet) is 20 non-relocation bytes further from each ExM twin than this build.
        exl = (EXL / "bodies.bin").read_bytes()
        rel = json.loads((EXL / "records.json").read_text(encoding='utf-8'))["records"][0]["relocations"]
        for start in STARTS:
            got = byte_progress.compare(exl, self.native(start), rel)["non_relocation_difference_offsets"]
            self.assertEqual(len(got), 136)

    def test_single_bit_corruption_controls(self):
        for rec in self.data["records"]:
            native, body = self.pair(rec)
            rel = rec["relocations"]
            masked = {i for r in rel for i in range(r["offset"], r["offset"] + 4)}
            base = set(byte_progress.compare(body, native, rel)["non_relocation_difference_offsets"])
            probe = next(i for i in range(len(body)) if i not in masked and i not in base)
            for which in ("target", "source"):
                t, s = bytearray(native), bytearray(body)
                (t if which == "target" else s)[probe] ^= 1
                got = byte_progress.compare(bytes(s), bytes(t), rel)
                self.assertEqual(set(got["non_relocation_difference_offsets"]) - base, {probe}, which)
                self.assertNotEqual(hashlib.sha256(bytes(t if which == "target" else s)).hexdigest(),
                                    rec["target_body_sha256"] if which == "target" else rec["source_body_sha256"])
            t = bytearray(native)
            t[9] ^= 0x20
            self.assertNotEqual(RECORD.frame(bytes(t)), RECORD.frame(body))


if __name__ == "__main__":
    unittest.main()
