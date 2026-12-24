import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v2"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

WID = "node115-fp-orderbook-p03-timed-perp-place-55f7e00"
SPEC = importlib.util.spec_from_file_location("perp_v2_record", PACKET / "record.py")
RECORD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECORD)


class TimedPerpPlaceV2115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(node).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        cls.text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        cls.node = node
        cls.data = json.loads((PACKET / "compiled.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.rec = cls.data["records"][0]

    def pair(self):
        rec = self.rec
        off = self.text["offset"] + rec["start"] - self.text["address"]
        native = self.node[off:off + rec["end"] - rec["start"]]
        body = self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        return native, body

    def test_partial_record_and_registry(self):
        rec = self.rec
        self.assertEqual(len(self.data["records"]), 1)
        native, body = self.pair()
        self.assertEqual((rec["start"], len(native), len(body)), (0x55F7E00, 1834, 1825))
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        self.assertEqual((RECORD.frame(native), RECORD.frame(body)), ("0x268", "0x248"))
        self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0x268", "0x248"))
        # The recorded alignment is recomputed from the bytes, not trusted from the JSON.
        shape = RECORD.shape(body, native)
        self.assertEqual(shape, rec["instruction_alignment"])
        for key in ("operands_exact", "registers_masked"):
            self.assertEqual((shape[key]["target_instructions"], shape[key]["built_instructions"],
                              shape[key]["equal_instructions"]), (342, 342, 260))
        diff = shape["slot_offsets_masked_multiset"]
        self.assertEqual(diff, {"target_only": ["add rsp, 0x268", "sub rsp, 0x268"],
                                "built_only": ["add rsp, 0x248", "sub rsp, 0x248"]})
        self.assertTrue(all(r["kind"] in RECORD.PCREL for r in rec["relocations"]))
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        w = windows[WID]
        self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"], w["target"]),
                         (rec["start"], rec["end"], "extent-mismatch", "exchange", "node115"))
        self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
        self.assertEqual((w["source"]["path"], w["source"]["length"], w["source"]["body_sha256"]),
                         (str((PACKET / "bodies.bin").relative_to(REPO)), len(body), rec["source_body_sha256"]))
        hits = [i for i, x in windows.items() if x.get("target") == "node115"
                and x["start"] < rec["end"] and x["end"] > rec["start"]]
        self.assertEqual(hits, [WID])

    def test_single_bit_corruption_controls(self):
        native, body = self.pair()
        base = RECORD.shape(body, native)
        # Bit 0 of the first byte turns `push rbp` (0x55) into `push rsp` in either copy.
        for which in ("target", "source"):
            t, s = bytearray(native), bytearray(body)
            (t if which == "target" else s)[0] ^= 1
            got = RECORD.shape(bytes(s), bytes(t))
            self.assertLess(got["operands_exact"]["equal_instructions"],
                            base["operands_exact"]["equal_instructions"], which)
            self.assertNotEqual(got["slot_offsets_masked_multiset"], base["slot_offsets_masked_multiset"], which)
            self.assertNotEqual(hashlib.sha256(bytes(t if which == "target" else s)).hexdigest(),
                                self.rec["target_body_sha256"] if which == "target" else self.rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
