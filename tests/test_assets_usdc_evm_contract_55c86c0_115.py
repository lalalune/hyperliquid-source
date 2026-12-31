import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-004-node115-usdc-evm-contract-55c86c0"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

WID = "node115-fp-orderbook-p03-usdc-evm-contract-55c86c0"
START, END = 0x55C86C0, 0x55C8C5F


class UsdcEvmContract115(unittest.TestCase):
    def test_partial_body_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        (rec,) = data["records"]
        self.assertEqual((rec["start"], rec["end"]), (START, END))
        off = text["offset"] + START - text["address"]
        native = node[off:off + END - START]
        body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
        self.assertEqual((len(native), len(body)), (1439, 1450))
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        bad = bytearray(body)
        bad[0] ^= 1
        self.assertNotEqual(hashlib.sha256(bad).hexdigest(), rec["source_body_sha256"])
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        self.assertEqual((rec["target_frame"], rec["built_frame"]), ("0xa8", "0x98"))
        masked = rec["instruction_alignment"]["registers_masked"]
        self.assertEqual((masked["target_instructions"], masked["equal_instructions"]), (312, 231))
        self.assertEqual(rec["raw_equal_bytes"], sum(x == y for x, y in zip(body, native)))
        for s in (b"Address is already used as EVM contract", b"must unset usdc evm contract first",
                  b"unable to unset usdc evm contract", b"l1/src/spot_meta.rs"):
            self.assertIn(s, node)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("built 1450 frame 0x98", log)
        self.assertIn(rec["source_body_sha256"], log)
        windows = {w["id"]: w for w in byte_progress.load_registry(REPO)["windows"]}
        live = windows[WID]
        self.assertEqual((live["start"], live["end"], live["component"]), (START, END, "assets"))
        w = live
        while "comparison_mode" not in w and "prior_candidate" in w:
            w = w["prior_candidate"]
        self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"]), (START, END, "extent-mismatch", "assets"))
        self.assertIn("unmatched same-extent candidate", w["label"])
        self.assertEqual((w["source"]["length"], w["source"]["body_sha256"]), (len(body), rec["source_body_sha256"]))
        hits = [i for i, x in windows.items() if x.get("target") == "node115" and x["start"] < END and x["end"] > START]
        self.assertEqual(hits, [WID])


if __name__ == "__main__":
    unittest.main()
