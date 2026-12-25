import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-004-node115-spot-deploy-genesis-55c2510"
sys.path[:0] = [str(REPO / "tools"), str(REPO / "tests")]
import byte_progress
import elf_index
from replaced_rows import ReplacedRows

ROWS = ((0x55C2510, 0x55C2DAC, 2204, 2243, "0x298", 460, 320), (0x55C2DB0, 0x55C3676, 2246, 2243, "0x208", 465, 329))


class SpotDeployGenesis115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        blob = (PACKET / "bodies.bin").read_bytes()
        log = (PACKET / "offline.log").read_text()
        reg = byte_progress.load_registry(REPO)
        rr = ReplacedRows(REPO, reg)
        prefix = f"research/work-items/{PACKET.name}/"
        starts = {r[0] for r in ROWS}
        windows = {}
        for w in reg["windows"]:
            if w["start"] in starts:
                w = rr.pinned(w, lambda r: r["evidence"].startswith(prefix),
                              same=("target", "start", "end", "target_body_sha256", "component"))
            windows[w["id"]] = w
        self.assertEqual(len(data["records"]), 2)
        for rec, (start, end, size, built, frame, total, masked) in zip(data["records"], ROWS):
            self.assertEqual((rec["start"], rec["end"]), (start, end))
            off = text["offset"] + start - text["address"]
            native = node[off:off + end - start]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((len(native), len(body)), (size, built))
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual(rec["target_frame"], frame)
            m = rec["instruction_alignment"]["registers_masked"]
            self.assertEqual((m["target_instructions"], m["equal_instructions"]), (total, masked))
            self.assertEqual(rec["raw_equal_bytes"], sum(x == y for x, y in zip(body, native)))
            self.assertIn(rec["source_body_sha256"], log)
            wid = "node115-fp-orderbook-p03-spot-deploy-genesis-%x" % start
            w = windows[wid]
            self.assertEqual((w["start"], w["end"], w["comparison_mode"], w["component"]), (start, end, "extent-mismatch", "assets"))
            self.assertIn("unmatched same-extent candidate", w["label"])
            self.assertEqual((w["source"]["offset"], w["source"]["length"], w["source"]["body_sha256"]),
                             (rec["source_offset"], len(body), rec["source_body_sha256"]))
            hits = [i for i, x in windows.items() if x.get("target") == "node115" and x["start"] < end and x["end"] > start]
            self.assertEqual(hits, [wid])
        self.assertIn(b"l1/src/spot_meta.rs", node)
        self.assertIn("(negative) while-let-next", log)


if __name__ == "__main__":
    unittest.main()
