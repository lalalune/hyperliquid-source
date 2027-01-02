import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-tree-intoiter-drop"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciTreeIntoIterDrop115(unittest.TestCase):
    def test_body_compare_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        rec, = data["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x59D11C0, 0x59D127C))
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + 188]
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 164)
        bad = bytearray(body)
        bad[0x1B] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        self.assertEqual(sorted(r["effective_va"] for r in rec["links"]),
                         ["0x59508a0", "0x59508a0", "0x63f0a50", "0x64df4a0", "0x64df4a0", "0x64df4c0"])
        self.assertEqual(sorted(c["site"] for c in rec["call_sites"]), ["0x5afa58e", "0x5afa5bc", "0x5afa7ae", "0x5afa7dc"])
        self.assertEqual(rec["census"], ["0x2823500", "0x3d65550", "0x59d11c0", "0x59d2210", "0x59d3c70"])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-tree-intoiter-drop-59d11c0"])


if __name__ == "__main__":
    unittest.main()
