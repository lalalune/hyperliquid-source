import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-state-serialize-wrapper"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciStateSerializeWrapper115(unittest.TestCase):
    def test_body_compare_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        rec, = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x22EBDC0, 0x22EBEA4))
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + 228]
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 208)
        bad = bytearray(body)
        bad[0x20] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        links = rec["links"]
        self.assertEqual(len(links), 5)
        self.assertEqual(sorted(r["effective_va"] for r in links),
                         ["0x25e7670", "0x25e7940", "0x25e8750", "0x2c6bee0", "0x458fc8"])
        self.assertEqual([r["bytes"] for r in links if "bytes" in r], ["exchange"])
        self.assertEqual(rec["call_sites"], ["0x26a28a0"])
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-state-serialize-wrapper-22ebdc0"])


if __name__ == "__main__":
    unittest.main()
