import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-state-data-path"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciStateDataPath115(unittest.TestCase):
    def test_body_compare_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        rec, = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x38DBD80, 0x38DBEE1))
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + 353]
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 293)
        bad = bytearray(body)
        bad[0x20] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        links = rec["links"]
        self.assertEqual(len(links), 15)
        got = sorted(set(r["destination"] for r in links if r["kind"] == 9))
        self.assertEqual(got, ["0x141e3a0", "0x5c87d50", "0x635de30", "0x64f06c0"])
        templates = sorted(bytes.fromhex(r["bytes"]) for r in links if "bytes" in r)
        self.assertIn(b"\xc0\x12/hyperliquid_data/\xc0\x00", templates)
        self.assertIn(b"rmp", templates)
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-state-data-path-38dbd80"])


if __name__ == "__main__":
    unittest.main()
