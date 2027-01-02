import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-alt-decode-elem-slice-drop"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

START = 0x5B4E510


class AbciAltDecodeElemSliceDrop115(unittest.TestCase):
    def test_body_bindings_census_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        body = (PACKET / "bodies.bin").read_bytes()
        rec, = data["records"]
        self.assertEqual((rec["start"], rec["end"], len(body)), (START, START + 116, 116))
        off = text["offset"] + START - text["address"]
        native = node[off:off + 116]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 100)
        bad = bytearray(body)
        bad[0] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        self.assertEqual(sorted(l["destination"] for l in rec["links"]),
                         ["0x1680cab", "0x5b0d830", "0x5b0d830", "0x63f0a50"])
        self.assertEqual(rec["call_sites"], ["0x49e0b63", "0x49e19f8", "0x4a76e53", "0x4a77ce8"])
        self.assertEqual(rec["caller_windows"], ["node115-alt-decode3-49dfdd0"] * 2 + ["node115-alt-decode3-4a760c0"] * 2)
        self.assertEqual(data["census"], {"elem_slice_drop": ["0x5b4e510"]})
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-alt-decode-elem-slice-drop-5b4e510"])


if __name__ == "__main__":
    unittest.main()
