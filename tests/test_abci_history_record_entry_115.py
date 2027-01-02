import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-history-record-entry"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciHistoryRecordEntry115(unittest.TestCase):
    def test_body_compare_bindings_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        rec, = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x420B9C0, 0x420BB9C))
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + 476]
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 420)
        bad = bytearray(body)
        bad[0x20] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        links = rec["links"]
        self.assertEqual(len(links), 14)
        self.assertEqual(sorted(r["effective_va"] for r in links),
                         ["0x391c6a0", "0x3920a30", "0x3cdba10", "0x3ceb5a0", "0x4231680", "0x4233cd0", "0x4233cd0",
                          "0x457f2f0", "0x63f0a50", "0x646f278", "0x646f278", "0x64df4c0", "0x64df830", "0x64df830"])
        self.assertEqual([r["location"]["line"] for r in links if "location" in r], [306, 306])
        self.assertEqual(sorted(r["control"] for r in rec["controls"]),
                         ["AddrSet with derived Clone", "HeightMap newtype removed (plain BTreeMap<u64, u64> field)",
                          "codegen-units=16"])
        self.assertFalse(any(r.get("relocation_qualified") for r in rec["controls"]))
        self.assertEqual(rec["call_sites"], ["0x3c12923"])
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-history-record-entry-420b9c0"])


if __name__ == "__main__":
    unittest.main()
