import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-history-record-entry-copy"
FIRST = REPO / "research/work-items/RE-009-node115-abci-history-record-entry"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciHistoryRecordEntryCopy115(unittest.TestCase):
    def test_copy_compare_and_binding_summary(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        doc = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        self.assertEqual(doc["census"], ["0x2754c70", "0x420b9c0"])
        rec, = doc["records"]
        self.assertEqual((rec["start"], rec["end"]), (0x2754C70, 0x2754E4C))
        body = (FIRST / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        off = text["offset"] + rec["start"] - text["address"]
        native = node[off:off + 476]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 420)
        bad = bytearray(body)
        bad[0x30] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        self.assertEqual(rec["bound"], 11)
        unbound = [l["offset"] for l in rec["links"] if not l["bound"]]
        self.assertEqual(unbound, [337, 400, 458])
        for l in rec["links"]:
            if not l["bound"]:
                self.assertEqual(l["layout"]["stride"], l["original_layout"]["stride"])
        self.assertEqual([c["function"] for c in rec["callers"]], ["0x2adce40", "0x2cc1120"])
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-history-record-entry-copy-2754c70"])


if __name__ == "__main__":
    unittest.main()
