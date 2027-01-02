import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-quoted-duration-copies"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciQuotedDurationCopies115(unittest.TestCase):
    def test_identical_copies(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        doc = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        self.assertEqual(doc["identical"], ["0x15ea310", "0x46dd3a0", "0x5615f60"])
        windows = byte_progress.load_registry(REPO)["windows"]
        orig, = [w for w in windows if w["id"] == doc["original"]]
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]],
                         [(0x15EA310, 0x15EA54F), (0x46DD3A0, 0x46DD5DF)])
        dests = [[l["destination"] for l in rec["links"]] for rec in doc["records"]]
        self.assertEqual(dests[0], dests[1])
        self.assertIn("0x167c040", dests[0])
        for rec in doc["records"]:
            body = (REPO / rec["source_path"]).read_bytes()[rec["source_offset"]:rec["source_offset"] + 575]
            # The original window may carry placed relocations, so compare outside those fields.
            src = orig["source"]
            first = (REPO / src["path"]).read_bytes()[src["offset"]:src["offset"] + 575]
            self.assertEqual(hashlib.sha256(first).hexdigest(), src["body_sha256"])
            self.assertTrue(byte_progress.compare(body, first, rec["relocations"])["relocation_qualified"])
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + 575]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual(result["equal_non_relocation_bytes"], 503)
            bad = bytearray(body)
            bad[0x10] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual(len(rec["links"]), 18)
            self.assertEqual([l["offset"] for l in rec["links"]], [r["offset"] for r in rec["relocations"]])
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-quoted-duration-copy-%x" % rec["start"]])


if __name__ == "__main__":
    unittest.main()
