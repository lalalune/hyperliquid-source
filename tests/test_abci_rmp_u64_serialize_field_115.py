import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-rmp-u64-serialize-field"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

START = 0x56771F0


class AbciRmpU64SerializeField115(unittest.TestCase):
    def test_body_bindings_census_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text())
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([r["start"] for r in data["records"]], [START])
        windows = byte_progress.load_registry(REPO)["windows"]
        for rec in data["records"]:
            body = (PACKET / "bodies.bin").read_bytes()[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((rec["end"] - rec["start"], len(body)), (138, 138))
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + 138]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertFalse([l for l in rec["links"] if "rodata" in l])
            self.assertEqual(sorted({l["callee"] for l in rec["links"] if "callee" in l}),
                             ["rmp str writer", "rmp uint writer"])
            self.assertEqual(data["census"]["rmp_u64_serialize_field_%x" % rec["start"]], ["0x3d2ed00", "0x56771f0"])
            dests = sorted(l["destination"] for l in rec["links"])
            self.assertEqual(dests, ["0x57cf860", "0x57d00b0"])
            self.assertIn(bytes.fromhex("ba16000000"), body)
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-rmp-u64-serialize-field-%x" % rec["start"]])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
