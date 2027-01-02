import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-hard-quorum-rmp-serialize"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

DESTS = dict([
    (0x2757CD0, ["0x25e7670", "0x25e7940", "0x25e85a0", "0x25e8750", "0x5f6f1f", "0x5f6f20"]),
    (0x58DCC10, ["0x4e380c0", "0x57ce100", "0x57ceba0", "0x57cf860", "0x937fb9", "0x937fba"]),
])


class AbciHardQuorumRmpSerialize115(unittest.TestCase):
    def test_bodies_bindings_census_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([r["start"] for r in data["records"]], sorted(DESTS))
        windows = byte_progress.load_registry(REPO)["windows"]
        for rec in data["records"]:
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((rec["end"] - rec["start"], len(body)), (275, 275))
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + 275]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertTrue(byte_progress.compare(body, native, rec["relocations"])["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual(sorted(l["rodata"] for l in rec["links"] if "rodata" in l), ["i", "q"])
            self.assertEqual(sorted({l["callee"] for l in rec["links"] if "callee" in l}),
                             ["rmp array header", "rmp f64 writer", "rmp map header", "rmp str writer"])
            self.assertEqual(sorted(set(l["destination"] for l in rec["links"])), DESTS[rec["start"]])
            self.assertEqual(data["census"]["hard_quorum_rmp_%x" % rec["start"]], ["0x2757cd0", "0x58dcc10"])
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-hard-quorum-rmp-serialize-%x" % rec["start"]])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
