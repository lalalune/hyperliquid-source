import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-state-writer-copies"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

COPIES = ["0x26a4e10", "0x26a55a0", "0x422ed40", "0x422f030", "0x50dd6e0",
          "0x50dd9d0", "0x50de010", "0x50deb30", "0x50dee20", "0x50df110"]
CLAIMED = {0x26A55A0, 0x26A6AF0, 0x26A6BC0, 0x422ED40, 0x50DD9D0, 0x50DE010, 0x50DEB30, 0x50DF400}


class AbciStateWriterCopies115(unittest.TestCase):
    def test_bodies_bindings_census_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(blob), 740 + 182 + 198)
        writers = [r for r in data["records"] if r["role"] == "state_writer"]
        self.assertEqual([hex(r["start"]) for r in writers], COPIES)
        for rec in data["records"]:
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + rec["end"] - rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"], hex(rec["start"]))
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        shared = {"0x5cab560", "0x159fca0", "0x6355830", "0x15020f0", "0x15024a0", "0x635de30", "0x141e264", "0x63f0a50"}
        for rec in writers:
            dests = {l["destination"] for l in rec["links"]}
            self.assertTrue(shared <= dests, hex(rec["start"]))
            self.assertEqual(sorted(l["rodata"] for l in rec["links"] if "rodata" in l), ["  ", "rmp"])
        claimed = {r["start"] for r in data["records"] if r["claimed_for_abci"]}
        self.assertEqual(claimed, CLAIMED)
        self.assertEqual(data["census"]["state_writer"], COPIES)
        self.assertEqual(data["census"]["rmp_error_closure"], ["0x26a6bc0", "0x50df400"])
        self.assertEqual(sorted(u["start"] for u in data["unmatched_closures"]), ["0x422f670", "0x422f740"])
        self.assertEqual(len(data["controls"]), 3)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))
        windows = byte_progress.load_registry(REPO)["windows"]
        for start in sorted(CLAIMED):
            rec, = [r for r in data["records"] if r["start"] == start]
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-state-writer-%x" % start])


if __name__ == "__main__":
    unittest.main()
