import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-history-pop-first"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

EXPECTED = {0x3CEB040: (686, 662, "0x420b990", 0, "4883f920"), 0x3CEB5A0: (724, 700, "0x420bb40", 3, "4883f820"),
            0x2DD0070: (724, 700, "0x2754df0", 3, "4883f820")}


class AbciHistoryPopFirst115(unittest.TestCase):
    def test_bodies_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        blob = (PACKET / "bodies.bin").read_bytes()
        records = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))["records"]
        windows = byte_progress.load_registry(REPO)["windows"]
        self.assertEqual({r["start"] for r in records}, set(EXPECTED))
        for rec in records:
            size, equal, site, unbound, compare_32 = EXPECTED[rec["start"]]
            with self.subTest(start=hex(rec["start"])):
                self.assertEqual(rec["end"] - rec["start"], size)
                off = text["offset"] + rec["start"] - text["address"]
                native = node[off:off + size]
                body = blob[rec["source_offset"]:rec["source_offset"] + size]
                self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
                self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
                result = byte_progress.compare(body, native, rec["relocations"])
                self.assertTrue(result["relocation_qualified"])
                self.assertEqual(result["equal_non_relocation_bytes"], equal)
                self.assertEqual(rec["call_sites"], [site])
                self.assertEqual(sum("open_callee" in r for r in rec["links"]), unbound)
                self.assertEqual(len(rec["links"]), 6)
                self.assertEqual(len(rec["controls"]), 4)

                # The 32-row demotion limit is an immediate in the body.
                self.assertEqual(native.count(bytes.fromhex(compare_32)), 1)
                limit = native.index(bytes.fromhex(compare_32))
                for position, value in ((limit + 3, 0x21), (0, native[0] ^ 1)):
                    bad = bytearray(body)
                    bad[position] = value
                    self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])

                hits = [w for w in windows if w["target"] == "node115" and w["start"] < rec["end"] and w["end"] > rec["start"]]
                self.assertEqual([(w["start"], w["end"], w["component"]) for w in hits],
                                 [(rec["start"], rec["end"], "foundation")])


if __name__ == "__main__":
    unittest.main()
