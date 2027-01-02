import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-third-writer-field-copies"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class AbciThirdWriterFieldCopies115(unittest.TestCase):
    def test_copies_reuse_twin_bodies_with_bound_keys_and_abci_callers(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        recs = data["records"]
        self.assertEqual((len(recs), sum(r["end"] - r["start"] for r in recs)), (29, 4419))
        windows = dict((w["id"], w) for w in byte_progress.load_registry(REPO)["windows"])
        with (REPO / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open(newline="") as table:
            moved = {r["window_id"]: r for r in csv.DictReader(table, delimiter="\t")}
        for i, rec in enumerate(recs):
            n = rec["end"] - rec["start"]
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + n]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            src = (REPO / rec["source"]["path"]).read_bytes()
            body = src[rec["source_offset"]:rec["source_offset"] + n]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertTrue(byte_progress.compare(body, native, rec["relocations"])["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            ka = int(rec["key_address"], 16)
            sec = [s for s in elf_index.sections(node) if s["address"] <= ka < s["address"] + s["size"] and s["type"] != 8][0]
            ko = sec["offset"] + ka - sec["address"]
            self.assertEqual(node[ko:ko + len(rec["key"])], rec["key"].encode())
            twin = windows[rec["twin"]]
            # Two field types were later given to their own component; the reviewed move records the abci owner.
            owner = moved.get(rec["twin"], twin)
            self.assertEqual((owner.get("old_component", "abci"), owner.get("new_component", "abci")),
                             ("abci", twin["component"]))
            while twin["source"]["path"].endswith("placed.bin"):
                twin = twin["prior_candidate"]
            self.assertEqual((twin["start"], twin["source"]), (int(rec["twin_start"], 16), rec["source"]))
            self.assertTrue(rec["caller_chain"])
            self.assertTrue(all(c == "abci" for p in rec["caller_chain"] for _, c in p["windows"]))
            self.assertEqual(rec["rip_data_refs"], "key only")
            self.assertFalse(rec["source"]["path"].endswith("placed.bin"))
            self.assertEqual(len(rec["tier2_cross_check"]), sum(1 for p in rec["callee_pairs"] if p[2].startswith("tier-2")))
            live_own = windows["node115-fp-abci-third-writer-copy-%x" % rec["start"]]
            own = live_own
            while own["source"]["path"].endswith("placed.bin") and "prior_candidate" in own:
                own = own["prior_candidate"]
            self.assertEqual((live_own["start"], live_own["end"], own["relocations"]["pointer"]), (rec["start"], rec["end"], ["records", i, "relocations"]))
        self.assertEqual(len(data["rejected"]), 69)
        self.assertEqual(data["roots"], ["0x3c13960", "0x422ed40", "0x5480950", "0x5481900"])


if __name__ == "__main__":
    unittest.main()
