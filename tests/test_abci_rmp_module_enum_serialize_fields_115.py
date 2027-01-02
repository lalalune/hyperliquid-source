import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-rmp-module-enum-serialize-fields"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

EXPECT = dict([
    (0x2B70B60, (196, ["disabled", "enabled", "hcm", "reduceOnly"], None)),
    (0x2B71080, (192, ["Local", "Mainnet", "Sandbox", "Testnet", "chn"], "0x604bc0")),
    (0x3D2EDF0, (192, ["Local", "Mainnet", "Sandbox", "Testnet", "chn"], "0x7b96d4")),
    (0x3D2FA20, (196, ["disabled", "enabled", "hcm", "reduceOnly"], None)),
    (0x56763F0, (192, ["Local", "Mainnet", "Sandbox", "Testnet", "chn"], "0x928bdc")),
])


class AbciRmpModuleEnumSerializeFields115(unittest.TestCase):
    def test_bodies_strings_tables_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([r["start"] for r in data["records"]], sorted(EXPECT))
        windows = byte_progress.load_registry(REPO)["windows"]
        for rec in data["records"]:
            size, strings, table = EXPECT[rec["start"]]
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((rec["end"] - rec["start"], len(body)), (size, size))
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + size]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertTrue(byte_progress.compare(body, native, rec["relocations"])["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual(sorted(set(l["rodata"] for l in rec["links"] if "rodata" in l)), strings)
            self.assertEqual(sorted({l["callee"] for l in rec["links"] if "callee" in l}), ["rmp str writer"])
            if table:
                self.assertEqual(rec["jump_table"], dict(table=table, entries=["Local", "Sandbox", "Testnet", "Mainnet"]))
                self.assertEqual([l["destination"] for l in rec["links"] if l.get("jump_table")], [table])
            else:
                self.assertIsNone(rec["jump_table"])
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-rmp-module-enum-serialize-field-%x" % rec["start"]])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
