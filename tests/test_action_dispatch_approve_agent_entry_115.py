"""RE-010 #3924: approve-agent entry handler packet (node #115, static comparison only)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-010-node115-approve-agent-entry"
SPEC = importlib.util.spec_from_file_location("approve_agent_entry_115", P / "verify.py")


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").stat().st_size > 1 << 20, "node #115 binary not present")
class ApproveAgentEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(cls.v)
        cls.image = cls.v.Image(cls.v.NODE.read_bytes())
        cls.doc = json.loads((P / "records.json").read_text(encoding='utf-8'))
        cls.bodies = (P / "bodies.bin").read_bytes()

    def body(self, rec):
        return self.bodies[rec["source_offset"]:rec["source_offset"] + self.v.SIZE]

    def test_relocation_qualified(self):
        for rec in self.doc["records"]:
            native, bound = self.v.bind(self.image, self.body(rec), rec["relocations"], rec["start"])
            self.assertTrue(self.v.compare(self.body(rec), native, bound)["relocation_qualified"])

    def test_corrupted_body_rejected(self):
        rec = self.doc["records"][0]
        body = bytearray(self.body(rec))
        body[259] ^= 1
        native, bound = self.v.bind(self.image, bytes(body), rec["relocations"], rec["start"])
        self.assertFalse(self.v.compare(bytes(body), native, bound)["relocation_qualified"])

    def test_copy_specific_approve_callee(self):
        seen = [rec["relocations"][-1]["destination"] for rec in self.doc["records"]]
        self.assertEqual(seen, ["0x2c75620", "0x560c770", "0x560b9f0"])
        rec = dict(self.doc["records"][1])
        native, bound = self.v.bind(self.image, self.body(rec), rec["relocations"], rec["start"])
        self.assertNotEqual(bound[-1]["destination"], self.doc["records"][0]["relocations"][-1]["destination"])

    def test_negative_control_recorded(self):
        self.assertEqual(self.doc["negative_control"]["non_relocation_difference_offsets"], [259, 261])


if __name__ == "__main__":
    unittest.main()
