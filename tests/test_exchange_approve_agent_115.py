"""RE-010 #3919: Exchange approve_agent packet (node #115, static comparison only)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-010-i3919-approve-agent"
SPEC = importlib.util.spec_from_file_location("exchange_approve_agent_115", P / "verify.py")


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").stat().st_size > 1 << 20, "node #115 binary not present")
class ApproveAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(cls.v)
        cls.image = cls.v.Image(cls.v.NODE.read_bytes())
        cls.names = cls.v.imports(cls.image)
        cls.doc = json.loads((P / "records.json").read_text())
        cls.bodies = (P / "bodies.bin").read_bytes()

    def bind(self, rec, body=None, start=None):
        body = body or self.bodies[rec["source_offset"]:rec["source_offset"] + self.v.SIZE]
        native, bound = self.v.bind(self.image, body, rec["relocations"], start or rec["start"], self.names)
        return body, native, bound

    def test_relocation_qualified(self):
        for rec in self.doc["records"]:
            body, native, bound = self.bind(rec)
            self.assertTrue(self.v.compare(body, native, bound)["relocation_qualified"])
            self.assertEqual(self.v.native_lsda(self.image, rec["start"]), rec["lsda_call_sites"])

    def test_copies_are_not_interchangeable(self):
        recording, timed = self.doc["records"]
        body, native, bound = self.bind(recording, start=timed["start"])
        found = self.v.compare(body, native, bound)["non_relocation_difference_offsets"]
        self.assertEqual(found, self.doc["swapped_copy_difference_offsets"])
        self.assertEqual(len(found), 26)

    def test_first_and_last_byte_corruption_rejected(self):
        rec = self.doc["records"][0]
        for at in (0, self.v.SIZE - 5):
            body = bytearray(self.bind(rec)[0])
            body[at] ^= 1
            _, native, bound = self.bind(rec, bytes(body)) if at == 0 else self.bind(rec)
            self.assertFalse(self.v.compare(bytes(body), native, bound)["relocation_qualified"])

    def test_wrong_relocation_rejected(self):
        rec = json.loads(json.dumps(self.doc["records"][0], sort_keys=True))
        rec["relocations"][4]["data"] = "0000000000001c40"
        with self.assertRaises(ValueError):
            self.bind(rec)

    def test_negative_control_recorded(self):
        self.assertEqual(self.doc["negative_control"]["bytes"], self.v.SIZE)
        self.assertGreater(self.doc["negative_control"]["non_relocation_differences"], 0)


if __name__ == "__main__":
    unittest.main()
