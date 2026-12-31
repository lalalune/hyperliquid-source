"""RE-010 #3919: leader open-vault list packet (node #115, static comparison only)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-010-i3919-leader-open-vaults"
SPEC = importlib.util.spec_from_file_location("exchange_leader_open_vaults_115", P / "verify.py")


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").stat().st_size > 1 << 20, "node #115 binary not present")
class LeaderOpenVaults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(cls.v)
        cls.image = cls.v.Image(cls.v.NODE.read_bytes())
        cls.names = cls.v.imports(cls.image)
        cls.rec, = json.loads((P / "records.json").read_text())["records"]
        cls.body = (P / "body.bin").read_bytes()

    def test_relocation_qualified(self):
        native, bound = self.v.bind(self.image, self.body, self.rec["relocations"], self.v.START, self.names)
        self.assertTrue(self.v.compare(self.body, native, bound)["relocation_qualified"])
        self.assertEqual(self.v.native_lsda(self.image, self.v.START), self.rec["lsda_call_sites"])

    def test_first_and_last_byte_corruption_rejected(self):
        native, bound = self.v.bind(self.image, self.body, self.rec["relocations"], self.v.START, self.names)
        for at in (0, 0x46C):
            body = bytearray(self.body)
            body[at] ^= 1
            self.assertFalse(self.v.compare(bytes(body), native, bound)["relocation_qualified"])

    def test_wrong_start_and_wrong_addend_rejected(self):
        with self.assertRaises(ValueError):
            self.v.bind(self.image, self.body, self.rec["relocations"], self.v.START + 16, self.names)
        rows = json.loads(json.dumps(self.rec["relocations"], sort_keys=True))
        rows[0]["addend"] = 0
        with self.assertRaises(ValueError):
            self.v.bind(self.image, self.body, rows, self.v.START, self.names)


if __name__ == "__main__":
    unittest.main()
