"""Checks for RE-010-node115-exchange-user-info-central (replay; the rebuild is verify.py --build)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-exchange-user-info-central"


class ExchangeUserInfoCentralTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("uic_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = cls.mod.B.X.load_image()
        cls.recs = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['../../../tests/test_exchange_user_info_central_115.py', 'README.md', 'ext.rs', 'main.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_destinations(self):
        self.assertEqual([r["start"] for r in self.recs], [0x55e8c30, 0x55fea90])
        self.assertEqual(self.mod.B.replay(self.img, self.blob, self.recs), 0)
        for r in self.recs:
            self.assertEqual(self.img.fde(r["start"]), (r["start"], r["end"]))
            self.assertEqual(r["component"], "exchange")
            self.assertEqual(self.mod.check_destinations(self.img, r, []), 0)

    def test_twin_body_rejected(self):
        twin = bytes(self.img.blob[self.img.offset(0x55e8cb0):self.img.offset(0x55e8cb0) + 117])
        _, diff, _ = self.mod.B.compare(self.img, 0x55e8c30, twin, self.recs[0]["relocations"])
        self.assertTrue(diff)


if __name__ == "__main__":
    unittest.main()
