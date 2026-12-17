"""RE-004 node #115 open-order cap 0x2a82220: relocation-qualified identity replay."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-open-order-cap"


class OpenOrderCap115Tests(unittest.TestCase):
    def test_verify_replay(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT,
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr or p.stdout)
        self.assertIn("\"bytes\": 914, \"raw_equal_bytes\": 808, \"relocation_qualified\": True".replace("\"", chr(39)), p.stdout)
        self.assertIn("27 relocations bound, 914 one-bit corruptions rejected", p.stdout)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records(self):
        rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((rec["start"], rec["end"]), (0x2A82220, 0x2A825B2))
        self.assertEqual(len(rec["relocations"]), 27)
        self.assertTrue(rec["comparison"]["relocation_qualified"])

    def test_ledger_window(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        ledger = load_registry(ROOT)
        spans = {(w["start"], w["end"]) for w in ledger["windows"] if w["component"] == "fees"}
        self.assertIn((0x2A82220, 0x2A825B2), spans)


if __name__ == "__main__":
    unittest.main()
