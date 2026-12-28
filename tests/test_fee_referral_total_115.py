"""RE-004 node #115 token-volume total 0x3c1ec40: relocation-qualified identity replay."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-referral-total"


class ReferralTotal115Tests(unittest.TestCase):
    def test_verify_replay(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT,
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr or p.stdout)
        self.assertIn("{'bytes': 429, 'raw_equal_bytes': 417, 'relocation_qualified': True}", p.stdout)
        self.assertIn("3 relocations bound, 429 one-bit corruptions rejected", p.stdout)
        self.assertIn("'bytes': 589, 'relocation_qualified': False", p.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-referral-total/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_ledger_window(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        ledger = load_registry(ROOT)
        spans = {(w["start"], w["end"]) for w in ledger["windows"] if w["component"] == "fees"}
        self.assertIn((0x3C1EC40, 0x3C1EDED), spans)


if __name__ == "__main__":
    unittest.main()
