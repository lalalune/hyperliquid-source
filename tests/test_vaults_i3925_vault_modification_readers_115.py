"""Recheck the two serde_json readers of VoteGlobalVaultModification in node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-010-i3925-vault-modification-readers"


class VaultModificationReaders(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 2 windows 13977 bytes", run.stdout)

    def test_readers_and_credit(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        buffered, direct = rows[0x39A25E0], rows[0x3FFA080]
        self.assertEqual((buffered["end"], buffered["dependency"], len(buffered["relocations"])), (0x39A410C, "vendored-crates", 147))
        self.assertEqual((direct["end"], direct["dependency"], len(direct["relocations"])), (0x3FFBBED, None, 145))
        for row in rows.values():
            self.assertIn("VoteGlobalVaultModification as serde_core::de::Deserialize", row["symbol"])


if __name__ == "__main__":
    unittest.main()
