"""Recheck the node #115 second-band Vault JSON reader and the functions of the same build."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-010-i3925-vaults-json-second-band"


class VaultJsonSecondBand(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 13315 bytes", run.stdout)

    def test_vault_reader_is_first_party(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        vault = rows[0x3FEB630]
        self.assertEqual((vault["end"], vault["component"], vault["dependency"]), (0x3FEEA33, "vaults", None))
        self.assertIn("trackers::Vault as serde_core::de::Deserialize", vault["symbol"])
        self.assertEqual(len(vault["relocations"]), 247)


if __name__ == "__main__":
    unittest.main()
