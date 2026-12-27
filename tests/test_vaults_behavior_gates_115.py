import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-behavior-gates"


class VaultsBehaviorGates115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in mf.read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'verification.json', 'verify.py'})
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 4)

    def test_verify_reproduces_vectors_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("withdraw_gate:", proc.stdout)
        self.assertIn("deposit_move_core:", proc.stdout)
        self.assertIn("vault_modify:", proc.stdout)
        rec = json.loads((PKT / "verification.json").read_text())
        self.assertEqual(
            rec["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        for name, start, end, min_rows in (
            ("withdraw_gate", "0x44ab4a0", "0x44abfaf", 200),
            ("deposit_move_core", "0x44ae810", "0x44af2e1", 200),
            ("vault_modify", "0x44ad030", "0x44ad9d4", 120),
        ):
            sec = rec["sections"][name]
            self.assertEqual(sec["start"], start)
            self.assertEqual(sec["end"], end)
            self.assertGreaterEqual(sec["rows"]["count"], min_rows)
            self.assertGreaterEqual(len(sec["controls"]), 7)
            for ctrl in sec["controls"]:
                self.assertTrue(ctrl["rows_changed"] > 0 or ctrl["stopped"], (name, ctrl))


if __name__ == "__main__":
    unittest.main()
