import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-behavior-vectors"


class VaultsBehaviorVectors115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in mf.read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'verification.json', 'verify.py'})

    def test_rows_rederive_and_controls_bite(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True, check=True)
        for want in (
            "checked_ratio: 3121 rows",
            "vault_new: 189 rows",
            "share_split: 226 rows",
            "distribute: 61 rows",
            "max_withdrawable: 134 rows",
            "protected_vault_set_a: 58 rows",
            "protected_vault_set_b: 58 rows",
        ):
            self.assertIn(want, proc.stdout)
        result = json.loads((PKT / "verification.json").read_text())
        self.assertEqual(len(result["sections"]), 7)
        for name, info in result["sections"].items():
            if name in ("checked_ratio", "vault_new", "protected_vault_set_a", "protected_vault_set_b"):
                self.assertEqual(info["not_executed"], [], name)
                self.assertEqual(info["executed_reachable"], info["reachable_instructions"], name)
            elif name == "share_split":
                self.assertGreaterEqual(info["executed_reachable"] / info["reachable_instructions"], 0.90, name)
            elif name == "max_withdrawable":
                self.assertGreaterEqual(info["executed_reachable"], 140, name)
            else:
                self.assertGreaterEqual(info["executed_reachable"], 500, name)
            self.assertGreaterEqual(len(info["controls"]), 7, name)
            for control in info["controls"]:
                self.assertTrue(control["rows_changed"] or control["stopped"], (name, control))
            rows = ROOT / info["rows"]["path"]
            self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(), info["rows"]["sha256"])


if __name__ == "__main__":
    unittest.main()
