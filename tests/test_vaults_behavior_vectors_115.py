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
        self.assertGreaterEqual(checked, 4)

    def test_rows_rederive_and_controls_bite(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("checked_ratio: 3121 rows", proc.stdout)
        self.assertIn("vault_new: 189 rows", proc.stdout)
        self.assertIn("share_split: 226 rows", proc.stdout)
        self.assertIn("distribute: 61 rows", proc.stdout)
        result = json.loads((PKT / "verification.json").read_text())
        for name, info in result["sections"].items():
            if name in ("checked_ratio", "vault_new"):
                self.assertEqual(info["not_executed"], [], name)
                self.assertEqual(info["executed_reachable"], info["reachable_instructions"], name)
            elif name == "share_split":
                self.assertGreaterEqual(info["executed_reachable"] / info["reachable_instructions"], 0.90, name)
            else:
                self.assertGreaterEqual(info["executed_reachable"], 500, name)
            self.assertTrue(info["controls"], name)
            for control in info["controls"]:
                self.assertTrue(control["rows_changed"] or control["stopped"], (name, control))
            rows = ROOT / info["rows"]["path"]
            self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(), info["rows"]["sha256"])


if __name__ == "__main__":
    unittest.main()
