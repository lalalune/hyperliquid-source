import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-behavior-subaccount"


class VaultsBehaviorSubAccount115Test(unittest.TestCase):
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
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("is_sub_account: 200 rows, 13 controls", proc.stdout)
        self.assertIn("master_lookup: 216 rows, 16 controls", proc.stdout)
        result = json.loads((PKT / "verification.json").read_text())
        self.assertEqual(
            result["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        for name, info in result["sections"].items():
            self.assertEqual(info["not_executed"], [], name)
            self.assertGreaterEqual(len(info["controls"]), 7, name)
            for control in info["controls"]:
                self.assertTrue(control["rows_changed"] or control["stopped"], (name, control))
            rows = ROOT / info["rows"]["path"]
            self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(), info["rows"]["sha256"])


if __name__ == "__main__":
    unittest.main()
