import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-behavior-followers"


class VaultsBehaviorFollowers115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-vaults-behavior-followers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'verification.json', 'verify.py'])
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
        self.assertIn("follower_equity_projection: 574 rows, 263/276 insns, 13 controls", proc.stdout)
        self.assertIn("follower_state_summary: 460 rows, 393/423 insns, 16 controls", proc.stdout)
        self.assertIn("relationship_equity_helper: 327 rows, 153/154 insns, 13 controls", proc.stdout)
        result = json.loads((PKT / "verification.json").read_text())
        self.assertEqual(
            result["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        for name, info in result["sections"].items():
            self.assertGreaterEqual(len(info["controls"]), 7, name)
            for control in info["controls"]:
                self.assertTrue(control["rows_changed"] or control["stopped"], (name, control))
            rows = ROOT / info["rows"]["path"]
            self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(), info["rows"]["sha256"])


if __name__ == "__main__":
    unittest.main()
