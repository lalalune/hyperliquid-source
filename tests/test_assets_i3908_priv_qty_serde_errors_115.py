import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-assets-priv-qty-serde-errors"


class AssetsPrivQtySerdeErrors115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'assets_priv_qty_serde_errors.rs', 'bodies.bin', 'offline.log', 'records.json', 'verify.py'])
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
        self.assertGreaterEqual(checked, 6)

    def test_verify_rebuild_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 30 assets Priv-qty serde error FDEs (1,969 B", proc.stdout)
        self.assertIn("controls=5/5 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["window_count"], 30)
        self.assertEqual(rec["total_bytes"], 1969)
        self.assertEqual(rec["non_reloc_diffs"], 0)
        self.assertTrue(rec["double_build_deterministic"])


if __name__ == "__main__":
    unittest.main()
