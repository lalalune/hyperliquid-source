import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-action-wire-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class ActionWireFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'inventory.py', 'verify.py', 'checks.py', 'inventory.tsv', 'summary.json', 'offline.log', 'drop_glue_moves.py', 'drop-glue-moves.tsv', 'quorum_moves.py', 'quorum-moves.log', 'user_abstraction_moves.py', 'user-abstraction-moves.log', '../../../tests/test_action_wire_function_inventory_115.py'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_progress_denominator_matches_inventory(self) -> None:
        # The count in progress.json comes from the binary inventory; this older packet derives its own from the registry.
        newer = PKT.with_name("RE-010-node115-action-wire-binary-inventory")
        total = json.loads((newer / "summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["action-wire"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        self.assertLessEqual(row["raw_equal_bodies"] + row["normalized_only_bodies"], total["functions"])
        self.assertFalse(row["gates"]["identity"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        out = json.loads(proc.stdout)
        self.assertEqual(out["failure_count"], 0)
        self.assertTrue(all(out["negative_controls"].values()))

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_quorum_status_owner_moves(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "quorum_moves.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIn("windows 3 failed 0", proc.stdout)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_user_abstraction_owner_moves(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "user_abstraction_moves.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIn("windows 2 failed 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
