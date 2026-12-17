import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-008-i3926-consensus-bincode-vec-decoders-115"


class TestConsensusBincodeVecDecoders115(unittest.TestCase):
    def test_manifest_sha256_and_forbid_unsafe(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 7)
        for line in lines:
            expected, fname = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {fname}")
        for rs in ("bincode_fork.rs", "consensus_types.rs", "consensus_vec_decoders.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET / rs).read_text())

    def test_live_rebuild_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("VERIFIED RE-008-i3926-consensus-bincode-vec-decoders-115: 5 FDEs, 3,426 B", proc.stdout)
        self.assertIn("3,190/3,190 non-reloc = 100.00%", proc.stdout)
        self.assertIn("'bit_flip_rejected': 5", proc.stdout)
        self.assertIn("'truncation_rejected': 5", proc.stdout)
        self.assertIn("'reloc_shift_rejected': 5", proc.stdout)
        self.assertIn("'overlap_rejected': True", proc.stdout)

    def test_records_summary_and_disjoint_ids(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["component"], "consensus")
        self.assertEqual(rec["summary"]["fde_count"], 5)
        self.assertEqual(rec["summary"]["total_bytes"], 3426)
        self.assertEqual(rec["summary"]["equal_non_relocation_bytes"], 3190)
        self.assertEqual(rec["summary"]["relocation_qualified_count"], 5)
        for w in rec["windows"]:
            self.assertTrue(w["id"].startswith("node115-fp-i3926-consensus-"))
            self.assertTrue(w["relocation_qualified"])
            self.assertGreaterEqual(len(w["callers"]), 1)


if __name__ == "__main__":
    unittest.main()
