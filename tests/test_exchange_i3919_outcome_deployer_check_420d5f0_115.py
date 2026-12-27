"""Verification tests for RE-010-i3919-outcome-deployer-check-420d5f0
(Node #115 exchange FDE 0x420d5f0..0x420d7e8, 504/504 B = 100.00% raw-equal)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3919-outcome-deployer-check-420d5f0"
sys.path.insert(0, str(ROOT / "tools"))

import verify_packets  # noqa: E402


class OutcomeDeployerCheck420d5f0115Test(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-outcome-deployer-check-420d5f0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/ext_types.rs', 'harness/is_outcome_deployer.rs', 'offline.log', 'records.json', 'verify.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual(len(entries), 7)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f"missing manifest file: {rel}")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"manifest sha256 mismatch for {rel}")

    def test_records_schema_and_forbid_unsafe(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(
            rec["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        self.assertEqual(rec["total_bytes"], 504)
        self.assertEqual(rec["total_raw_equal_bytes"], 504)
        self.assertEqual(rec["total_placed_relocations"], 6)
        self.assertEqual(rec["total_relocations"], 0)
        self.assertTrue(rec["deterministic_double_build"])
        self.assertEqual(len(rec["records"]), 1)
        item = rec["records"][0]
        self.assertEqual(item["component"], "exchange")
        self.assertEqual(item["raw_equal_bytes"], 504)
        self.assertEqual(item["non_relocation_diffs"], 0)
        self.assertEqual(item["relocations"], [])
        self.assertEqual(item["source_body_sha256"], item["target_body_sha256"])

        for rs in [
            PACKET / "harness" / "ext_types.rs",
            PACKET / "harness" / "is_outcome_deployer.rs",
        ]:
            txt = rs.read_text()
            self.assertIn("#![forbid(unsafe_code)]", txt)
            self.assertNotIn("unsafe ", txt)

    def test_clean_room_rebuild_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py failed:\n{proc.stdout}\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["total_bytes"], 504)
        self.assertEqual(out["total_raw_equal_bytes"], 504)
        self.assertEqual(out["total_relocations"], 0)


if __name__ == "__main__":
    unittest.main()
