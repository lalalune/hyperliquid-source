"""Offline verification tests for RE-008-i3926-signing-admit-timer-115 (node #115 consensus)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-008-i3926-signing-admit-timer-115"


class TestConsensusI3926SigningAdmitTimer115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-signing-admit-timer-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'consensus_signing_admit.rs', 'consensus_timer.rs', 'offline.log', 'packed_time_alt.rs', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), "Missing MANIFEST.sha256")
        entries = 0
        for line in manifest.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")
            entries += 1
        self.assertGreaterEqual(entries, 7)

    def test_verify_self_test_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"verify.py --self-test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("VERIFIED RE-008-i3926-signing-admit-timer-115: 7 FDEs, 2,588 B", proc.stdout)
        self.assertIn("100.00%", proc.stdout)
        self.assertIn("'bit_flip_rejected': 7", proc.stdout)
        self.assertIn("'truncation_rejected': 7", proc.stdout)
        self.assertIn("'overlap_rejected': True", proc.stdout)

    def test_records_schema_and_bounds(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["component"], "consensus")
        self.assertEqual(
            doc["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        self.assertTrue(doc["deterministic_double_build"])
        self.assertEqual(doc["summary"]["fdes"], 7)
        self.assertEqual(doc["summary"]["total_bytes"], 2588)
        self.assertEqual(doc["summary"]["relocation_qualified_fdes"], 7)
        self.assertEqual(
            doc["summary"]["equal_non_relocation_bytes"],
            doc["summary"]["non_relocation_bytes"],
        )
        expected_vas = {
            0x4ECA5D0,
            0x57E8BD0,
            0x2786870,
            0x2786720,
            0x2786D60,
            0x4ECA830,
            0x4ECA960,
        }
        self.assertEqual({r["start"] for r in doc["records"]}, expected_vas)


if __name__ == "__main__":
    unittest.main()
