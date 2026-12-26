"""Offline verification test for RE-008-i3926-consensus-unjail-cooldown-2dd3fb0 (Node #115)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-008-i3926-consensus-unjail-cooldown-2dd3fb0"
VERIFY_PY = PACKET_DIR / "verify.py"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ConsensusUnjailCooldown2dd3fb0Test(unittest.TestCase):
    def test_01_manifest_and_schema(self) -> None:
        manifest = (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual({line.split("  ", 1)[1] for line in manifest if line.strip()}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/lib.rs', 'harness/b/src/main.rs', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'records.json', 'verify.py', '../../../tests/test_consensus_i3926_unjail_cooldown_2dd3fb0_115.py'})
        for line in manifest:
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            p = (PACKET_DIR / rel).resolve()
            self.assertTrue(p.is_file(), f"Missing manifest file {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(doc["records"]), 1)
        rec = doc["records"][0]
        self.assertEqual(rec["start"], 0x2DD3FB0)
        self.assertEqual(rec["end"], 0x2DD4310)
        self.assertEqual(rec["source_length"], 864)
        self.assertEqual(rec["non_relocation_diffs"], 0)
        self.assertEqual(rec["relocation_count"], 10)
        self.assertEqual(len(rec["relocations"]), 10)
        for r in rec["relocations"]:
            self.assertIsInstance(r["offset"], int)
            self.assertEqual(r["width"], 4)
            self.assertIsInstance(r["kind"], int)

        raw_txt = (PACKET_DIR / "records.json").read_text(encoding="utf-8")
        for forbidden in ("/home/", "/srv/", "/tmp/", "/Users/"):
            self.assertNotIn(forbidden, raw_txt)

    def test_02_offline_rebuild_and_target_check(self) -> None:
        cmd = [sys.executable, "-B", "-O", str(VERIFY_PY), "--check"]
        if os.environ.get("HL_DOUBLE_BUILD") == "1":
            cmd.append("--double-build")
        res = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"verify.py failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn("PASS RE-008-i3926-consensus-unjail-cooldown-2dd3fb0", res.stdout)


if __name__ == "__main__":
    unittest.main()
