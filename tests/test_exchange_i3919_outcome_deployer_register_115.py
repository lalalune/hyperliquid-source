"""Verification tests for RE-010-i3919-outcome-deployer-register (Node #115 exchange FDEs
0x55da6f0..0x55daa1f and 0x55daa20..0x55dad4f, 2 x 815 B = 1,630 B)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3919-outcome-deployer-register"
sys.path.insert(0, str(ROOT / "tools"))

import verify_packets  # noqa: E402


class OutcomeDeployerRegister115Test(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-outcome-deployer-register/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'exch/Cargo.toml', 'exch/src/main.rs', 'ext/Cargo.toml', 'ext/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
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
        self.assertEqual(rec["total_bytes"], 1630)
        self.assertEqual(rec["total_placed_relocations"], 18)
        self.assertEqual(rec["total_relocations"], 16)
        self.assertTrue(rec["deterministic_double_build"])
        self.assertEqual(len(rec["records"]), 2)
        for item in rec["records"]:
            self.assertEqual(item["component"], "exchange")
            self.assertEqual(item["non_relocation_diffs"], 0)
            self.assertEqual(item["source_length"], 815)
            for rel in item["relocations"]:
                self.assertEqual(rel["width"], 4)

        for rs in [PACKET / "ext" / "src" / "lib.rs", PACKET / "exch" / "src" / "main.rs"]:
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
        self.assertEqual(out["total_bytes"], 1630)
        self.assertEqual(out["total_placed_relocations"], 18)
        self.assertEqual(out["total_relocations"], 16)


if __name__ == "__main__":
    unittest.main()
