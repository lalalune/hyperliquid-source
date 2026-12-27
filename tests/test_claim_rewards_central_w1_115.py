"""Verification tests for RE-010-i3924-claim-rewards-central-w1 (Node #115 action-dispatch
central router entry 0x2bfb830..0x2bfbe1a, 1,514 B)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-claim-rewards-central-w1"
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
sys.path.insert(0, str(ROOT / "tools"))

import verify_packets  # noqa: E402


class ClaimRewardsCentralW1115Test(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3924-claim-rewards-central-w1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/claim.rs', 'harness/l1/src/dex_registry/clearinghouses.rs', 'harness/l1/src/dex_registry/mod.rs', 'harness/l1/src/err.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/moves.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/rows.rs', 'harness/l1/src/small_map.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/state.rs', 'harness/names/Cargo.toml', 'harness/names/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 15)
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
        self.assertEqual(rec["total_bytes"], 1514)
        self.assertTrue(rec["deterministic_double_build"])
        self.assertEqual(len(rec["records"]), 1)
        item = rec["records"][0]
        self.assertEqual(item["component"], "action-dispatch")
        self.assertEqual(item["non_relocation_diffs"], 0)
        self.assertEqual(item["source_length"], 1514)
        for rel in item["relocations"]:
            self.assertEqual(rel["width"], 4)
        for rs in [
            PACKET / "harness" / "l1" / "src" / "claim.rs",
            PACKET / "harness" / "l1" / "src" / "state.rs",
        ]:
            txt = rs.read_text()
            self.assertIn("#![forbid(unsafe_code)]", txt)
            self.assertNotIn("unsafe ", txt)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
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
        self.assertEqual(out["total_bytes"], 1514)


if __name__ == "__main__":
    unittest.main()
