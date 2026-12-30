"""Verify RE-011-i3917-bridge-fde-wave2 clean-room Rust 1.95.0 ThinLTO+jemalloc reconstruction for Node #115."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-011-i3917-bridge-fde-wave2"
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestBridgeI3917FdeWave2115(unittest.TestCase):
    def test_manifest_and_comparison_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-fde-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bridge_w2_harness/Cargo.lock', 'bridge_w2_harness/Cargo.toml', 'bridge_w2_harness/base_stub/Cargo.toml', 'bridge_w2_harness/base_stub/src/lib.rs', 'bridge_w2_harness/main_stub/Cargo.toml', 'bridge_w2_harness/main_stub/src/main.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        seen = set()
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            expected_sha, rel = line.split("  ", 1)
            actual_sha = hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"MANIFEST mismatch for {rel}")
            seen.add(rel)
        self.assertTrue(
            {
                "README.md",
                "comparison.json",
                "placed.bin",
                "unlinked.bin",
                "verify.py",
                "bridge_w2_harness/Cargo.toml",
                "bridge_w2_harness/Cargo.lock",
                "bridge_w2_harness/base_stub/src/lib.rs",
                "bridge_w2_harness/main_stub/src/main.rs",
            }
            <= seen
        )

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["packet"], "RE-011-i3917-bridge-fde-wave2")
        self.assertEqual(comp["component"], "bridge")
        self.assertEqual(comp["issue"], 3917)
        self.assertEqual(comp["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        summary = comp["summary"]
        self.assertEqual(summary["window_count"], 5)
        self.assertEqual(summary["total_bytes"], 792)
        self.assertEqual(summary["total_raw_equal_bytes"], 775)
        self.assertEqual(summary["raw_equal_windows"], 1)
        self.assertEqual(summary["relocations_placed"], 21)
        self.assertEqual(summary["relocations_remaining"], 5)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest(),
            summary["placed_bin_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "unlinked.bin").read_bytes()).hexdigest(),
            summary["unlinked_bin_sha256"],
        )

        for rs_rel in ("bridge_w2_harness/base_stub/src/lib.rs", "bridge_w2_harness/main_stub/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET_DIR / rs_rel).read_text(encoding="utf-8"))
        self.assertNotIn("python_version", comp)

        reg = byte_progress.load_registry(ROOT)
        existing = [
            (w["start"], w["end"], w["id"])
            for w in reg["windows"]
            if w.get("target") == "node115" and not w["id"].startswith("node115-i3917-bridge-w2-")
        ]
        for r in comp["records"]:
            rs, re_ = r["start"], r["end"]
            for es, ee, eid in existing:
                self.assertTrue(re_ <= es or rs >= ee, f"{r['id']} overlaps {eid}")

    def test_verify_script_reproduces_byte_identically(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--test-rust"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("5 FDEs, 775/792 B (97.85% raw-equal), 21/26 relocs placed, 0 diffs", proc.stdout)


if __name__ == "__main__":
    unittest.main()
