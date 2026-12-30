"""Verify RE-011-i3917-bridge-fde-wave1 clean-room Rust 1.95.0 reconstruction for Node #115."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-011-i3917-bridge-fde-wave1"
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestBridgeI3917FdeWave1115(unittest.TestCase):
    def test_manifest_and_comparison_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-fde-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bridge_wave1.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py'])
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
            {"README.md", "bridge_wave1.rs", "comparison.json", "placed.bin", "unlinked.bin", "verify.py"} <= seen
        )

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["packet"], "RE-011-i3917-bridge-fde-wave1")
        self.assertEqual(comp["component"], "bridge")
        self.assertEqual(comp["issue"], 3917)
        self.assertEqual(comp["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        summary = comp["summary"]
        self.assertEqual(summary["window_count"], 6)
        self.assertEqual(summary["total_bytes"], 3355)
        self.assertEqual(summary["total_raw_equal_bytes"], 3355)
        self.assertEqual(summary["relocations_placed"], 15)
        self.assertEqual(summary["relocations_remaining"], 0)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest(),
            summary["placed_bin_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "unlinked.bin").read_bytes()).hexdigest(),
            summary["unlinked_bin_sha256"],
        )

        # Ensure clean-room source forbids unsafe code and has no host metadata in comparison.json
        src = (PACKET_DIR / "bridge_wave1.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("python_version", comp)

        # Ensure zero overlap against non-self sharded byte-windows registry entries (post-promotion safe)
        reg = byte_progress.load_registry(ROOT)
        existing = [
            (w["start"], w["end"], w["id"])
            for w in reg["windows"]
            if w.get("target") == "node115" and not w["id"].startswith("node115-i3917-bridge-w1-")
        ]
        for w in comp["windows"]:
            ws, we = w["start"], w["end"]
            for es, ee, eid in existing:
                if (es, ee) == (ws, we):
                    continue
                self.assertTrue(we <= es or ws >= ee, f"{w['id']} overlaps {eid}")

    def test_verify_script_reproduces_byte_identically(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--double-build", "--test-rust"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("6 FDEs, 3355/3355 B (100.00% raw-equal)", proc.stdout)


if __name__ == "__main__":
    unittest.main()
